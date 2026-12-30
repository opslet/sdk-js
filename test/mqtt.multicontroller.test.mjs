// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import { test } from "node:test";

import mqtt from "mqtt";

import {
  ConsoleHub,
  makeRespOkEnvelope,
  MqttBridge,
  parseEnvelope,
  sec,
  serializeEnvelope,
} from "../dist/index.js";
import { MiniMqttBroker } from "./miniMqttBroker.mjs";

const TOKEN = "mqtt-multi-controller-token";
const PREFIX = "opslet";
const NODE_ID = "node-mq";

function channelId(ctrlId) {
  return `mqtt:${PREFIX}/${NODE_ID}/c/${ctrlId}`;
}

function aadCtrlDown(ctrlId) {
  return `mqtt:c2a:${PREFIX}/${NODE_ID}/c/${ctrlId}/ctrl/down`;
}

function aadCtrlUp(ctrlId) {
  return `mqtt:a2c:${PREFIX}/${NODE_ID}/c/${ctrlId}/ctrl/up`;
}

function topicCtrlUp(ctrlId) {
  return `${PREFIX}/${NODE_ID}/c/${ctrlId}/ctrl/up`;
}

function subscribeAsync(client, topic) {
  return new Promise((resolve, reject) => {
    client.subscribe(topic, { qos: 1 }, (err, granted) => {
      if (err) reject(err);
      else if (granted && granted.some((g) => g.qos === 128)) reject(new Error("suback 0x80"));
      else resolve();
    });
  });
}

function connectAsync(url, opts = {}) {
  return new Promise((resolve, reject) => {
    const client = mqtt.connect(url, { clean: true, protocolVersion: 4, ...opts });
    client.once("connect", () => resolve(client));
    client.once("error", reject);
  });
}

function endAsync(client) {
  return new Promise((resolve) => client.end(true, {}, resolve));
}

async function waitFor(predicate, timeoutMs = 5000, intervalMs = 50) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error("condition not met before timeout");
}

/** Minimal agent-side MQTT peer that honours the c/{ctrl_id} slot model. */
class FakeAgent {
  constructor(client, nodeId = NODE_ID, token = TOKEN) {
    this.client = client;
    this.nodeId = nodeId;
    this.token = token;
    this.sessions = new Map();
    this.authInits = new Map();
    this.infoCounts = new Map();
    this.pingCount = 0;
    this.resetOnFirstInfo = new Set();
    this.dropAuthInit = new Set();
    this.dropPings = false;
  }

  async start() {
    this.client.on("message", (topic, payload) => this.#onMessage(topic, payload));
    await subscribeAsync(this.client, `${PREFIX}/+/c/+/ctrl/down`);
  }

  get sessionCount() {
    return this.sessions.size;
  }

  #onMessage(topic, payload) {
    const prefixSlash = `${PREFIX}/`;
    if (!topic.startsWith(prefixSlash)) return;
    const parts = topic.slice(prefixSlash.length).split("/");
    if (parts.length !== 5 || parts[1] !== "c" || parts[3] !== "ctrl" || parts[4] !== "down") {
      return;
    }
    const nodeId = parts[0];
    const ctrlId = parts[2];
    if (nodeId !== this.nodeId) return;

    const rec = sec.peekRecord(payload);
    if (!rec) return;

    if (rec.flags === sec.RecType.AUTH_INIT) {
      if (this.dropAuthInit.has(ctrlId)) return;
      if (sec.SecSession.parseInitNodeId(payload) !== nodeId) return;
      let agentSec = this.sessions.get(ctrlId);
      if (!agentSec) {
        agentSec = new sec.SecSession({ isAgent: true });
        this.sessions.set(ctrlId, agentSec);
      }
      const res = agentSec.handleInit(
        this.token,
        aadCtrlDown(ctrlId),
        aadCtrlUp(ctrlId),
        channelId(ctrlId),
        payload,
        { expectedNodeId: nodeId, activateIfIdle: false },
      );
      if (res) {
        this.authInits.set(ctrlId, (this.authInits.get(ctrlId) ?? 0) + 1);
        this.client.publish(topicCtrlUp(ctrlId), res.respPkt, { qos: 1, retain: false });
      }
      return;
    }

    if (rec.flags !== sec.RecType.DATA_CTRL) return;
    const agentSec = this.sessions.get(ctrlId);
    if (!agentSec) return;
    const unwrapped = agentSec.unwrapData(aadCtrlDown(ctrlId), payload);
    if (unwrapped.status !== "ok" || unwrapped.flags !== sec.RecType.DATA_CTRL) return;

    const env = parseEnvelope(unwrapped.payload.toString("utf8"));
    if (env.op === "sys.info") {
      if (this.resetOnFirstInfo.delete(ctrlId)) {
        const pkt = sec.SecSession.buildReset(this.token, aadCtrlUp(ctrlId), agentSec.activeSid);
        agentSec.reset();
        this.client.publish(topicCtrlUp(ctrlId), pkt, { qos: 1, retain: false });
        return;
      }
      this.infoCounts.set(ctrlId, (this.infoCounts.get(ctrlId) ?? 0) + 1);
      this.#reply(ctrlId, agentSec, env, {
        node_id: this.nodeId,
        hostname: "fake-host",
        os: "linux",
        arch: "x64",
        version: "test",
        caps: [],
        limits: {},
      });
    } else if (env.op === "sys.ping") {
      this.pingCount += 1;
      if (this.dropPings) return;
      this.#reply(ctrlId, agentSec, env, {
        uptime_sec: 1,
        active_tasks: 0,
        active_xfers: 0,
      });
    }
  }

  #reply(ctrlId, agentSec, reqEnv, data) {
    const resp = makeRespOkEnvelope(reqEnv.id, reqEnv.op, data);
    const wrapped = agentSec.wrapData(
      sec.RecType.DATA_CTRL,
      aadCtrlUp(ctrlId),
      Buffer.from(serializeEnvelope(resp), "utf8"),
    );
    this.client.publish(topicCtrlUp(ctrlId), wrapped.pkt, { qos: 1, retain: false });
  }

  sendAuthReset(ctrlId) {
    const agentSec = this.sessions.get(ctrlId);
    assert.ok(agentSec && agentSec.isReady, `agent session ${ctrlId} not ready`);
    const pkt = sec.SecSession.buildReset(this.token, aadCtrlUp(ctrlId), agentSec.activeSid);
    this.client.publish(topicCtrlUp(ctrlId), pkt, { qos: 1, retain: false });
  }

  publishStatus(online, retain = false) {
    this.client.publish(
      `${PREFIX}/${this.nodeId}/status`,
      JSON.stringify({ node_id: this.nodeId, online, ts: Date.now() }),
      { qos: 1, retain },
    );
  }
}

function handshakePair(ctrlId) {
  const clientSec = new sec.SecSession({ isAgent: false });
  const agentSec = new sec.SecSession({ isAgent: true });
  const init = clientSec.buildInit(TOKEN, aadCtrlDown(ctrlId), NODE_ID);
  const res = agentSec.handleInit(
    TOKEN,
    aadCtrlDown(ctrlId),
    aadCtrlUp(ctrlId),
    channelId(ctrlId),
    init,
    { expectedNodeId: NODE_ID, activateIfIdle: false },
  );
  assert.ok(res);
  assert.equal(
    clientSec.handleResp(TOKEN, aadCtrlUp(ctrlId), channelId(ctrlId), res.respPkt),
    true,
  );
  return { clientSec, agentSec };
}

test("MQTT identifiers are validated strictly", () => {
  assert.equal(sec.isValidCtrlId("c-4f8a9c01e2b37d6510aa98ef"), true);
  assert.equal(sec.isValidCtrlId("A.b_c-9"), true);
  assert.equal(sec.isValidCtrlId(""), false);
  assert.equal(sec.isValidCtrlId("c/abc"), false);
  assert.equal(sec.isValidCtrlId("c+abc"), false);
  assert.equal(sec.isValidCtrlId("c:abc"), false);
  assert.equal(sec.isValidCtrlId("x".repeat(65)), false);

  assert.equal(sec.isValidMqttPrefix("opslet"), true);
  assert.equal(sec.isValidMqttPrefix("tenant/opslet"), true);
  assert.equal(sec.isValidMqttPrefix(""), false);
  assert.equal(sec.isValidMqttPrefix("/opslet"), false);
  assert.equal(sec.isValidMqttPrefix("opslet/"), false);
  assert.equal(sec.isValidMqttPrefix("a//b"), false);
  assert.equal(sec.isValidMqttPrefix("a+b"), false);
  assert.equal(sec.isValidMqttPrefix("a#b"), false);
  assert.equal(sec.isValidMqttPrefix("a b"), false);
  assert.equal(sec.isValidMqttPrefix("x".repeat(128)), false);

  assert.equal(sec.isValidNodeId("node-mq:1"), true);
  assert.equal(sec.isValidNodeId("node/mq"), false);
});

test("SecSession.verifyReset accepts only an agent-signed reset for the active sid", () => {
  const ctrlId = "c-reset-test";
  const { clientSec } = handshakePair(ctrlId);
  const reset = sec.SecSession.buildReset(TOKEN, aadCtrlUp(ctrlId), clientSec.activeSid);

  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), reset), true);
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), reset), true);
  // wrong AAD (another controller's topic) must fail
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp("c-other"), reset), false);
  // wrong SK must fail
  assert.equal(clientSec.verifyReset("wrong-token", aadCtrlUp(ctrlId), reset), false);

  const wrongSid = sec.SecSession.buildReset(TOKEN, aadCtrlUp(ctrlId), clientSec.activeSid + 1n);
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), wrongSid), false);

  const tampered = Buffer.from(reset);
  tampered[20] ^= 0x01;
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), tampered), false);

  const tamperedMac = Buffer.from(reset);
  tamperedMac[tamperedMac.length - 1] ^= 0x01;
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), tamperedMac), false);

  const skBuf = Buffer.from(TOKEN, "utf8");
  const shortPayload = sec.sealRecord(
    sec.RecType.AUTH_RESET,
    clientSec.activeSid,
    0n,
    skBuf,
    aadCtrlUp(ctrlId),
    Buffer.alloc(sec.SEC_NONCE_SIZE - 1, 0xaa),
  );
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), shortPayload), false);

  const badSeq = sec.sealRecord(
    sec.RecType.AUTH_RESET,
    clientSec.activeSid,
    1n,
    skBuf,
    aadCtrlUp(ctrlId),
    Buffer.alloc(sec.SEC_NONCE_SIZE, 0xbb),
  );
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), badSeq), false);

  const badFlags = sec.sealRecord(
    sec.RecType.DATA_CTRL,
    clientSec.activeSid,
    0n,
    skBuf,
    aadCtrlUp(ctrlId),
    Buffer.alloc(sec.SEC_NONCE_SIZE, 0xcc),
  );
  assert.equal(clientSec.verifyReset(TOKEN, aadCtrlUp(ctrlId), badFlags), false);

  assert.throws(
    () => sec.SecSession.buildReset(TOKEN, aadCtrlUp(ctrlId), 0n),
    /non-zero/,
  );

  clientSec.clearActive();
  assert.equal(clientSec.isReady, false);
  assert.equal(clientSec.activeSid, 0n);

  clientSec.cancelHandshake();
  assert.equal(clientSec.hsInFlight, false);
});

test("cross ctrl_id sessions cannot unwrap each other's records", () => {
  const a = handshakePair("c-alpha");
  const b = handshakePair("c-bravo");
  assert.notEqual(a.clientSec.activeSid, b.clientSec.activeSid);

  const data = a.clientSec.wrapData(
    sec.RecType.DATA_CTRL,
    aadCtrlDown("c-alpha"),
    Buffer.from('{"v":1}', "utf8"),
  ).pkt;
  // broker misroutes A's packet to B's topic: B's AAD + B's sid must reject it
  const misrouted = b.agentSec.unwrapData(aadCtrlDown("c-bravo"), data);
  assert.notEqual(misrouted.status, "ok");
});

test("two bridges share one broker and one node without interference", async () => {
  const broker = new MiniMqttBroker();
  const port = await broker.start();
  const url = `mqtt://127.0.0.1:${port}`;
  const agentClient = await connectAsync(url, { clientId: "fake-agent" });
  const agent = new FakeAgent(agentClient);
  const hubs = [new ConsoleHub({ token: TOKEN }), new ConsoleHub({ token: TOKEN })];
  const bridges = [
    new MqttBridge(hubs[0], url, { prefix: PREFIX, controllerId: "c-aaaa" }),
    new MqttBridge(hubs[1], url, { prefix: PREFIX, controllerId: "c-bbbb" }),
  ];
  const offlineEvents = [];

  try {
    await agent.start();
    hubs[0].onNodeOffline((n) => offlineEvents.push(`a:${n.nodeId}`));
    hubs[1].onNodeOffline((n) => offlineEvents.push(`b:${n.nodeId}`));
    await bridges[0].start();
    await bridges[1].start();
    assert.equal(bridges[0].controllerId, "c-aaaa");
    assert.equal(bridges[1].controllerId, "c-bbbb");

    agent.publishStatus(true, true);

    const nodeA = await hubs[0].waitForNode(NODE_ID, 5000);
    const nodeB = await hubs[1].waitForNode(NODE_ID, 5000);
    assert.equal(nodeA.transportType, "mqtt");
    assert.equal(nodeB.transportType, "mqtt");
    assert.equal(agent.sessionCount, 2);
    assert.deepEqual([...agent.authInits.keys()].sort(), ["c-aaaa", "c-bbbb"]);

    const infoA = await nodeA.rpc("sys.info", {});
    const infoB = await nodeB.rpc("sys.info", {});
    assert.equal(infoA.node_id, NODE_ID);
    assert.equal(infoB.node_id, NODE_ID);

    // --- forged online:true on a live session must probe, never re-handshake ---
    const initsBefore = new Map(agent.authInits);
    const pingsBefore = agent.pingCount;
    agent.publishStatus(true);
    await waitFor(() => agent.pingCount >= pingsBefore + 2);
    assert.equal(agent.authInits.get("c-aaaa"), initsBefore.get("c-aaaa"));
    assert.equal(agent.authInits.get("c-bbbb"), initsBefore.get("c-bbbb"));

    // --- forged online:false right after a probe must fire a trailing delayed probe and keep node online ---
    const pingsAfterTrue = agent.pingCount;
    agent.publishStatus(false);
    await waitFor(() => agent.pingCount >= pingsAfterTrue + 2, 6000);
    assert.deepEqual(offlineEvents, []);
    assert.equal((await nodeA.rpc("sys.ping", {})).active_tasks, 0);
    assert.equal((await nodeB.rpc("sys.ping", {})).active_tasks, 0);

    // --- agent AUTH_RESET drives a transparent re-handshake without going offline ---
    const resetInfoBefore = agent.infoCounts.get("c-aaaa") ?? 0;
    const resetInitsBefore = agent.authInits.get("c-aaaa");
    agent.sendAuthReset("c-aaaa");
    await waitFor(() => agent.authInits.get("c-aaaa") > resetInitsBefore);
    await waitFor(() => (agent.infoCounts.get("c-aaaa") ?? 0) > resetInfoBefore);
    await waitFor(async () => {
      try {
        await nodeA.rpc("sys.ping", {}, { timeoutMs: 500 });
        return true;
      } catch {
        return false;
      }
    }, 6000);
    assert.deepEqual(offlineEvents, []);
    assert.equal(hubs[0].getNode(NODE_ID).online, true);

    // B was untouched by A's reset
    assert.equal(await nodeB.rpc("sys.info", {}).then((d) => d.node_id), NODE_ID);
    assert.equal(agent.authInits.get("c-bbbb"), initsBefore.get("c-bbbb"));
  } finally {
    for (const bridge of bridges) {
      await bridge.stop().catch(() => {});
    }
    for (const hub of hubs) {
      await hub.close().catch(() => {});
    }
    await endAsync(agentClient);
    await broker.stop();
  }
});

test("MqttBridge rejects invalid controllerId / prefix", () => {
  const hub = new ConsoleHub({ token: TOKEN });
  assert.throws(
    () => new MqttBridge(hub, "mqtt://127.0.0.1:1883", { controllerId: "bad/id" }),
    /invalid MQTT controllerId/,
  );
  assert.throws(
    () => new MqttBridge(hub, "mqtt://127.0.0.1:1883", { prefix: "a+b" }),
    /invalid MQTT prefix/,
  );
  const bridge = new MqttBridge(hub, "mqtt://127.0.0.1:1883");
  assert.match(bridge.controllerId, /^c-[0-9a-f]{24}$/);
});

test("AUTH_RESET during sys.info triggers fresh handshake and recovers; failed recovery marks offline", async () => {
  const broker = new MiniMqttBroker();
  const port = await broker.start();
  const url = `mqtt://127.0.0.1:${port}`;
  const agentClient = await connectAsync(url, { clientId: "fake-agent-reset" });
  const agent = new FakeAgent(agentClient);
  const hub = new ConsoleHub({ token: TOKEN });
  const bridge = new MqttBridge(hub, url, { prefix: PREFIX, controllerId: "c-reset1" });
  const offlineEvents = [];

  try {
    await agent.start();
    hub.onNodeOffline((n) => offlineEvents.push(n.nodeId));
    await bridge.start();

    // Agent sends AUTH_RESET in reply to the very first sys.info during activation.
    agent.resetOnFirstInfo.add("c-reset1");
    agent.publishStatus(true, true);

    const node = await hub.waitForNode(NODE_ID, 6000);
    assert.ok((agent.authInits.get("c-reset1") ?? 0) >= 2);
    assert.equal((await node.rpc("sys.ping", {})).active_tasks, 0);
    assert.deepEqual(offlineEvents, []);

    // Wait past AUTH_RESET_MIN_INTERVAL_MS (1s), then simulate agent losing session
    // and becoming unreachable for recovery handshake: AUTH_RESET must clear stale
    // active sid immediately and mark node offline after handshake fails.
    await new Promise((r) => setTimeout(r, 1100));
    agent.dropAuthInit.add("c-reset1");
    agent.sendAuthReset("c-reset1");
    await waitFor(() => offlineEvents.includes(NODE_ID), 8000);
    assert.equal(hub.getNode(NODE_ID).online, false);

    // Confirm hsInFlight is not wedged: once agent accepts AUTH_INIT again, online:true recovers.
    agent.dropAuthInit.delete("c-reset1");
    agent.publishStatus(true);
    await waitFor(() => hub.getNode(NODE_ID).online === true, 5000);
    assert.equal((await hub.getNode(NODE_ID).rpc("sys.ping", {})).active_tasks, 0);
  } finally {
    await bridge.stop().catch(() => {});
    await hub.close().catch(() => {});
    await endAsync(agentClient);
    await broker.stop();
  }
});

test("stop() aborts in-flight start() immediately and cleared timeout does not kill restarted bridge", async () => {
  const broker = new MiniMqttBroker();
  const port = await broker.start();
  const url = `mqtt://127.0.0.1:${port}`;
  const agentClient = await connectAsync(url, { clientId: "fake-agent-restart" });
  const agent = new FakeAgent(agentClient);
  const hub = new ConsoleHub({ token: TOKEN });
  const bridge = new MqttBridge(hub, url, {
    prefix: PREFIX,
    clientId: "bridge-restart-1",
    controllerId: "c-restart1",
  });

  try {
    await agent.start();
    agent.publishStatus(true, true);

    broker.holdConnack = true;
    const t0 = Date.now();
    const startP = bridge.start(350);
    const startErrP = startP.then(
      () => null,
      (err) => err,
    );

    await waitFor(() => broker.connects.includes("bridge-restart-1"), 2000, 20);
    await bridge.stop();
    const err = await startErrP;
    const elapsed = Date.now() - t0;

    assert.ok(err instanceof Error, "in-flight start() must reject when stop() is called");
    assert.match(err.message, /MQTT bridge stopped/);
    assert.ok(elapsed < 300, `stop() should abort start() immediately, took ${elapsed}ms`);

    // Restart the same bridge and wait past the old 350ms timeout: it must stay alive.
    broker.holdConnack = false;
    await bridge.start(5000);
    await new Promise((r) => setTimeout(r, 450));

    const node = await hub.waitForNode(NODE_ID, 5000);
    assert.equal((await node.rpc("sys.ping", {})).active_tasks, 0);
  } finally {
    await bridge.stop().catch(() => {});
    await hub.close().catch(() => {});
    await endAsync(agentClient);
    await broker.stop();
  }
});

test("concurrent start() uses a single MQTT client and waits for subscription completion", async () => {
  const broker = new MiniMqttBroker();
  const port = await broker.start();
  const url = `mqtt://127.0.0.1:${port}`;
  const hub = new ConsoleHub({ token: TOKEN });
  const bridge = new MqttBridge(hub, url, {
    prefix: PREFIX,
    clientId: "bridge-concurrent-1",
    controllerId: "c-conc1",
  });

  try {
    broker.holdSuback = true;
    let settled1 = false;
    let settled2 = false;
    let settled3 = false;

    const p1 = bridge.start(5000).then(() => {
      settled1 = true;
    });
    const p2 = bridge.start(5000).then(() => {
      settled2 = true;
    });

    await waitFor(
      () => broker.subscribes.some((s) => s.clientId === "bridge-concurrent-1"),
      3000,
      20,
    );

    // A third start() called after client is created but before SUBACK must also wait.
    const p3 = bridge.start(5000).then(() => {
      settled3 = true;
    });

    await new Promise((r) => setTimeout(r, 80));
    assert.equal(settled1, false);
    assert.equal(settled2, false);
    assert.equal(settled3, false);
    assert.equal(
      broker.connects.filter((id) => id === "bridge-concurrent-1").length,
      1,
      "concurrent start() must create only one MQTT client",
    );

    broker.holdSuback = false;
    broker.releaseSubacks();
    await Promise.all([p1, p2, p3]);
    assert.equal(settled1, true);
    assert.equal(settled2, true);
    assert.equal(settled3, true);
    assert.equal(broker.connects.filter((id) => id === "bridge-concurrent-1").length, 1);
  } finally {
    await bridge.stop().catch(() => {});
    await hub.close().catch(() => {});
    await broker.stop();
  }
});

test("broker disconnect fails stale in-flight RPC immediately and reconnect sends single SUBSCRIBE", async () => {
  const broker = new MiniMqttBroker();
  const port = await broker.start();
  const url = `mqtt://127.0.0.1:${port}`;
  const agentClient = await connectAsync(url, { clientId: "fake-agent-reconn" });
  const agent = new FakeAgent(agentClient);
  const hub = new ConsoleHub({ token: TOKEN });
  const bridge = new MqttBridge(hub, url, {
    prefix: PREFIX,
    clientId: "bridge-reconn-1",
    controllerId: "c-reconn1",
  });

  try {
    await agent.start();
    await bridge.start(5000);
    agent.publishStatus(true, true);

    const node = await hub.waitForNode(NODE_ID, 5000);
    assert.equal(
      broker.subscribes.filter((s) => s.clientId === "bridge-reconn-1").length,
      1,
    );

    // Keep an RPC in flight on the current MQTT session.
    agent.dropPings = true;
    const pingsBefore = agent.pingCount;
    const rpcStartedAt = Date.now();
    const inflightRpc = node.rpc("sys.ping", {}, { timeoutMs: 10_000 });
    const inflightErrP = inflightRpc.then(
      () => null,
      (err) => err,
    );
    await waitFor(() => agent.pingCount > pingsBefore, 3000, 20);

    // Drop the broker connection abruptly; stale RPC must fail immediately rather than hanging 10s.
    agent.dropPings = false;
    const initsBeforeDrop = agent.authInits.get("c-reconn1") ?? 0;
    assert.equal(broker.dropClient("bridge-reconn-1"), 1);

    const rpcErr = await inflightErrP;
    const failElapsed = Date.now() - rpcStartedAt;
    assert.ok(rpcErr instanceof Error, "stale RPC must reject on broker disconnect");
    assert.match(rpcErr.message, /MQTT broker disconnected/);
    assert.ok(failElapsed < 3000, `stale RPC failed too slowly (${failElapsed}ms)`);

    // Wait for automatic reconnect and fresh handshake, then verify single SUBSCRIBE per connect.
    await waitFor(() => (agent.authInits.get("c-reconn1") ?? 0) > initsBeforeDrop, 6000, 50);
    await waitFor(async () => {
      try {
        await node.rpc("sys.ping", {}, { timeoutMs: 500 });
        return true;
      } catch {
        return false;
      }
    }, 6000, 50);

    const bridgeSubs = broker.subscribes.filter((s) => s.clientId === "bridge-reconn-1");
    assert.equal(
      bridgeSubs.length,
      2,
      `expected 2 SUBSCRIBE packets (initial + single reconnect), got ${bridgeSubs.length}`,
    );
  } finally {
    await bridge.stop().catch(() => {});
    await hub.close().catch(() => {});
    await endAsync(agentClient);
    await broker.stop();
  }
});

test("stop() awaits in-flight liveness probe quickly and ignores post-stop close events", async () => {
  const broker = new MiniMqttBroker();
  const port = await broker.start();
  const url = `mqtt://127.0.0.1:${port}`;
  const agentClient = await connectAsync(url, { clientId: "fake-agent-probe-stop" });
  const agent = new FakeAgent(agentClient);
  const hub = new ConsoleHub({ token: TOKEN });
  const bridge = new MqttBridge(hub, url, {
    prefix: PREFIX,
    clientId: "bridge-probe-stop",
    controllerId: "c-pstop1",
  });

  try {
    await agent.start();
    await bridge.start(5000);
    agent.publishStatus(true, true);
    await hub.waitForNode(NODE_ID, 5000);

    // Trigger a liveness probe whose sys.ping is dropped (would otherwise wait 5s).
    agent.dropPings = true;
    const pingsBefore = agent.pingCount;
    agent.publishStatus(false);
    await waitFor(() => agent.pingCount > pingsBefore, 3000, 20);
    assert.equal(bridge.activeProbes.size, 1);

    const stopStart = Date.now();
    await bridge.stop();
    const stopElapsed = Date.now() - stopStart;

    assert.ok(stopElapsed < 2000, `stop() should not wait for probe timeout (${stopElapsed}ms)`);
    assert.equal(bridge.activeProbes.size, 0);
    assert.equal(bridge.inflightProbes.size, 0);

    // Wait briefly for any trailing close/offline events from mqtt.js: markAllOffline must not re-enter.
    const epochAfterStop = bridge.connectionEpoch;
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(bridge.brokerOffline, false);
    assert.equal(bridge.connectionEpoch, epochAfterStop);
  } finally {
    await bridge.stop().catch(() => {});
    await hub.close().catch(() => {});
    await endAsync(agentClient);
    await broker.stop();
  }
});

test("concurrent start() failure rejects all callers, resets state, and allows subsequent start()", async () => {
  const broker = new MiniMqttBroker();
  const port = await broker.start();
  const url = `mqtt://127.0.0.1:${port}`;
  const agentClient = await connectAsync(url, { clientId: "fake-agent-conc-fail" });
  const agent = new FakeAgent(agentClient);
  const hub = new ConsoleHub({ token: TOKEN });
  const bridge = new MqttBridge(hub, url, {
    prefix: PREFIX,
    clientId: "bridge-conc-fail-1",
    controllerId: "c-cfail1",
  });

  try {
    await agent.start();
    agent.publishStatus(true, true);

    broker.holdConnack = true;
    const p1 = bridge.start(200).then(
      () => null,
      (err) => err,
    );
    const p2 = bridge.start(200).then(
      () => null,
      (err) => err,
    );

    const [err1, err2] = await Promise.all([p1, p2]);
    assert.ok(err1 instanceof Error, "first concurrent start() must reject");
    assert.ok(err2 instanceof Error, "second concurrent start() must reject");
    assert.equal(bridge.started, false);
    assert.equal(bridge.client, undefined);
    assert.equal(bridge.startPromise, undefined);

    broker.holdConnack = false;
    broker.releaseConnacks();
    await bridge.start(5000);
    assert.equal(bridge.started, true);

    const node = await hub.waitForNode(NODE_ID, 5000);
    assert.equal((await node.rpc("sys.ping", {})).active_tasks, 0);
  } finally {
    await bridge.stop().catch(() => {});
    await hub.close().catch(() => {});
    await endAsync(agentClient);
    await broker.stop();
  }
});
