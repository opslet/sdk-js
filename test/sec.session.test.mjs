// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { test } from "node:test";
import WebSocket, { WebSocketServer } from "ws";
import {
  ConsoleHub,
  DirectClient,
  ErrorCode,
  makeEventEnvelope,
  makeRespOkEnvelope,
  OpsletError,
  parseEnvelope,
  sec,
  serializeEnvelope,
} from "../dist/index.js";
import { buildNodeTlsOptions } from "../dist/tls.js";
import { attachToServer } from "../dist/adapters/nodeHttp.js";
import { StreamMux } from "../dist/mux.js";

const TOKEN = "js-sec-test-token-777";

const isAllZero = (buf) => buf.every((b) => b === 0);

test("SecSession zeroizes keys and nonces on cancel, rekey, expiry, clearActive, and reset", () => {
  const token = Buffer.from(TOKEN, "utf8");
  const tokenSnap = Buffer.from(token);

  for (const encrypt of [false, true]) {
    const client = new sec.SecSession({ isAgent: false, encrypt });
    const agent = new sec.SecSession({ isAgent: true, encrypt });
    const t0 = 10_000;

    // 1. Repeated buildInit & cancelHandshake zeroize superseded/cancelled hsNonceInit
    client.buildInit(token, "ch:c2a", "node-z", t0);
    const hsNonce1 = client.hsNonceInit;
    assert.equal(hsNonce1.length, sec.SEC_NONCE_SIZE);
    assert.equal(isAllZero(hsNonce1), false);

    client.buildInit(token, "ch:c2a", "node-z", t0 + 1);
    assert.equal(isAllZero(hsNonce1), true, "superseded hsNonceInit must be zeroed");
    const hsNonce2 = client.hsNonceInit;
    assert.equal(isAllZero(hsNonce2), false);

    client.cancelHandshake();
    assert.equal(isAllZero(hsNonce2), true, "cancelled hsNonceInit must be zeroed");
    assert.equal(client.hsInFlight, false);

    // 2. First handshake & normal wrap/unwrap round-trip
    const init1 = client.buildInit(token, "ch:c2a", "node-z", t0 + 10);
    const hsNonceActive1 = client.hsNonceInit;
    const h1 = agent.handleInit(token, "ch:c2a", "ch:a2c", "ch", init1, {
      expectedNodeId: "node-z",
      activateIfIdle: false,
      nowMs: t0 + 10,
    });
    assert.ok(h1);

    // 2a. Forged sid in AUTH_RESP (valid sk MAC, mismatched sid) must fail without breaking handshake
    const rec1 = sec.peekRecord(h1.respPkt);
    const badSidResp = sec.sealRecord(
      sec.RecType.AUTH_RESP,
      rec1.sid + 1n,
      0n,
      token,
      "ch:a2c",
      rec1.payload,
      client.expectedVerAlg,
    );
    assert.equal(client.handleResp(token, "ch:a2c", "ch", badSidResp, t0 + 11), false);
    assert.equal(client.isReady, false);
    assert.equal(client.hsInFlight, true);

    // 2b. Genuine AUTH_RESP activates session and zeroizes hsNonceInit
    assert.equal(client.handleResp(token, "ch:a2c", "ch", h1.respPkt, t0 + 12), true);
    assert.equal(isAllZero(hsNonceActive1), true, "hsNonceInit must be zeroed after activation");
    const cKeys1 = client.active;
    const cNonce1 = client.activeNonceInit;
    assert.ok(cKeys1 && cNonce1);
    assert.equal(isAllZero(cKeys1.kC2a), false);
    assert.equal(isAllZero(cKeys1.kA2c), false);

    // Promote pending slot on agent via first data packet
    const aPending1 = agent.pendingSlots[0];
    const msg1 = client.wrapData(sec.RecType.DATA_CTRL, "ch:c2a", Buffer.from("hello-1"));
    const u1 = agent.unwrapData("ch:c2a", msg1.pkt, t0 + 13);
    assert.equal(u1.status, "ok");
    assert.equal(u1.payload.toString("utf8"), "hello-1");
    assert.equal(agent.active, aPending1.keys);

    // 3. Second handshake (rekey 1): cKeys1 moves to prev; still usable in grace window
    const init2 = client.buildInit(token, "ch:c2a", "node-z", t0 + 20);
    const h2 = agent.handleInit(token, "ch:c2a", "ch:a2c", "ch", init2, {
      expectedNodeId: "node-z",
      nowMs: t0 + 20,
    });
    assert.ok(h2);
    // Add an extra unused pending slot on agent to verify unselected slots get zeroed on promotion
    const initUnused = new sec.SecSession({ isAgent: false, encrypt }).buildInit(
      token,
      "ch:c2a",
      "node-z",
      t0 + 21,
    );
    const hUnused = agent.handleInit(token, "ch:c2a", "ch:a2c", "ch", initUnused, {
      expectedNodeId: "node-z",
      nowMs: t0 + 21,
    });
    assert.ok(hUnused);
    const unusedSlot = agent.pendingSlots[1];
    assert.ok(unusedSlot);

    assert.equal(client.handleResp(token, "ch:a2c", "ch", h2.respPkt, t0 + 22), true);
    assert.equal(isAllZero(cNonce1), true, "previous activeNonceInit must be zeroed on rekey");
    assert.equal(client.prev, cKeys1);
    assert.equal(isAllZero(cKeys1.kC2a), false, "prev keys stay live during grace window");
    const cKeys2 = client.active;

    // Agent sends an in-flight packet under session 1 before receiving session 2 data
    const inFlightFrom1 = agent.wrapData(sec.RecType.DATA_CTRL, "ch:a2c", Buffer.from("grace-1"));
    const uGrace = client.unwrapData("ch:a2c", inFlightFrom1.pkt, t0 + 23);
    assert.equal(uGrace.status, "ok");
    assert.equal(uGrace.payload.toString("utf8"), "grace-1");

    // Client sends session 2 data; agent promotes slot 2, moves session 1 to prev, and zeroes unused slot
    const msg2 = client.wrapData(sec.RecType.DATA_CTRL, "ch:c2a", Buffer.from("hello-2"));
    const u2 = agent.unwrapData("ch:c2a", msg2.pkt, t0 + 24);
    assert.equal(u2.status, "ok");
    assert.equal(u2.payload.toString("utf8"), "hello-2");
    assert.equal(isAllZero(unusedSlot.keys.kC2a), true, "unselected pending slot kC2a must be zeroed");
    assert.equal(isAllZero(unusedSlot.keys.kA2c), true, "unselected pending slot kA2c must be zeroed");
    assert.equal(isAllZero(unusedSlot.nonceInit), true, "unselected pending slot nonceInit must be zeroed");

    // 4. Third handshake (rekey 2): overwrites prev -> cKeys1 must be zeroed!
    const init3 = client.buildInit(token, "ch:c2a", "node-z", t0 + 30);
    const h3 = agent.handleInit(token, "ch:c2a", "ch:a2c", "ch", init3, {
      expectedNodeId: "node-z",
      nowMs: t0 + 30,
    });
    assert.ok(h3);
    assert.equal(client.handleResp(token, "ch:a2c", "ch", h3.respPkt, t0 + 31), true);
    assert.equal(isAllZero(cKeys1.kC2a), true, "evicted prev kC2a must be zeroed on next rekey");
    assert.equal(isAllZero(cKeys1.kA2c), true, "evicted prev kA2c must be zeroed on next rekey");
    assert.equal(client.prev, cKeys2);
    const cKeys3 = client.active;

    // 5. Advancing past PENDING_TTL_MS in unwrapData zeroes expired prev (cKeys2)
    const msg3 = client.wrapData(sec.RecType.DATA_CTRL, "ch:c2a", Buffer.from("hello-3"));
    assert.equal(agent.unwrapData("ch:c2a", msg3.pkt, t0 + 32).status, "ok");
    assert.equal(isAllZero(aPending1.keys.kC2a), true, "agent evicted prev kC2a must be zeroed");
    assert.equal(isAllZero(aPending1.keys.kA2c), true, "agent evicted prev kA2c must be zeroed");

    const reply3 = agent.wrapData(sec.RecType.DATA_CTRL, "ch:a2c", Buffer.from("reply-3"));
    const u3 = client.unwrapData("ch:a2c", reply3.pkt, t0 + 31 + sec.PENDING_TTL_MS + 1);
    assert.equal(u3.status, "ok");
    assert.equal(u3.payload.toString("utf8"), "reply-3");
    assert.equal(isAllZero(cKeys2.kC2a), true, "expired prev kC2a must be zeroed");
    assert.equal(isAllZero(cKeys2.kA2c), true, "expired prev kA2c must be zeroed");

    // 6. clearActive() zeroes active + activeNonceInit while preserving in-flight handshake
    client.buildInit(token, "ch:c2a", "node-z", t0 + 50);
    const cNonce3 = client.activeNonceInit;
    const hsLive = client.hsNonceInit;
    client.clearActive();
    assert.equal(isAllZero(cKeys3.kC2a), true, "clearActive must zero active kC2a");
    assert.equal(isAllZero(cKeys3.kA2c), true, "clearActive must zero active kA2c");
    assert.equal(isAllZero(cNonce3), true, "clearActive must zero activeNonceInit");
    assert.equal(client.hsInFlight, true);
    assert.equal(isAllZero(hsLive), false, "clearActive must preserve in-flight hsNonceInit");

    // 7. reset() zeroes remaining handshake, pending slots, active, and seenInitNonces
    const seenCopies = [...agent.seenInitNonces];
    const agentActive = agent.active;
    const agentActiveNonce = agent.activeNonceInit;
    const agentPrev = agent.prev;
    client.reset();
    agent.reset();
    assert.equal(isAllZero(hsLive), true, "reset must zero hsNonceInit");
    assert.equal(isAllZero(agentActive.kC2a), true, "reset must zero agent active kC2a");
    assert.equal(isAllZero(agentActive.kA2c), true, "reset must zero agent active kA2c");
    assert.equal(isAllZero(agentActiveNonce), true, "reset must zero agent activeNonceInit");
    assert.equal(isAllZero(agentPrev.kC2a), true, "reset must zero agent prev kC2a");
    for (const sn of seenCopies) {
      assert.equal(isAllZero(sn), true, "reset must zero seenInitNonces");
    }
  }

  // Caller-owned token Buffer must remain completely untouched
  assert.deepEqual(token, tokenSnap);
});

test("crypto helpers preserve caller input Buffers and keep outputs intact", () => {
  const skBuf = Buffer.from("caller-secret-key-buffer-12345", "utf8");
  const skSnap = Buffer.from(skBuf);
  const prk = crypto.randomBytes(32);
  const prkSnap = Buffer.from(prk);
  const info = Buffer.from("opslet-test-info", "utf8");
  const infoSnap = Buffer.from(info);
  const nonceInit = crypto.randomBytes(sec.SEC_NONCE_SIZE);
  const nonceInitSnap = Buffer.from(nonceInit);
  const nonceResp = crypto.randomBytes(sec.SEC_NONCE_SIZE);
  const nonceRespSnap = Buffer.from(nonceResp);
  const salt = crypto.randomBytes(sec.SEC_NONCE_SIZE);
  const saltSnap = Buffer.from(salt);

  const okm = sec.hkdfExpand(prk, info, 44);
  assert.equal(okm.length, 44);
  assert.equal(isAllZero(okm), false);
  assert.deepEqual(prk, prkSnap);
  assert.deepEqual(info, infoSnap);

  const skDerived = sec.deriveSessionKeys(skBuf, nonceInit, nonceResp, "ch-1", true);
  assert.equal(skDerived.kC2a.length, 32);
  assert.equal(skDerived.kA2c.length, 32);
  assert.equal(isAllZero(skDerived.kC2a), false);
  assert.equal(isAllZero(skDerived.kA2c), false);
  assert.deepEqual(skBuf, skSnap);
  assert.deepEqual(nonceInit, nonceInitSnap);
  assert.deepEqual(nonceResp, nonceRespSnap);

  const reqNonce = sec.genNonceHex();
  const respNonce = sec.genNonceHex();
  const reqK = sec.deriveHttpReqKey(skBuf, "node-a", reqNonce);
  const respK = sec.deriveHttpRespKey(skBuf, "node-a", reqNonce, respNonce);
  assert.equal(isAllZero(reqK.key), false);
  assert.equal(isAllZero(respK.key), false);
  const reqKeySnap = Buffer.from(reqK.key);
  const reqNonceSnap = Buffer.from(reqK.nonce);
  const pt = Buffer.from("encrypted-http-body-payload", "utf8");
  const ct = sec.chacha20Xor(reqK.key, reqK.nonce, pt);
  assert.deepEqual(sec.chacha20Xor(reqK.key, reqK.nonce, ct), pt);
  assert.deepEqual(reqK.key, reqKeySnap, "chacha20Xor must not mutate caller key");
  assert.deepEqual(reqK.nonce, reqNonceSnap, "chacha20Xor must not mutate caller nonce");

  const statusPlain = Buffer.from('{"online":true,"node_id":"node-a"}', "utf8");
  const statusPlainSnap = Buffer.from(statusPlain);
  const sealed = sec.sealMqttStatus(skBuf, "opslet/node-a/status", statusPlain, salt);
  const opened = sec.openMqttStatus(skBuf, "opslet/node-a/status", sealed);
  assert.deepEqual(opened, statusPlainSnap);
  assert.deepEqual(skBuf, skSnap, "seal/openMqttStatus must not mutate caller sk Buffer");
  assert.deepEqual(salt, saltSnap, "sealMqttStatus must not mutate caller salt Buffer");
  assert.deepEqual(statusPlain, statusPlainSnap);
});

test("DirectClient.close, MqttBridge cleanup, and nodeHttp reverse WS close call SecSession.reset", async () => {
  // 1. DirectClient.close() resets wsSec
  const client = new DirectClient("ws://127.0.0.1:1", TOKEN, { transport: "ws", encrypt: true });
  const fakeClientSec = new sec.SecSession({ isAgent: false, encrypt: true });
  const fakeAgentSec = new sec.SecSession({ isAgent: true, encrypt: true });
  const initPkt = fakeClientSec.buildInit(TOKEN, "ws-dir:c2a", "");
  const hs = fakeAgentSec.handleInit(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", initPkt, {
    activateIfIdle: true,
  });
  assert.equal(fakeClientSec.handleResp(TOKEN, "ws-dir:a2c", "ws-dir", hs.respPkt), true);
  const clientKeys = fakeClientSec.active;
  client.wsSec = fakeClientSec;
  await client.close();
  assert.equal(isAllZero(clientKeys.kC2a), true, "DirectClient.close must reset wsSec");
  assert.equal(isAllZero(clientKeys.kA2c), true, "DirectClient.close must reset wsSec");
  fakeAgentSec.reset();

  // 2. MqttBridge.stop() and ensureSecSession() mode switch reset SecSession
  const { MqttBridge } = await import("../dist/index.js");
  const hub = new ConsoleHub({ token: TOKEN });
  const bridge = new MqttBridge(hub, "mqtt://127.0.0.1:1");
  const mSec1 = bridge.ensureSecSession("node-m", false);
  const mAgent = new sec.SecSession({ isAgent: true, encrypt: false });
  const mInit = mSec1.buildInit(TOKEN, bridge.aadCtrlDown("node-m"), "node-m");
  const mHs = mAgent.handleInit(
    TOKEN,
    bridge.aadCtrlDown("node-m"),
    bridge.aadCtrlUp("node-m"),
    bridge.channelId("node-m"),
    mInit,
    { expectedNodeId: "node-m", activateIfIdle: true },
  );
  assert.equal(
    mSec1.handleResp(TOKEN, bridge.aadCtrlUp("node-m"), bridge.channelId("node-m"), mHs.respPkt),
    true,
  );
  const mKeys1 = mSec1.active;
  // Mode flip false -> true replaces session and must reset mSec1
  const mSec2 = bridge.ensureSecSession("node-m", true);
  assert.notEqual(mSec2, mSec1);
  assert.equal(isAllZero(mKeys1.kC2a), true, "ensureSecSession mode change must reset replaced SecSession");
  assert.equal(isAllZero(mKeys1.kA2c), true, "ensureSecSession mode change must reset replaced SecSession");
  mSec2.buildInit(TOKEN, bridge.aadCtrlDown("node-m"), "node-m");
  const mHsNonce2 = mSec2.hsNonceInit;
  await bridge.stop();
  assert.equal(isAllZero(mHsNonce2), true, "MqttBridge.stop must reset remaining SecSessions");
  mAgent.reset();

  // 3. nodeHttp reverse WS close calls SecSession.reset() on the server-side session
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  let serverResetCount = 0;
  const origReset = sec.SecSession.prototype.reset;
  sec.SecSession.prototype.reset = function patchedReset() {
    if (!this.isAgent) serverResetCount += 1;
    return origReset.call(this);
  };
  try {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws?node_id=node-ws-reset`);
    await new Promise((resolve, reject) => {
      ws.once("open", resolve);
      ws.once("error", reject);
    });
    const wsAgent = new sec.SecSession({ isAgent: true, encrypt: false });
    const aInit = wsAgent.buildInit(TOKEN, "ws-rev:a2c:node-ws-reset", "node-ws-reset");
    const respBuf = await new Promise((resolve, reject) => {
      ws.once("message", (d) => resolve(Buffer.isBuffer(d) ? d : Buffer.from(d)));
      ws.once("error", reject);
      ws.send(aInit, { binary: true });
    });
    assert.equal(
      wsAgent.handleResp(TOKEN, "ws-rev:c2a:node-ws-reset", "ws-rev:node-ws-reset", respBuf),
      true,
    );
    ws.close();
    await new Promise((resolve) => ws.once("close", resolve));
    // Allow microtasks / chain.finally to settle
    await new Promise((resolve) => setTimeout(resolve, 30));
    assert.equal(serverResetCount >= 1, true, "nodeHttp reverse WS close must call SecSession.reset()");
    wsAgent.reset();
  } finally {
    sec.SecSession.prototype.reset = origReset;
    await attached.detach();
    await new Promise((r) => server.close(r));
    await hub.close();
  }
});

test("HttpNonceCache.evictEntryAndUpdateFloor overwrites expired floor instead of resurrecting stale minReqTsMs", () => {
  const nonceHex = (i) => i.toString(16).padStart(32, "0");
  const cache = new sec.HttpNonceCache(64, 1000, 64, 64);

  // Scope A: existing floor is expired at boundary (floorExpiresMs === now)
  assert.equal(cache.checkAndAdd("scope-a", nonceHex(1), 10_000, 2000, 20_000), true);
  cache.floors.set("scope-a", { minReqTsMs: 50_000, floorExpiresMs: 2000 });

  const entriesA = cache.scopes.get("scope-a");
  const victimA = entriesA.get(nonceHex(1));
  cache.evictEntryAndUpdateFloor("scope-a", entriesA, nonceHex(1), victimA, 2000);

  assert.deepEqual(cache.floors.get("scope-a"), {
    minReqTsMs: 10_001,
    floorExpiresMs: 3000,
  });
  // Requests below new floor are still rejected; requests at/above new floor succeed (not blocked by stale 50_000)
  assert.equal(cache.checkAndAdd("scope-a", nonceHex(2), 10_000, 2500, 20_000), false);
  assert.equal(cache.checkAndAdd("scope-a", nonceHex(3), 10_001, 2500, 20_000), true);

  // Scope B: unexpired floor (floorExpiresMs > now) still merges by taking max
  assert.equal(cache.checkAndAdd("scope-b", nonceHex(4), 10_000, 2000, 20_000), true);
  cache.floors.set("scope-b", { minReqTsMs: 40_000, floorExpiresMs: 2500 });

  const entriesB = cache.scopes.get("scope-b");
  const victimB = entriesB.get(nonceHex(4));
  cache.evictEntryAndUpdateFloor("scope-b", entriesB, nonceHex(4), victimB, 2000);

  assert.deepEqual(cache.floors.get("scope-b"), {
    minReqTsMs: 40_000,
    floorExpiresMs: 3000,
  });
  assert.equal(cache.checkAndAdd("scope-b", nonceHex(5), 39_999, 2500, 50_000), false);
  assert.equal(cache.checkAndAdd("scope-b", nonceHex(6), 40_000, 2500, 50_000), true);
});

test("HttpNonceCache handles floor expiry, clock-rollback re-eviction, and maxFloors expired-floor pruning", () => {
  const nonceHex = (i) => i.toString(16).padStart(32, "0");
  const cache = new sec.HttpNonceCache(64, 1000, 64, 1);

  // Fill scope-a with high-timestamp entries and trigger eviction -> floor { minReqTsMs: 50_001, floorExpiresMs: 1100 }
  for (let i = 0; i < 64; i++) {
    assert.equal(cache.checkAndAdd("scope-a", nonceHex(i), 50_000, 100, 60_000), true);
  }
  assert.equal(cache.checkAndAdd("scope-a", nonceHex(64), 50_001, 200, 60_000), true);
  assert.equal(cache.checkAndAdd("scope-a", nonceHex(65), 50_000, 500, 60_000), false);

  // Advance past old floor & entry expiry, simulate wall-clock rollback, fill and evict lower-timestamp entries
  for (let i = 100; i < 164; i++) {
    assert.equal(cache.checkAndAdd("scope-a", nonceHex(i), 10_000, 1600, 20_000), true);
  }
  assert.equal(cache.checkAndAdd("scope-a", nonceHex(164), 10_001, 1700, 20_000), true);

  assert.equal(cache.checkAndAdd("scope-a", nonceHex(165), 10_000, 1800, 20_000), false);
  assert.equal(cache.checkAndAdd("scope-a", nonceHex(166), 10_002, 1800, 20_000), true);

  // Advance past scope-a's floor expiry without touching scope-a; scope-b eviction must prune stale floor under maxFloors=1
  for (let i = 200; i < 264; i++) {
    assert.equal(cache.checkAndAdd("scope-b", nonceHex(i), 25_000, 3000, 30_000), true);
  }
  assert.equal(cache.checkAndAdd("scope-b", nonceHex(264), 25_001, 3100, 30_000), true);
  assert.equal(cache.floors.has("scope-a"), false);
  assert.equal(cache.checkAndAdd("scope-b", nonceHex(265), 25_000, 3150, 30_000), false);
  assert.equal(cache.checkAndAdd("scope-b", nonceHex(266), 25_002, 3150, 30_000), true);
});

test("sec record layer validation, openMqttStatus overlong topic, deriveHttp*Key parity, and StreamMux stream_id", async () => {
  // 1. verifyRecordMac must reject empty key (fail-closed, even against forged HMAC with empty key).
  const emptyKey = Buffer.alloc(0);
  const forgedHdr = Buffer.alloc(sec.SEC_HDR_SIZE);
  forgedHdr[0] = 0x4f;
  forgedHdr[1] = 0x53;
  forgedHdr[2] = sec.SEC_VER_ALG;
  forgedHdr[3] = sec.RecType.DATA_CTRL;
  forgedHdr.writeBigUInt64BE(1n, 4);
  forgedHdr.writeBigUInt64BE(1n, 12);
  const aadStr = "ws-dir:c2a";
  const aadLenBuf = Buffer.alloc(2);
  aadLenBuf.writeUInt16BE(Buffer.byteLength(aadStr, "utf8"), 0);
  const forgedMac = crypto
    .createHmac("sha256", emptyKey)
    .update(aadLenBuf)
    .update(Buffer.from(aadStr, "utf8"))
    .update(forgedHdr)
    .digest()
    .subarray(0, sec.SEC_MAC_SIZE);
  const forgedPkt = Buffer.concat([forgedHdr, forgedMac]);
  assert.equal(sec.verifyRecordMac(forgedPkt, emptyKey, aadStr), false);

  // 2. peekRecord allows RecType.STATUS only on AEAD (0x12) and rejects on plaintext MAC (0x11).
  const statusPkt = sec.sealMqttStatus(TOKEN, "opslet/node-1/status", '{"online":true}');
  const peekedStatus = sec.peekRecord(statusPkt);
  assert.ok(peekedStatus, "peekRecord must accept AEAD RecType.STATUS");
  assert.equal(peekedStatus.verAlg, sec.SEC_VER_ALG_AEAD);
  assert.equal(peekedStatus.flags, sec.RecType.STATUS);
  const statusV11 = Buffer.from(statusPkt);
  statusV11[2] = sec.SEC_VER_ALG;
  assert.equal(sec.peekRecord(statusV11), null, "peekRecord must reject non-AEAD RecType.STATUS");

  // 3. unwrapData must not misreport ver_mismatch for malformed OS packets and must zero flags/sid.
  const sessPlain = new sec.SecSession({ isAgent: false, encrypt: false });
  const makeRawRec = (verAlg, flags, sid, seq) => {
    const b = Buffer.alloc(sec.SEC_OVERHEAD + 4);
    b[0] = 0x4f;
    b[1] = 0x53;
    b[2] = verAlg;
    b[3] = flags;
    b.writeBigUInt64BE(sid, 4);
    b.writeBigUInt64BE(seq, 12);
    return b;
  };
  for (const badPkt of [
    makeRawRec(0x99, sec.RecType.DATA_CTRL, 1n, 1n), // unknown version byte
    makeRawRec(sec.SEC_VER_ALG_AEAD, 0x07, 1n, 1n), // invalid flags
    makeRawRec(sec.SEC_VER_ALG_AEAD, 0x00, 1n, 1n), // invalid flags 0
    statusPkt, // RecType.STATUS (not DATA_CTRL/DATA_FRAME)
    makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.AUTH_INIT, 0n, 0n), // non-data rec type
    makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_CTRL, 0n, 1n), // sid == 0
    makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_FRAME, 1n, 0n), // seq == 0
  ]) {
    const res = sessPlain.unwrapData("ws-dir:a2c", badPkt);
    assert.equal(res.status, "err");
    assert.equal(res.flags, 0);
    assert.equal(res.sid, 0n);
  }
  for (const flag of [sec.RecType.DATA_CTRL, sec.RecType.DATA_FRAME]) {
    const oppositeValid = makeRawRec(sec.SEC_VER_ALG_AEAD, flag, 42n, 7n);
    const res = sessPlain.unwrapData("ws-dir:a2c", oppositeValid);
    assert.equal(res.status, "ver_mismatch");
    assert.equal(res.flags, 0);
    assert.equal(res.sid, 0n);
  }

  // 4. openMqttStatus returns null (no throw) for overlong statusTopic (> 65523 UTF-8 bytes).
  const overlongAscii = "a".repeat(65524);
  const overlongUtf8 = "中".repeat(21842); // 65526 UTF-8 bytes
  assert.equal(sec.openMqttStatus(TOKEN, overlongAscii, statusPkt), null);
  assert.equal(sec.openMqttStatus(TOKEN, overlongUtf8, statusPkt), null);

  // 5. deriveHttpReqKey / deriveHttpRespKey new parameter order (sk, nodeId, reqNonceHex[, respNonceHex]).
  const reqNonce = "0123456789abcdef0123456789abcdef";
  const respNonce = "fedcba9876543210fedcba9876543210";
  const reqDerived = sec.deriveHttpReqKey(TOKEN, "node-x", reqNonce);
  const expectedReqPrk = sec.hkdfExtract(Buffer.from(reqNonce, "hex"), Buffer.from(TOKEN, "utf8"));
  const expectedReqOkm = sec.hkdfExpand(expectedReqPrk, Buffer.from("opslet-http-enc-req-v1|node-x", "utf8"), 44);
  assert.deepEqual(reqDerived.key, expectedReqOkm.subarray(0, 32));
  assert.deepEqual(reqDerived.nonce, expectedReqOkm.subarray(32, 44));

  const respDerived = sec.deriveHttpRespKey(TOKEN, "node-x", reqNonce, respNonce);
  const expectedRespPrk = sec.hkdfExtract(
    Buffer.concat([Buffer.from(reqNonce, "hex"), Buffer.from(respNonce, "hex")]),
    Buffer.from(TOKEN, "utf8"),
  );
  const expectedRespOkm = sec.hkdfExpand(
    expectedRespPrk,
    Buffer.from("opslet-http-enc-resp-v1|node-x", "utf8"),
    44,
  );
  assert.deepEqual(respDerived.key, expectedRespOkm.subarray(0, 32));
  assert.deepEqual(respDerived.nonce, expectedRespOkm.subarray(32, 44));
  // Swapped legacy order (sk, reqNonce, "node-x") must throw on invalid reqNonceHex.
  assert.throws(() => sec.deriveHttpReqKey(TOKEN, reqNonce, "node-x"), /reqNonceHex/);

  // 6. StreamMux rejects non-uint32 / fractional / Infinity / non-number stream_id values.
  const mux = new StreamMux({});
  for (const badSid of [0, -1, 1.5, Number.POSITIVE_INFINITY, Number.NaN, 0x100000000, "1", true, null]) {
    const ev = makeEventEnvelope("exec.exit", { stream_id: badSid, exit_code: 0 });
    assert.equal(await mux.deliverEvent(ev), false);
    await mux.dispatchEvent(ev);
  }
  assert.equal(mux.earlyEvents.size, 0, "invalid stream_id must fall back to 0 and not buffer early events");
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { stream_id: 0xffffffff, exit_code: 0 }));
  assert.equal(mux.earlyEvents.has(0xffffffff), true, "valid uint32 max stream_id should be accepted");
});

test("WS active sessions ignore malformed OS packets and STATUS frames without 4401, but close 4401 on valid opposite-mode data record", async () => {
  const makeRawRec = (verAlg, flags, sid, seq) => {
    const b = Buffer.alloc(sec.SEC_OVERHEAD + 4);
    b[0] = 0x4f;
    b[1] = 0x53;
    b[2] = verAlg;
    b[3] = flags;
    b.writeBigUInt64BE(sid, 4);
    b.writeBigUInt64BE(seq, 12);
    return b;
  };
  const statusPkt = sec.sealMqttStatus(TOKEN, "opslet/ws-node/status", '{"online":true}');

  // A. Reverse WS (nodeHttp)
  const hub = new ConsoleHub({ token: TOKEN });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const nodeId = "ws-malformed-node";
    const txAad = `ws-rev:a2c:${nodeId}`;
    const rxAad = `ws-rev:c2a:${nodeId}`;
    const channelId = `ws-rev:${nodeId}`;
    const agentSec = new sec.SecSession({ isAgent: true, encrypt: false });
    const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": nodeId },
    });
    const inbox = [];
    const waiters = [];
    let closeCode = null;
    const closeDone = new Promise((resolve) => {
      ws.on("close", (code) => {
        closeCode = code;
        resolve(code);
      });
    });
    ws.on("message", (data) => {
      const b = Buffer.from(data);
      const w = waiters.shift();
      if (w) w(b);
      else inbox.push(b);
    });
    const nextMsg = () =>
      inbox.length > 0
        ? Promise.resolve(inbox.shift())
        : new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error("ws timeout")), 3000);
            waiters.push((b) => {
              clearTimeout(t);
              resolve(b);
            });
          });
    await new Promise((resolve, reject) => {
      ws.once("open", resolve);
      ws.once("error", reject);
    });
    ws.send(agentSec.buildInit(TOKEN, txAad, nodeId), { binary: true });
    assert.equal(agentSec.handleResp(TOKEN, rxAad, channelId, await nextMsg()), true);
    const helloEnv = makeEventEnvelope("sys.hello", { node: { node_id: nodeId } });
    ws.send(agentSec.wrapData(sec.RecType.DATA_CTRL, txAad, Buffer.from(serializeEnvelope(helloEnv), "utf8")).pkt, {
      binary: true,
    });
    await hub.waitForNode(nodeId, 3000);
    const node = hub.getNode(nodeId);

    // Send malformed OS packets & MQTT STATUS: must NOT close 4401.
    for (const pkt of [
      makeRawRec(0x99, sec.RecType.DATA_CTRL, 1n, 1n),
      statusPkt,
      makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_CTRL, 0n, 1n),
      makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_FRAME, 1n, 0n),
    ]) {
      ws.send(pkt, { binary: true });
    }
    const pingP = node.ping(3000);
    const pingWire = await nextMsg();
    const unPing = agentSec.unwrapData(rxAad, pingWire);
    assert.equal(unPing.status, "ok");
    const reqObj = parseEnvelope(unPing.payload.toString("utf8"));
    ws.send(
      agentSec.wrapData(
        sec.RecType.DATA_CTRL,
        txAad,
        Buffer.from(serializeEnvelope(makeRespOkEnvelope(reqObj.id, "sys.ping", { pong: true })), "utf8"),
      ).pkt,
      { binary: true },
    );
    assert.equal((await pingP).pong, true);
    assert.equal(closeCode, null, "malformed OS packets must not close reverse WS");

    // Valid opposite-mode data record must trigger 4401 close.
    ws.send(makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_CTRL, 99n, 1n), { binary: true });
    assert.equal(await closeDone, 4401);
  } finally {
    await attached.detach();
    await hub.close();
    await new Promise((r) => server.close(r));
  }

  // B. Direct WS (DirectClient)
  const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  await new Promise((r) => wss.once("listening", r));
  const wsPort = wss.address().port;
  let serverWs = null;
  let serverCloseCode = null;
  let serverCloseResolve;
  const serverCloseDone = new Promise((r) => {
    serverCloseResolve = r;
  });
  const agentSec = new sec.SecSession({ isAgent: true, encrypt: false });
  wss.on("connection", (ws) => {
    serverWs = ws;
    ws.on("close", (code) => {
      serverCloseCode = code;
      serverCloseResolve(code);
    });
    ws.on("message", (data) => {
      const buf = Buffer.from(data);
      const rec = sec.peekRecord(buf);
      if (rec && rec.flags === sec.RecType.AUTH_INIT) {
        const hs = agentSec.handleInit(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", buf, {
          activateIfIdle: true,
        });
        assert.ok(hs);
        ws.send(hs.respPkt, { binary: true });
        return;
      }
      const un = agentSec.unwrapData("ws-dir:c2a", buf);
      if (un.status === "ok" && un.flags === sec.RecType.DATA_CTRL) {
        const req = parseEnvelope(un.payload.toString("utf8"));
        const resp = makeRespOkEnvelope(req.id, req.op, { pong: true });
        ws.send(
          agentSec.wrapData(sec.RecType.DATA_CTRL, "ws-dir:a2c", Buffer.from(serializeEnvelope(resp), "utf8")).pkt,
          { binary: true },
        );
      }
    });
  });

  const client = new DirectClient(`ws://127.0.0.1:${wsPort}`, TOKEN, {
    transport: "ws",
    encrypt: false,
  });
  try {
    await client.connect();
    for (const pkt of [
      makeRawRec(0x99, sec.RecType.DATA_CTRL, 1n, 1n),
      statusPkt,
      makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_CTRL, 0n, 1n),
      makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_FRAME, 1n, 0n),
    ]) {
      serverWs.send(pkt, { binary: true });
    }
    const pingRes = await client.ping(3000);
    assert.equal(pingRes.pong, true);
    assert.equal(serverCloseCode, null, "malformed OS packets must not close direct WS");

    serverWs.send(makeRawRec(sec.SEC_VER_ALG_AEAD, sec.RecType.DATA_CTRL, 99n, 1n), { binary: true });
    assert.equal(await serverCloseDone, 4401);
  } finally {
    await client.close();
    await new Promise((r) => wss.close(r));
  }
});

test("DirectClient WS handshake and rekey AUTH_RESP mode mismatch requires non-zero sid", async () => {
  const makeRec = (verAlg, flags, sid, seq, payloadLen = 32) => {
    const b = Buffer.alloc(sec.SEC_OVERHEAD + payloadLen);
    b[0] = 0x4f;
    b[1] = 0x53;
    b[2] = verAlg;
    b[3] = flags;
    b.writeBigUInt64BE(sid, 4);
    b.writeBigUInt64BE(seq, 12);
    return b;
  };
  const statusPkt = sec.sealMqttStatus(TOKEN, "opslet/ws-dir/status", '{"online":true}');

  // A. Direct WS Handshake (performWsHandshake)
  let replyPacket = Buffer.alloc(0);
  const hsWss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  await new Promise((r) => hsWss.once("listening", r));
  const hsPort = hsWss.address().port;
  hsWss.on("connection", (ws) => {
    ws.once("message", () => {
      ws.send(replyPacket, { binary: true });
    });
  });

  try {
    // Valid opposite-version AUTH_RESP (sid != 0, seq == 0) reports "encryption mode mismatch".
    for (const { encrypt, oppositeVer } of [
      { encrypt: false, oppositeVer: sec.SEC_VER_ALG_AEAD },
      { encrypt: true, oppositeVer: sec.SEC_VER_ALG },
    ]) {
      replyPacket = makeRec(oppositeVer, sec.RecType.AUTH_RESP, 0x1234n, 0n);
      const client = new DirectClient(`ws://127.0.0.1:${hsPort}`, TOKEN, {
        transport: "ws",
        encrypt,
        timeoutMs: 1000,
      });
      try {
        await assert.rejects(
          () => client.connect(),
          (err) =>
            err instanceof OpsletError &&
            err.code === ErrorCode.UNAUTHORIZED &&
            err.msg === "encryption mode mismatch",
        );
      } finally {
        await client.close();
      }
    }

    // Malformed AUTH_RESP (sid == 0, seq == 0), unknown version byte, or RecType.STATUS
    // must NOT misreport "encryption mode mismatch".
    const nonMismatchReplies = [
      { label: "sid=0 opposite AUTH_RESP", pkt: makeRec(sec.SEC_VER_ALG_AEAD, sec.RecType.AUTH_RESP, 0n, 0n) },
      { label: "unknown verAlg", pkt: makeRec(0x99, sec.RecType.AUTH_RESP, 0x1234n, 0n) },
      { label: "RecType.STATUS", pkt: statusPkt },
    ];
    for (const { label, pkt } of nonMismatchReplies) {
      replyPacket = pkt;
      const client = new DirectClient(`ws://127.0.0.1:${hsPort}`, TOKEN, {
        transport: "ws",
        encrypt: false,
        timeoutMs: 1000,
      });
      try {
        await assert.rejects(
          () => client.connect(),
          (err) =>
            err instanceof OpsletError &&
            err.code === ErrorCode.UNAUTHORIZED &&
            !/encryption mode mismatch/i.test(err.msg),
          `handshake case '${label}' must not misreport encryption mode mismatch`,
        );
      } finally {
        await client.close();
      }
    }
  } finally {
    await new Promise((r) => hsWss.close(r));
  }

  // B. Direct WS Rekey (attachWsHandlers)
  const runRekeyScenario = async (rekeyReplyPkt, prePackets = []) => {
    const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
    await new Promise((r) => wss.once("listening", r));
    const wsPort = wss.address().port;
    const agentSec = new sec.SecSession({ isAgent: true, encrypt: false });
    let initCount = 0;
    let serverWs = null;
    let closeInfo = null;
    let resolveClose;
    const closeDone = new Promise((r) => {
      resolveClose = r;
    });
    let resolveSecondInit;
    const secondInitSeen = new Promise((r) => {
      resolveSecondInit = r;
    });

    wss.on("connection", (ws) => {
      serverWs = ws;
      ws.on("close", (code, reasonBuf) => {
        closeInfo = { code, reason: Buffer.from(reasonBuf).toString("utf8") };
        resolveClose(closeInfo);
      });
      ws.on("message", (data) => {
        const buf = Buffer.from(data);
        const rec = sec.peekRecord(buf);
        if (rec && rec.flags === sec.RecType.AUTH_INIT) {
          initCount += 1;
          if (initCount === 1) {
            const hs = agentSec.handleInit(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", buf, {
              activateIfIdle: true,
            });
            assert.ok(hs);
            ws.send(hs.respPkt, { binary: true });
          } else {
            resolveSecondInit();
          }
          return;
        }
        const un = agentSec.unwrapData("ws-dir:c2a", buf);
        if (un.status === "ok" && un.flags === sec.RecType.DATA_CTRL) {
          const req = parseEnvelope(un.payload.toString("utf8"));
          const resp = makeRespOkEnvelope(req.id, req.op, { pong: true });
          ws.send(
            agentSec.wrapData(sec.RecType.DATA_CTRL, "ws-dir:a2c", Buffer.from(serializeEnvelope(resp), "utf8")).pkt,
            { binary: true },
          );
        }
      });
    });

    const client = new DirectClient(`ws://127.0.0.1:${wsPort}`, TOKEN, {
      transport: "ws",
      encrypt: false,
      timeoutMs: 2000,
    });
    try {
      await client.connect();
      await client.maybeStartWsRekey(client.ws, client.wsSec);
      await secondInitSeen;
      assert.equal(client.wsSec.hsInFlight, true);

      if (prePackets.length > 0) {
        for (const p of prePackets) {
          serverWs.send(p, { binary: true });
        }
        const pingRes = await client.ping(2000);
        assert.equal(pingRes.pong, true);
        assert.equal(closeInfo, null, "unknown verAlg / STATUS must not close WS during rekey");
      }

      serverWs.send(rekeyReplyPkt, { binary: true });
      return await closeDone;
    } finally {
      await client.close();
      await new Promise((r) => wss.close(r));
    }
  };

  // B1. Unknown version byte & STATUS are ignored during rekey; valid opposite-version AUTH_RESP (sid != 0)
  // closes with 4401 "encryption mode mismatch".
  const mismatchClose = await runRekeyScenario(
    makeRec(sec.SEC_VER_ALG_AEAD, sec.RecType.AUTH_RESP, 0x2222n, 0n),
    [makeRec(0x99, sec.RecType.AUTH_RESP, 0x2222n, 0n), statusPkt],
  );
  assert.equal(mismatchClose.code, 4401);
  assert.equal(mismatchClose.reason, "encryption mode mismatch");

  // B2. Malformed AUTH_RESP (sid == 0, seq == 0) with opposite version during rekey
  // closes as "invalid rekey response", NOT "encryption mode mismatch".
  const malformedClose = await runRekeyScenario(
    makeRec(sec.SEC_VER_ALG_AEAD, sec.RecType.AUTH_RESP, 0n, 0n),
  );
  assert.equal(malformedClose.code, 4401);
  assert.equal(malformedClose.reason, "invalid rekey response");
});

test("buildNodeTlsOptions ignores ca when rejectUnauthorized is false while preserving mTLS options", () => {
  assert.deepEqual(buildNodeTlsOptions(undefined), {});

  assert.throws(
    () => buildNodeTlsOptions({ cert: "CERT" }),
    /tls\.cert and tls\.key must be provided together/,
  );
  assert.throws(
    () => buildNodeTlsOptions({ key: "KEY" }),
    /tls\.cert and tls\.key must be provided together/,
  );

  // When rejectUnauthorized is omitted or true, ca is preserved.
  assert.deepEqual(buildNodeTlsOptions({ ca: "CA-PEM" }), { ca: "CA-PEM" });
  assert.deepEqual(
    buildNodeTlsOptions({ ca: "CA-PEM", rejectUnauthorized: true }),
    { ca: "CA-PEM", rejectUnauthorized: true },
  );

  // When rejectUnauthorized is false, it takes precedence over and ignores ca,
  // while keeping mTLS client credentials and servername intact.
  const insecureWithMtls = buildNodeTlsOptions({
    ca: "INVALID-CA-SHOULD-BE-IGNORED",
    cert: "CLIENT-CERT",
    key: "CLIENT-KEY",
    passphrase: "secret",
    rejectUnauthorized: false,
    servername: "agent.example.internal",
  });
  assert.equal("ca" in insecureWithMtls, false);
  assert.deepEqual(insecureWithMtls, {
    cert: "CLIENT-CERT",
    key: "CLIENT-KEY",
    passphrase: "secret",
    rejectUnauthorized: false,
    servername: "agent.example.internal",
  });
});
