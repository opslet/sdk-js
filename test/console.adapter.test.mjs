// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fsp from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import WebSocket, { WebSocketServer } from "ws";
import {
  ConsoleHub,
  DirectClient,
  encodeFrame,
  ErrorCode,
  FLAG_EOF,
  makeEventEnvelope,
  makeRespOkEnvelope,
  OpsletError,
  parseEnvelope,
  sec,
  serializeEnvelope,
  StreamKind,
} from "../dist/index.js";
import { StagedFile } from "../dist/console.js";
import { attachToServer } from "../dist/adapters/nodeHttp.js";

const TOKEN = "js-sec-test-token-777";

function signedHeaders(method, reqPath, nodeId, body = Buffer.alloc(0), rawQuery = "") {
  const sha = sec.sha256Hex(body);
  return sec.buildHttpReqHeaders(TOKEN, method, reqPath, rawQuery, nodeId, sha, sec.wallMs()).headers;
}

test("cross-node xfer_id hijack (403), Range boundaries (416), and WS sys.hello spoofing", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-sec-"));
  const hub = new ConsoleHub({ token: TOKEN });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    await hub.handleHttpPoll("node-a", { node: { node_id: "node-a" } });
    await hub.handleHttpPoll("node-b", { node: { node_id: "node-b" } });

    const secretFile = path.join(tmpDir, "secret-b.bin");
    const secretBytes = Buffer.from("0123456789abcdefghijklmnopqrstuvwxyz", "utf8");
    await fsp.writeFile(secretFile, secretBytes);

    const emptyFile = path.join(tmpDir, "empty-b.bin");
    await fsp.writeFile(emptyFile, Buffer.alloc(0));

    const sessB = hub["sessions"].get("node-b");
    sessB.stagedByXfer.set(
      "xfer-secret-b",
      new StagedFile({
        nodeId: "node-b",
        xferId: "xfer-secret-b",
        streamId: 201,
        totalSize: secretBytes.length,
        sha256: crypto.createHash("sha256").update(secretBytes).digest("hex"),
        filePath: secretFile,
      }),
    );
    sessB.stagedByXfer.set(
      "xfer-empty-b",
      new StagedFile({
        nodeId: "node-b",
        xferId: "xfer-empty-b",
        streamId: 202,
        totalSize: 0,
        sha256: crypto.createHash("sha256").update(Buffer.alloc(0)).digest("hex"),
        filePath: emptyFile,
      }),
    );

    // Legacy plaintext Bearer must be rejected with 401
    const rLegacy = await fetch(`http://127.0.0.1:${port}/v1/agent/file/xfer-secret-b`, {
      headers: { Authorization: `Bearer ${TOKEN}`, "X-Node-Id": "node-b" },
    });
    assert.equal(rLegacy.status, 401);

    // Cross-node xfer_id hijack -> 403
    const rHijack = await fetch(`http://127.0.0.1:${port}/v1/agent/file/xfer-secret-b`, {
      headers: signedHeaders("GET", "/v1/agent/file/xfer-secret-b", "node-a"),
    });
    assert.equal(rHijack.status, 403);

    // Missing X-Node-Id -> 401
    const rNoNode = await fetch(`http://127.0.0.1:${port}/v1/agent/file/xfer-secret-b`, {
      headers: signedHeaders("GET", "/v1/agent/file/xfer-secret-b", ""),
    });
    assert.equal(rNoNode.status, 401);

    // Non-existent xfer_id -> 404
    const rMissing = await fetch(`http://127.0.0.1:${port}/v1/agent/file/does-not-exist`, {
      headers: signedHeaders("GET", "/v1/agent/file/does-not-exist", "node-a"),
    });
    assert.equal(rMissing.status, 404);

    // Owner node-b -> 200
    const rOk = await fetch(`http://127.0.0.1:${port}/v1/agent/file/xfer-secret-b`, {
      headers: signedHeaders("GET", "/v1/agent/file/xfer-secret-b", "node-b"),
    });
    assert.equal(rOk.status, 200);
    assert.deepEqual(Buffer.from(await rOk.arrayBuffer()), secretBytes);

    // Valid Range -> 206
    const r206 = await fetch(`http://127.0.0.1:${port}/v1/agent/file/xfer-secret-b`, {
      headers: {
        ...signedHeaders("GET", "/v1/agent/file/xfer-secret-b", "node-b"),
        Range: "bytes=10-19",
      },
    });
    assert.equal(r206.status, 206);
    assert.equal(r206.headers.get("content-range"), `bytes 10-19/${secretBytes.length}`);
    assert.deepEqual(Buffer.from(await r206.arrayBuffer()), secretBytes.subarray(10, 20));

    // Invalid Ranges -> 416
    for (const badRange of [
      "bytes=20-10",
      "bytes=999-1000",
      "bytes=abc-def",
      "bytes=+0-+5",
      "bytes=0-1,2-3",
    ]) {
      const rBad = await fetch(`http://127.0.0.1:${port}/v1/agent/file/xfer-secret-b`, {
        headers: {
          ...signedHeaders("GET", "/v1/agent/file/xfer-secret-b", "node-b"),
          Range: badRange,
        },
      });
      assert.equal(rBad.status, 416, `expected 416 for ${badRange}`);
    }

    // Range on 0B file -> 416
    const rEmptyRng = await fetch(`http://127.0.0.1:${port}/v1/agent/file/xfer-empty-b`, {
      headers: {
        ...signedHeaders("GET", "/v1/agent/file/xfer-empty-b", "node-b"),
        Range: "bytes=0-0",
      },
    });
    assert.equal(rEmptyRng.status, 416);
    assert.equal(rEmptyRng.headers.get("content-range"), "bytes */0");

    // Reverse WS sys.hello node_id spoofing -> closed with 4403
    const closeCode = await new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
        headers: { "X-Node-Id": "node-a" },
      });
      const agentSec = new sec.SecSession({ isAgent: true });
      ws.once("open", () => {
        ws.send(agentSec.buildInit(TOKEN, "ws-rev:a2c:node-a", "node-a"), { binary: true });
      });
      ws.on("message", (data) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
        if (!agentSec.isReady) {
          if (agentSec.handleResp(TOKEN, "ws-rev:c2a:node-a", "ws-rev:node-a", buf)) {
            const hello = Buffer.from(
              serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: "node-b" })),
              "utf8",
            );
            ws.send(agentSec.wrapData(sec.RecType.DATA_CTRL, "ws-rev:a2c:node-a", hello).pkt, {
              binary: true,
            });
          }
        }
      });
      ws.once("close", (code) => resolve(code));
      ws.once("error", reject);
    });
    assert.equal(closeCode, 4403);
  } finally {
    await hub.close();
    await attached.detach();
    await new Promise((r) => server.close(r));
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("nodeHttp oversized request body returns 413 Payload Too Large", async () => {
  const hub = new ConsoleHub({ token: TOKEN });
  const server = http.createServer();
  const attached = attachToServer(server, hub, {
    prefix: "/v1/agent",
    maxCtrlBodyBytes: 1024,
    maxFramesBodyBytes: 2048,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    // Unauthenticated / legacy Bearer oversized POST must be rejected with 401 before body buffering
    const rUnauth = await fetch(`http://127.0.0.1:${port}/v1/agent/poll`, {
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}`, "X-Node-Id": "n1" },
      body: "{" + "a".repeat(1500) + "}",
    });
    assert.equal(rUnauth.status, 401);

    const pollBody = "{" + "a".repeat(1500) + "}";
    const rPoll = await fetch(`http://127.0.0.1:${port}/v1/agent/poll`, {
      method: "POST",
      headers: signedHeaders("POST", "/v1/agent/poll", "n1", Buffer.from(pollBody, "utf8")),
      body: pollBody,
    });
    assert.equal(rPoll.status, 413);
    assert.ok((rPoll.headers.get("x-opslet-sig") || "").startsWith("OPSLET-HMAC-SHA256 "));

    const replyBody = "{" + "b".repeat(1500) + "}";
    const rReply = await fetch(`http://127.0.0.1:${port}/v1/agent/reply`, {
      method: "POST",
      headers: signedHeaders("POST", "/v1/agent/reply", "n1", Buffer.from(replyBody, "utf8")),
      body: replyBody,
    });
    assert.equal(rReply.status, 413);

    const framesBody = Buffer.alloc(3000);
    const rFrames = await fetch(`http://127.0.0.1:${port}/v1/agent/frames`, {
      method: "POST",
      headers: signedHeaders("POST", "/v1/agent/frames", "n1", framesBody),
      body: framesBody,
    });
    assert.equal(rFrames.status, 413);

    // Chunked streaming oversized body (no Content-Length) -> 413
    const chunkedStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        `http://127.0.0.1:${port}/v1/agent/frames`,
        { method: "POST", headers: signedHeaders("POST", "/v1/agent/frames", "n1", Buffer.alloc(4096)) },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on("error", () => {});
      for (let i = 0; i < 4; i += 1) {
        req.write(Buffer.alloc(1024));
      }
      req.end();
      setTimeout(() => reject(new Error("chunked 413 timed out")), 3000);
    });
    assert.equal(chunkedStatus, 413);
  } finally {
    await hub.close();
    await attached.detach();
    await new Promise((r) => server.close(r));
  }
});

test("attachToServer coexists with host HTTP routes and host /other-ws WebSocket upgrade", async () => {
  const hub = new ConsoleHub({ token: TOKEN });
  const server = http.createServer((req, res) => {
    if (req.url === "/host-route") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("host-ok");
      return;
    }
    res.writeHead(404);
    res.end("host-404");
  });

  // Host registers its own WebSocket upgrade handler on /other-ws BEFORE attachToServer
  const hostWss = new WebSocketServer({ noServer: true });
  hostWss.on("connection", (ws) => {
    ws.on("message", (msg) => ws.send(`echo:${msg.toString()}`));
  });
  server.on("upgrade", (req, socket, head) => {
    if (req.url === "/other-ws") {
      hostWss.handleUpgrade(req, socket, head, (ws) => hostWss.emit("connection", ws, req));
    } else {
      socket.destroy();
    }
  });

  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    // 1. Host HTTP route still works
    const hostResp = await fetch(`http://127.0.0.1:${port}/host-route`);
    assert.equal(hostResp.status, 200);
    assert.equal(await hostResp.text(), "host-ok");

    // 2. Host /other-ws still upgrades and echoes without interference
    const echoed = await new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/other-ws`);
      ws.once("open", () => ws.send("ping-host"));
      ws.once("message", (data) => {
        ws.close();
        resolve(data.toString());
      });
      ws.once("error", reject);
    });
    assert.equal(echoed, "echo:ping-host");

    // 3. Opslet /v1/agent/ws ALSO upgrades cleanly (not destroyed by host fallback)
    const agentWs = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": "coexist-node" },
    });
    const agentSec = new sec.SecSession({ isAgent: true });
    await new Promise((resolve, reject) => {
      agentWs.once("open", () => {
        agentWs.send(agentSec.buildInit(TOKEN, "ws-rev:a2c:coexist-node", "coexist-node"), {
          binary: true,
        });
      });
      agentWs.once("message", (data) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
        if (agentSec.handleResp(TOKEN, "ws-rev:c2a:coexist-node", "ws-rev:coexist-node", buf)) {
          resolve();
        } else {
          reject(new Error("handshake failed"));
        }
      });
      agentWs.once("error", reject);
    });
    const helloBytes = Buffer.from(
      serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: "coexist-node" })),
      "utf8",
    );
    agentWs.send(agentSec.wrapData(sec.RecType.DATA_CTRL, "ws-rev:a2c:coexist-node", helloBytes).pkt, {
      binary: true,
    });
    const node = await hub.waitForNode("coexist-node", 3000);
    assert.equal(node.nodeId, "coexist-node");
    agentWs.close();
  } finally {
    await hub.close();
    await attached.detach();
    for (const c of hostWss.clients) c.terminate();
    await new Promise((r) => hostWss.close(r));
    await new Promise((r) => server.close(r));
  }
});

test("timeout and early buffer cleanup leave zero leaked entries", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-leak-"));
  const hub = new ConsoleHub({ token: TOKEN, rpcTimeoutMs: 150, xferTimeoutMs: 150 });
  await hub.handleHttpPoll("node-t", { node: { node_id: "node-t" } });
  const node = hub.getNode("node-t");
  const sess = hub["sessions"].get("node-t");

  try {
    // 1. RPC timeout clears pendingRpcs and pendingMsgs
    await assert.rejects(
      () => node.ping(),
      (err) => err instanceof OpsletError && err.code === ErrorCode.TIMEOUT,
    );
    assert.equal(sess.pendingRpcs.size, 0);
    assert.equal(sess.pendingMsgs.length, 0);

    // 2. Reverse HTTP putFile timeout clears staged maps
    const replyPutInit = (async () => {
      while (sess.pendingMsgs.length === 0) {
        await new Promise((r) => setTimeout(r, 10));
      }
      const req = sess.popHttpMsgs()[0];
      await hub.handleHttpReply("node-t", {
        node_id: "node-t",
        messages: [
          makeRespOkEnvelope(req.id, "file.put.init", {
            xfer_id: "x-js-to-1",
            stream_id: 601,
            chunk_size: 32768,
            window: 4,
          }),
        ],
      });
    })();
    await assert.rejects(
      () => node.putFile(Readable.from([Buffer.from("hello-timeout")]), "/tmp/t.bin", { timeoutMs: 150 }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.TIMEOUT,
    );
    await replyPutInit;
    assert.equal(sess.pendingRpcs.size, 0);
    assert.equal(sess.stagedByXfer.size, 0);
    assert.equal(sess.stagedByStream.size, 0);
    assert.equal(sess.mux.earlyFrames.size, 0);
    assert.equal(sess.mux.earlyEvents.size, 0);

    // 3. getFile timeout clears streamReceivers and deletes local .tmp
    const replyGetInit = (async () => {
      while (sess.pendingMsgs.length === 0) {
        await new Promise((r) => setTimeout(r, 10));
      }
      const req = sess.popHttpMsgs()[0];
      await hub.handleHttpReply("node-t", {
        node_id: "node-t",
        messages: [
          makeRespOkEnvelope(req.id, "file.get.init", {
            xfer_id: "x-js-to-2",
            stream_id: 602,
            size: 100,
            sha256: "0".repeat(64),
            chunk_size: 32768,
            window: 4,
          }),
        ],
      });
    })();
    const dst = path.join(tmpDir, "never_finished.bin");
    await assert.rejects(
      () => node.getFile("/tmp/t.bin", dst, { timeoutMs: 150 }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.TIMEOUT,
    );
    await replyGetInit;
    assert.deepEqual(await fsp.readdir(tmpDir), []);
    assert.equal(sess.mux.streamReceivers.size, 0);
    assert.equal(sess.mux.earlyFrames.size, 0);
    assert.equal(sess.mux.earlyEvents.size, 0);

    // 4. Early buffers stay bounded (<= 64 stream keys) under flood
    for (let sid = 1; sid <= 200; sid += 1) {
      await hub["dispatchFrame"](sess, {
        ver: 1,
        flags: 0,
        kind: StreamKind.STDOUT,
        streamId: sid,
        seq: 0,
        payload: Buffer.from("x"),
      });
      await sess.mux.dispatchEvent(
        makeEventEnvelope("exec.exit", { task_id: `t-${sid}`, stream_id: sid, exit_code: 0 }),
      );
    }
    assert.ok(sess.mux.earlyFrames.size <= 64);
    assert.ok(sess.mux.earlyEvents.size <= 64);
  } finally {
    await hub.close();
    assert.equal(sess.mux.earlyFrames.size, 0);
    assert.equal(sess.mux.earlyEvents.size, 0);
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("stream putFile and getFile fail fast with NOT_SUPPORTED on reverse HTTP fallback without spinning", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-http-fb-"));
  const hub = new ConsoleHub({ token: TOKEN, longPollMs: 0, rpcTimeoutMs: 500, xferTimeoutMs: 500 });

  try {
    // 1. WS -> reverse HTTP direct switch during putFile (online stays true, sendFrameFn cleared)
    {
      let putInitCount = 0;
      let switched = false;
      const { session: wsSess } = await hub.registerWsConnection(
        "node-put-fb",
        async (text) => {
          const env = parseEnvelope(text);
          if (env.type === "req" && env.op === "file.put.init") {
            putInitCount += 1;
            queueMicrotask(() => {
              void hub.handleWsText(
                wsSess,
                serializeEnvelope(
                  makeRespOkEnvelope(env.id, "file.put.init", {
                    xfer_id: "x-put-fb-1",
                    stream_id: 701,
                    resume_id: "res-put-fb-1",
                    chunk_size: 32768,
                    window: 4,
                  }),
                ),
              );
            });
          } else if (env.type === "event" && env.op === "file.seg.hash" && !switched) {
            switched = true;
            queueMicrotask(() => {
              void hub.handleHttpPoll("node-put-fb", { node: { node_id: "node-put-fb" } });
            });
          }
        },
        async () => {},
      );
      const node = hub.getNode("node-put-fb");
      await assert.rejects(
        () => node.putFile(Buffer.from("stream-put-http-fallback"), "/tmp/a.bin", { timeoutMs: 100 }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.NOT_SUPPORTED,
      );
      assert.equal(putInitCount, 1);
      assert.equal(wsSess.transportType, "http");
      assert.equal(wsSess.pendingMsgs.length, 1);
      assert.equal(wsSess.pendingMsgs[0].op, "file.abort");
      assert.equal(wsSess.pendingMsgs[0].data.resume_id, "res-put-fb-1");
      assert.equal(wsSess.mux.streamSenders.size, 0);
      assert.equal(wsSess.pendingRpcs.size, 0);
    }

    // 2. WS disconnect -> reconnect on reverse HTTP while ensureConnected awaits waitForNode
    {
      let putInitCount = 0;
      let disconnected = false;
      let stopWaiter = false;
      let wsToken;
      const reg = await hub.registerWsConnection(
        "node-put-reconn-http",
        async (text) => {
          const env = parseEnvelope(text);
          if (env.type === "req" && env.op === "file.put.init") {
            putInitCount += 1;
            queueMicrotask(() => {
              void hub.handleWsText(
                reg.session,
                serializeEnvelope(
                  makeRespOkEnvelope(env.id, "file.put.init", {
                    xfer_id: "x-put-fb-2",
                    stream_id: 702,
                    resume_id: "res-put-fb-2",
                    chunk_size: 32768,
                    window: 4,
                  }),
                ),
              );
            });
          } else if (env.type === "event" && env.op === "file.seg.hash" && !disconnected) {
            disconnected = true;
            queueMicrotask(() => {
              void hub.unregisterWsConnection(reg.session, wsToken);
            });
          }
        },
        async () => {},
      );
      wsToken = reg.token;
      const node = hub.getNode("node-put-reconn-http");

      const reconnectOnHttp = (async () => {
        while (!stopWaiter && hub["nodeWaiters"].length === 0) {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (!stopWaiter) {
          await hub.handleHttpPoll("node-put-reconn-http", { node: { node_id: "node-put-reconn-http" } });
        }
      })();

      try {
        await assert.rejects(
          () => node.putFile(Buffer.from("stream-put-reconn-http"), "/tmp/b.bin", { timeoutMs: 300 }),
          (err) => err instanceof OpsletError && err.code === ErrorCode.NOT_SUPPORTED,
        );
      } finally {
        stopWaiter = true;
        await reconnectOnHttp;
      }
      assert.equal(putInitCount, 1);
      assert.equal(reg.session.transportType, "http");
      assert.equal(reg.session.pendingMsgs.length, 1);
      assert.equal(reg.session.pendingMsgs[0].op, "file.abort");
      assert.equal(reg.session.pendingMsgs[0].data.resume_id, "res-put-fb-2");
      assert.equal(reg.session.mux.streamSenders.size, 0);
    }

    // 3. WS -> reverse HTTP switch during getFile (stream transport) fails fast and cleans up .tmp
    {
      let getInitCount = 0;
      let tmpObservedBeforeSwitch = false;
      const { session: wsSess } = await hub.registerWsConnection(
        "node-get-fb",
        async (text) => {
          const env = parseEnvelope(text);
          if (env.type === "req" && env.op === "file.get.init") {
            getInitCount += 1;
            queueMicrotask(async () => {
              await hub.handleWsText(
                wsSess,
                serializeEnvelope(
                  makeRespOkEnvelope(env.id, "file.get.init", {
                    xfer_id: "x-get-fb-1",
                    stream_id: 703,
                    size: 100,
                    chunk_size: 32768,
                    window: 4,
                  }),
                ),
              );
              await hub.handleWsBinary(
                wsSess,
                encodeFrame({
                  kind: StreamKind.FILE_CHUNK,
                  streamId: 703,
                  seq: 0,
                  flags: 0,
                  payload: Buffer.from("partial-chunk-creates-tmp"),
                }),
              );
              const rcv = wsSess.mux.streamReceivers.get(703);
              if (rcv) {
                await rcv["writeChain"];
              }
              tmpObservedBeforeSwitch = (await fsp.readdir(tmpDir)).some((f) => f.includes(".tmp"));
              await hub.handleHttpPoll("node-get-fb", { node: { node_id: "node-get-fb" } });
            });
          }
        },
        async () => {},
      );
      const node = hub.getNode("node-get-fb");
      const dst = path.join(tmpDir, "ws_to_http.bin");
      await assert.rejects(
        () => node.getFile("/tmp/c.bin", dst, { timeoutMs: 100 }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.NOT_SUPPORTED,
      );
      assert.equal(tmpObservedBeforeSwitch, true);
      assert.equal(getInitCount, 1);
      assert.equal(wsSess.transportType, "http");
      assert.equal(wsSess.pendingMsgs.filter((m) => m.op === "file.get.init").length, 0);
      assert.equal(wsSess.mux.streamReceivers.size, 0);
      assert.deepEqual(await fsp.readdir(tmpDir), []);
    }

    // 4. Reverse HTTP-only getFile still recovers across HTTP offline -> online and succeeds
    {
      const payload = Buffer.from("reverse-http-download-ok-payload", "utf8");
      const sha256 = crypto.createHash("sha256").update(payload).digest("hex");
      await hub.handleHttpPoll("node-http-only", { node: { node_id: "node-http-only" } });
      const node = hub.getNode("node-http-only");
      const sess = hub["sessions"].get("node-http-only");
      const dst = path.join(tmpDir, "http_only_ok.bin");
      let stopDriver = false;

      const driveAgent = (async () => {
        // First attempt: accept file.get.init, then drop HTTP session offline to exercise ensureConnected
        while (!stopDriver && sess.pendingMsgs.length === 0) {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (stopDriver) return;
        const req1 = sess.popHttpMsgs()[0];
        await hub.handleHttpReply("node-http-only", {
          node_id: "node-http-only",
          messages: [
            makeRespOkEnvelope(req1.id, "file.get.init", {
              xfer_id: "x-http-only-1",
              stream_id: 704,
              size: payload.length,
              chunk_size: 32768,
              window: 4,
            }),
          ],
        });
        sess.markOffline();
        sess.failActive("transient http offline");

        // Wait until getFile retry enters waitForNode, then bring HTTP node back online
        while (!stopDriver && hub["nodeWaiters"].length === 0) {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (stopDriver) return;
        const pollRes = await hub.handleHttpPoll("node-http-only", { node: { node_id: "node-http-only" } });

        // Second attempt: complete download over reverse HTTP
        let req2 = pollRes.messages.find((m) => m.op === "file.get.init");
        while (!stopDriver && !req2) {
          if (sess.pendingMsgs.length > 0) {
            req2 = sess.popHttpMsgs().find((m) => m.op === "file.get.init");
            if (req2) break;
          }
          await new Promise((r) => setTimeout(r, 10));
        }
        if (stopDriver || !req2) return;
        await hub.handleHttpReply("node-http-only", {
          node_id: "node-http-only",
          messages: [
            makeRespOkEnvelope(req2.id, "file.get.init", {
              xfer_id: "x-http-only-2",
              stream_id: 705,
              size: payload.length,
              chunk_size: 32768,
              window: 4,
            }),
          ],
        });
        await hub.handleHttpFrames(
          "node-http-only",
          encodeFrame({
            kind: StreamKind.FILE_CHUNK,
            streamId: 705,
            seq: 0,
            flags: FLAG_EOF,
            payload,
          }),
        );
        await hub.handleHttpReply("node-http-only", {
          node_id: "node-http-only",
          messages: [
            makeEventEnvelope("file.seg.hash", {
              stream_id: 705,
              seg_idx: 0,
              offset: 0,
              len: payload.length,
              sha256,
              eof: true,
            }),
            makeEventEnvelope("file.done", {
              stream_id: 705,
              xfer_id: "x-http-only-2",
              size: payload.length,
            }),
          ],
        });
      })();

      let res;
      try {
        res = await node.getFile("/tmp/http_only.bin", dst, { timeoutMs: 300 });
      } finally {
        stopDriver = true;
        await driveAgent;
      }
      assert.equal(res.size, payload.length);
      assert.equal(res.xferId, "x-http-only-2");
      assert.deepEqual(await fsp.readFile(dst), payload);
      assert.equal(sess.mux.streamReceivers.size, 0);
    }

    // 5. Transient WS disconnect right after waitForNode resolves retries as INTERNAL_ERROR and recovers
    {
      const payload = Buffer.from("ws-flap-then-recover", "utf8");
      let putInitCount = 0;
      let onlineCount = 0;
      let stopDriver = false;
      let activeToken;
      let activeSess;

      const makeWsTextHandler = () => async (text) => {
        const env = parseEnvelope(text);
        if (env.type === "req" && env.op === "file.put.init") {
          putInitCount += 1;
          const sid = 710 + putInitCount;
          const xferId = `x-flap-${putInitCount}`;
          queueMicrotask(() => {
            void hub.handleWsText(
              activeSess,
              serializeEnvelope(
                makeRespOkEnvelope(env.id, "file.put.init", {
                  xfer_id: xferId,
                  stream_id: sid,
                  resume_id: "res-flap-1",
                  chunk_size: 32768,
                  window: 4,
                }),
              ),
            );
          });
        } else if (env.type === "event" && env.op === "file.seg.hash") {
          if (putInitCount === 1) {
            queueMicrotask(() => {
              void hub.unregisterWsConnection(activeSess, activeToken);
            });
          } else {
            queueMicrotask(() => {
              void hub.handleWsText(
                activeSess,
                serializeEnvelope(
                  makeEventEnvelope("file.done", {
                    stream_id: env.data.stream_id,
                    xfer_id: `x-flap-${putInitCount}`,
                    size: payload.length,
                  }),
                ),
              );
            });
          }
        }
      };

      const reg1 = await hub.registerWsConnection("node-ws-flap", makeWsTextHandler(), async () => {});
      activeSess = reg1.session;
      activeToken = reg1.token;
      const node = hub.getNode("node-ws-flap");

      const offOnline = hub.onNodeOnline((h) => {
        if (h.nodeId === "node-ws-flap") {
          onlineCount += 1;
          if (onlineCount === 1) {
            // Synchronously drops the newly registered WS before ensureStreamConnected resumes
            void hub.unregisterWsConnection(activeSess, activeSess.wsToken);
          }
        }
      });

      const driveReconnects = (async () => {
        // First waitForNode: reconnect WS, which onNodeOnline drops immediately
        while (!stopDriver && hub["nodeWaiters"].length === 0) {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (stopDriver) return;
        const reg2 = await hub.registerWsConnection("node-ws-flap", makeWsTextHandler(), async () => {});
        activeSess = reg2.session;
        activeToken = reg2.token;

        // Second waitForNode (after retryable INTERNAL_ERROR): reconnect WS stably
        while (!stopDriver && hub["nodeWaiters"].length === 0) {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (stopDriver) return;
        const reg3 = await hub.registerWsConnection("node-ws-flap", makeWsTextHandler(), async () => {});
        activeSess = reg3.session;
        activeToken = reg3.token;
      })();

      let res;
      try {
        res = await node.putFile(payload, "/tmp/flap.bin", { timeoutMs: 150 });
      } finally {
        stopDriver = true;
        offOnline();
        await driveReconnects;
      }
      assert.equal(onlineCount, 2);
      assert.equal(putInitCount, 2);
      assert.equal(res.size, payload.length);
      assert.equal(activeSess.mux.streamSenders.size, 0);
    }

    // 6. Removed/replaced NodeSession fails fast with non-recoverable NOT_FOUND (both before and after waitForNode)
    {
      // 6a. Removed & replaced while ensureStreamConnected is waiting in waitForNode
      let oldInitCount = 0;
      let newInitCount = 0;
      let stopDriver = false;
      let token1;
      const reg1 = await hub.registerWsConnection(
        "node-replaced-wait",
        async (text) => {
          const env = parseEnvelope(text);
          if (env.type === "req" && env.op === "file.put.init") {
            oldInitCount += 1;
            queueMicrotask(() => {
              void hub.handleWsText(
                reg1.session,
                serializeEnvelope(
                  makeRespOkEnvelope(env.id, "file.put.init", {
                    xfer_id: "x-repl-1",
                    stream_id: 720,
                    resume_id: "res-repl-1",
                    chunk_size: 32768,
                    window: 4,
                  }),
                ),
              );
            });
          } else if (env.type === "event" && env.op === "file.seg.hash") {
            queueMicrotask(() => {
              void hub.unregisterWsConnection(reg1.session, token1);
            });
          }
        },
        async () => {},
      );
      token1 = reg1.token;
      const node = hub.getNode("node-replaced-wait");

      const replaceWhileWaiting = (async () => {
        while (!stopDriver && hub["nodeWaiters"].length === 0) {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (stopDriver) return;
        await hub.removeNode("node-replaced-wait");
        await hub.registerWsConnection(
          "node-replaced-wait",
          async (text) => {
            const env = parseEnvelope(text);
            if (env.type === "req" && env.op === "file.put.init") {
              newInitCount += 1;
            }
          },
          async () => {},
        );
      })();

      try {
        await assert.rejects(
          () => node.putFile(Buffer.from("replaced-while-waiting"), "/tmp/repl1.bin", { timeoutMs: 200 }),
          (err) => err instanceof OpsletError && err.code === ErrorCode.NOT_FOUND,
        );
      } finally {
        stopDriver = true;
        await replaceWhileWaiting;
      }
      assert.equal(oldInitCount, 1);
      assert.equal(newInitCount, 0);

      // 6b. Removed before ensureStreamConnected enters waitForNode
      let initCount2 = 0;
      const reg2 = await hub.registerWsConnection(
        "node-removed-early",
        async (text) => {
          const env = parseEnvelope(text);
          if (env.type === "req" && env.op === "file.put.init") {
            initCount2 += 1;
            queueMicrotask(() => {
              void hub.handleWsText(
                reg2.session,
                serializeEnvelope(
                  makeRespOkEnvelope(env.id, "file.put.init", {
                    xfer_id: "x-repl-2",
                    stream_id: 721,
                    resume_id: "res-repl-2",
                    chunk_size: 32768,
                    window: 4,
                  }),
                ),
              );
            });
          } else if (env.type === "event" && env.op === "file.seg.hash") {
            queueMicrotask(() => {
              void hub.removeNode("node-removed-early");
            });
          }
        },
        async () => {},
      );
      const node2 = hub.getNode("node-removed-early");
      await assert.rejects(
        () => node2.putFile(Buffer.from("removed-before-wait"), "/tmp/repl2.bin", { timeoutMs: 100 }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.NOT_FOUND,
      );
      assert.equal(initCount2, 1);
    }

    // 7. Reverse HTTP getFile -> WS switch fails fast with NOT_SUPPORTED (avoids ACK-less stream stall)
    {
      await hub.handleHttpPoll("node-http-to-ws", { node: { node_id: "node-http-to-ws" } });
      const node = hub.getNode("node-http-to-ws");
      const sess = hub["sessions"].get("node-http-to-ws");
      let wsInitCount = 0;
      let stopDriver = false;

      const driveSwitch = (async () => {
        while (!stopDriver && sess.pendingMsgs.length === 0) {
          await new Promise((r) => setTimeout(r, 10));
        }
        if (stopDriver) return;
        const req1 = sess.popHttpMsgs()[0];
        await hub.handleHttpReply("node-http-to-ws", {
          node_id: "node-http-to-ws",
          messages: [
            makeRespOkEnvelope(req1.id, "file.get.init", {
              xfer_id: "x-http-to-ws-1",
              stream_id: 730,
              size: 1024,
              chunk_size: 32768,
              window: 4,
            }),
          ],
        });
        await hub.registerWsConnection(
          "node-http-to-ws",
          async (text) => {
            const env = parseEnvelope(text);
            if (env.type === "req" && env.op === "file.get.init") {
              wsInitCount += 1;
            }
          },
          async () => {},
        );
      })();

      try {
        await assert.rejects(
          () => node.getFile("/tmp/h2w.bin", path.join(tmpDir, "h2w.bin"), { timeoutMs: 150 }),
          (err) => err instanceof OpsletError && err.code === ErrorCode.NOT_SUPPORTED,
        );
      } finally {
        stopDriver = true;
        await driveSwitch;
      }
      assert.equal(wsInitCount, 0);
      assert.equal(sess.transportType, "ws");
      assert.equal(sess.mux.streamReceivers.size, 0);
    }
  } finally {
    await hub.close();
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("ConsoleHub async onNodeOnline RPC succeeds without deadlock over reverse HTTP and reverse WS, and tracks/isolates callbacks", async () => {
  const warns = [];
  const logger = {
    warn: (msg, meta) => warns.push({ msg, meta }),
  };
  const hub = new ConsoleHub({ token: TOKEN, rpcTimeoutMs: 3000, logger });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  let wsClient;
  try {
    // 1. Reverse HTTP: async onNodeOnline directly awaits node.info()
    let resolveHttpInfo;
    let rejectHttpInfo;
    const httpInfoDone = new Promise((res, rej) => {
      resolveHttpInfo = res;
      rejectHttpInfo = rej;
    });
    const offHttpOnline = hub.onNodeOnline(async (node) => {
      if (node.nodeId !== "http-cb-node") return;
      try {
        resolveHttpInfo(await node.info());
      } catch (err) {
        rejectHttpInfo(err);
      }
    });

    const waitHttpNode = hub.waitForNode("http-cb-node", 3000);
    const pollBody = Buffer.from(JSON.stringify({ node: { node_id: "http-cb-node" } }), "utf8");
    const pollRes = await fetch(`http://127.0.0.1:${port}/v1/agent/poll`, {
      method: "POST",
      headers: {
        ...signedHeaders("POST", "/v1/agent/poll", "http-cb-node", pollBody),
        "Content-Type": "application/json",
      },
      body: pollBody,
    });
    assert.equal(pollRes.status, 200);
    const pollJson = await pollRes.json();
    const httpNode = await waitHttpNode;
    assert.equal(httpNode.nodeId, "http-cb-node");

    const infoReq = pollJson.messages.find((m) => m.type === "req" && m.op === "sys.info");
    assert.ok(infoReq, "expected sys.info RPC to be delivered without blocking /poll");

    const replyBody = Buffer.from(
      JSON.stringify({
        node_id: "http-cb-node",
        messages: [
          makeRespOkEnvelope(infoReq.id, "sys.info", {
            node_id: "http-cb-node",
            hostname: "http-cb-host",
          }),
        ],
      }),
      "utf8",
    );
    const replyRes = await fetch(`http://127.0.0.1:${port}/v1/agent/reply`, {
      method: "POST",
      headers: {
        ...signedHeaders("POST", "/v1/agent/reply", "http-cb-node", replyBody),
        "Content-Type": "application/json",
      },
      body: replyBody,
    });
    assert.equal(replyRes.status, 200);
    const httpInfo = await httpInfoDone;
    assert.equal(httpInfo.hostname, "http-cb-host");
    offHttpOnline();

    // 2. Reverse WS: async onNodeOnline directly awaits node.info() inside serialized WS receive chain
    let resolveWsInfo;
    let rejectWsInfo;
    const wsInfoDone = new Promise((res, rej) => {
      resolveWsInfo = res;
      rejectWsInfo = rej;
    });
    const offWsOnline = hub.onNodeOnline(async (node) => {
      if (node.nodeId !== "ws-cb-node") return;
      try {
        resolveWsInfo(await node.info());
      } catch (err) {
        rejectWsInfo(err);
      }
    });
    const offWsThrow = hub.onNodeOnline(async (node) => {
      if (node.nodeId !== "ws-cb-node") return;
      await Promise.resolve();
      throw new Error("boom-online-async");
    });

    const waitWsNode = hub.waitForNode("ws-cb-node", 3000);
    wsClient = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": "ws-cb-node" },
    });
    const agentSec = new sec.SecSession({ isAgent: true });
    wsClient.once("open", () => {
      wsClient.send(agentSec.buildInit(TOKEN, "ws-rev:a2c:ws-cb-node", "ws-cb-node"), {
        binary: true,
      });
    });
    wsClient.on("message", (data) => {
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
      if (!agentSec.isReady) {
        if (agentSec.handleResp(TOKEN, "ws-rev:c2a:ws-cb-node", "ws-rev:ws-cb-node", buf)) {
          const hello = Buffer.from(
            serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: "ws-cb-node" })),
            "utf8",
          );
          wsClient.send(agentSec.wrapData(sec.RecType.DATA_CTRL, "ws-rev:a2c:ws-cb-node", hello).pkt, {
            binary: true,
          });
        }
        return;
      }
      const unwrapped = agentSec.unwrapData("ws-rev:c2a:ws-cb-node", buf);
      if (unwrapped.status === "ok" && unwrapped.flags === sec.RecType.DATA_CTRL) {
        const env = parseEnvelope(unwrapped.payload.toString("utf8"));
        if (env.type === "req" && env.op === "sys.info") {
          const resp = Buffer.from(
            serializeEnvelope(
              makeRespOkEnvelope(env.id, "sys.info", {
                node_id: "ws-cb-node",
                hostname: "ws-cb-host",
              }),
            ),
            "utf8",
          );
          wsClient.send(agentSec.wrapData(sec.RecType.DATA_CTRL, "ws-rev:a2c:ws-cb-node", resp).pkt, {
            binary: true,
          });
        }
      }
    });

    const wsNode = await waitWsNode;
    assert.equal(wsNode.nodeId, "ws-cb-node");
    const wsInfo = await wsInfoDone;
    assert.equal(wsInfo.hostname, "ws-cb-host");
    // Wait a tick for the throwing async callback to settle and log
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(
      warns.some((w) => w.msg === "onNodeOnline callback threw" && w.meta?.error === "boom-online-async"),
      true,
    );
    offWsOnline();
    offWsThrow();

    // 3. Blocking async onNodeOffline does not block removeNode or hub.close() and tracked tasks are cleared
    let releaseOffline;
    const offlineGate = new Promise((r) => {
      releaseOffline = r;
    });
    hub.onNodeOffline(async () => {
      await offlineGate;
    });
    const removed = await hub.removeNode("http-cb-node");
    assert.equal(removed, true);
    assert.equal(hub["pendingCallbackTasks"].size, 1);

    await hub.close();
    assert.equal(hub["pendingCallbackTasks"].size, 0);
    releaseOffline();
  } finally {
    if (wsClient && wsClient.readyState <= WebSocket.OPEN) {
      wsClient.close();
    }
    await hub.close();
    await attached.detach();
    await new Promise((r) => server.close(r));
  }
});

test("ConsoleHub WS superseding, transport switch, and removeNode close old WS and reject stale wsToken traffic", async () => {
  const hub = new ConsoleHub({ token: TOKEN, rpcTimeoutMs: 2000 });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  let ws1;
  let ws2;
  try {
    // 1. Direct unit checks: superseding WS, stale token rejection, transport switch, and removeNode
    const closeReasons = [];
    const sent2 = [];
    const reg1 = await hub.registerWsConnection(
      "ws-dup-node",
      async () => {},
      async () => {},
      {
        authNodeId: "ws-dup-node",
        closeWs: (reason) => {
          closeReasons.push(["ws1", reason]);
        },
      },
    );
    assert.equal(
      await hub.handleWsText(
        reg1.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-dup-node", hostname: "host-1" }),
        ),
        reg1.token,
      ),
      true,
    );
    assert.equal(reg1.session.metadata.hostname, "host-1");

    const reg2 = await hub.registerWsConnection(
      "ws-dup-node",
      async (text) => {
        sent2.push(parseEnvelope(text));
      },
      async () => {},
      {
        authNodeId: "ws-dup-node",
        closeWs: (reason) => {
          closeReasons.push(["ws2", reason]);
        },
      },
    );
    assert.equal(reg2.session, reg1.session);
    assert.equal(closeReasons.length, 1);
    assert.equal(closeReasons[0][0], "ws1");

    assert.equal(
      await hub.handleWsText(
        reg2.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-dup-node", hostname: "host-2" }),
        ),
        reg2.token,
      ),
      true,
    );
    assert.equal(reg2.session.metadata.hostname, "host-2");

    // Start an RPC on WS2 and verify stale WS1 packets cannot poison metadata, mux, or RPCs
    const node = hub.getNode("ws-dup-node");
    const infoPromise = node.info();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(sent2.length, 1);
    const reqId = sent2[0].id;

    assert.equal(
      await hub.handleWsText(
        reg1.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-dup-node", hostname: "stale-host" }),
        ),
        reg1.token,
      ),
      false,
    );
    assert.equal(
      await hub.handleWsText(
        reg1.session,
        serializeEnvelope(makeRespOkEnvelope(reqId, "sys.info", { hostname: "poisoned" })),
        reg1.token,
      ),
      false,
    );
    assert.equal(
      await hub.handleWsBinary(
        reg1.session,
        encodeFrame({
          kind: StreamKind.STDOUT,
          flags: 0,
          streamId: 901,
          seq: 1,
          payload: Buffer.from("stale-frame"),
        }),
        reg1.token,
      ),
      false,
    );
    assert.equal(await hub.ensureWsOnlineNotified(reg1.session, reg1.token), false);
    assert.equal(reg2.session.metadata.hostname, "host-2");
    assert.equal(reg2.session.mux.earlyFrames.size, 0);

    // Real WS2 reply still resolves the in-flight RPC cleanly
    assert.equal(
      await hub.handleWsText(
        reg2.session,
        serializeEnvelope(makeRespOkEnvelope(reqId, "sys.info", { hostname: "real-host-2" })),
        reg2.token,
      ),
      true,
    );
    const infoRes = await infoPromise;
    assert.equal(infoRes.hostname, "real-host-2");

    // Transport switch WS -> HTTP closes WS2 and drops stale WS2 messages
    await hub.handleHttpPoll("ws-dup-node", { node: { node_id: "ws-dup-node" } });
    assert.equal(closeReasons.length, 2);
    assert.equal(closeReasons[1][0], "ws2");
    assert.equal(reg2.session.transportType, "http");
    assert.equal(
      await hub.handleWsText(
        reg2.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-dup-node", hostname: "stale-after-http" }),
        ),
        reg2.token,
      ),
      false,
    );
    assert.equal(reg2.session.metadata.hostname, "host-2");

    // removeNode closes active WS3 and prevents stale WS3 from marking session back online
    const reg3 = await hub.registerWsConnection(
      "ws-dup-node",
      async () => {},
      async () => {},
      {
        authNodeId: "ws-dup-node",
        closeWs: (reason) => {
          closeReasons.push(["ws3", reason]);
        },
      },
    );
    const removedHandle = hub.getNode("ws-dup-node");
    assert.equal(await hub.removeNode("ws-dup-node"), true);
    assert.equal(closeReasons.length, 3);
    assert.equal(closeReasons[2][0], "ws3");
    assert.equal(removedHandle.online, false);
    assert.equal(
      await hub.handleWsText(
        reg3.session,
        serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: "ws-dup-node" })),
        reg3.token,
      ),
      false,
    );
    assert.equal(removedHandle.online, false);

    // 2. Real nodeHttp adapter WS: superseding connection and removeNode actively close the old socket
    const openReverseWs = async (nodeId, hostname) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
        headers: { "X-Node-Id": nodeId },
      });
      const agentSec = new sec.SecSession({ isAgent: true });
      const closedPromise = new Promise((resolve) => {
        ws.once("close", (code, reason) => resolve({ code, reason: reason.toString("utf8") }));
      });
      let helloSent = false;
      const ready = new Promise((resolve, reject) => {
        ws.once("error", reject);
        ws.once("open", () => {
          ws.send(agentSec.buildInit(TOKEN, `ws-rev:a2c:${nodeId}`, nodeId), { binary: true });
        });
        ws.on("message", (data) => {
          const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
          const rec = sec.peekRecord(buf);
          if (rec && rec.flags === sec.RecType.AUTH_RESP) {
            assert.equal(
              agentSec.handleResp(TOKEN, `ws-rev:c2a:${nodeId}`, `ws-rev:${nodeId}`, buf),
              true,
            );
            const hello = serializeEnvelope(
              makeEventEnvelope("sys.hello", { node_id: nodeId, hostname }),
            );
            const { pkt } = agentSec.wrapData(
              sec.RecType.DATA_CTRL,
              `ws-rev:a2c:${nodeId}`,
              Buffer.from(hello, "utf8"),
            );
            ws.send(pkt, { binary: true });
            helloSent = true;
            resolve();
            return;
          }
          if (!helloSent) return;
          const unwrapped = agentSec.unwrapData(`ws-rev:c2a:${nodeId}`, buf);
          if (unwrapped.status === "ok" && unwrapped.flags === sec.RecType.DATA_CTRL) {
            const env = parseEnvelope(unwrapped.payload.toString("utf8"));
            if (env.type === "req" && env.op === "sys.info") {
              const reply = serializeEnvelope(
                makeRespOkEnvelope(env.id, "sys.info", { node_id: nodeId, hostname }),
              );
              const { pkt } = agentSec.wrapData(
                sec.RecType.DATA_CTRL,
                `ws-rev:a2c:${nodeId}`,
                Buffer.from(reply, "utf8"),
              );
              ws.send(pkt, { binary: true });
            }
          }
        });
      });
      await ready;
      return { ws, closedPromise };
    };

    const waitLive = hub.waitForNode("ws-live-node", 3000);
    const conn1 = await openReverseWs("ws-live-node", "live-1");
    ws1 = conn1.ws;
    const liveNode = await waitLive;
    assert.equal((await liveNode.info()).hostname, "live-1");

    const conn2 = await openReverseWs("ws-live-node", "live-2");
    ws2 = conn2.ws;
    const ws1Closed = await Promise.race([
      conn1.closedPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error("ws1 was not closed on supersede")), 2000)),
    ]);
    assert.equal(ws1Closed.code, 1000);
    assert.equal(liveNode.online, true);
    assert.equal((await liveNode.info()).hostname, "live-2");

    assert.equal(await hub.removeNode("ws-live-node"), true);
    const ws2Closed = await Promise.race([
      conn2.closedPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error("ws2 was not closed on removeNode")), 2000)),
    ]);
    assert.equal(ws2Closed.code, 1000);
    assert.equal(liveNode.online, false);
  } finally {
    if (ws1 && ws1.readyState <= WebSocket.OPEN) ws1.close();
    if (ws2 && ws2.readyState <= WebSocket.OPEN) ws2.close();
    await hub.close();
    await attached.detach();
    await new Promise((r) => server.close(r));
  }
});

test("ConsoleHub.close() marks sessions offline, closes active WS, suppresses late onNodeOffline, and prevents reaper restart", async () => {
  const hub = new ConsoleHub({
    token: TOKEN,
    rpcTimeoutMs: 2000,
    offlineSessionTtlMs: 200,
    httpOfflineTimeoutMs: 200,
  });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  let wsClient;
  try {
    let offlineCount = 0;
    hub.onNodeOffline(() => {
      offlineCount += 1;
    });

    const waitNode = hub.waitForNode("ws-close-node", 3000);
    wsClient = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": "ws-close-node" },
    });
    const wsClosedPromise = new Promise((resolve) => {
      wsClient.once("close", (code) => resolve(code));
    });
    const agentSec = new sec.SecSession({ isAgent: true });
    wsClient.once("open", () => {
      wsClient.send(agentSec.buildInit(TOKEN, "ws-rev:a2c:ws-close-node", "ws-close-node"), {
        binary: true,
      });
    });
    wsClient.on("message", (data) => {
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
      const rec = sec.peekRecord(buf);
      if (rec && rec.flags === sec.RecType.AUTH_RESP) {
        assert.equal(
          agentSec.handleResp(TOKEN, "ws-rev:c2a:ws-close-node", "ws-rev:ws-close-node", buf),
          true,
        );
        const hello = serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-close-node" }),
        );
        const { pkt } = agentSec.wrapData(
          sec.RecType.DATA_CTRL,
          "ws-rev:a2c:ws-close-node",
          Buffer.from(hello, "utf8"),
        );
        wsClient.send(pkt, { binary: true });
      }
    });

    const handle = await waitNode;
    const sess = hub._getSession("ws-close-node");
    const origToken = sess.wsToken;
    assert.equal(handle.online, true);
    assert.ok(origToken);

    await hub.close();
    assert.equal(handle.online, false);
    assert.equal(sess.online, false);
    assert.equal(sess.onlineNotified, false);
    assert.equal(sess.wsToken, undefined);

    const closeCode = await Promise.race([
      wsClosedPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error("active WS not closed on hub.close()")), 2000)),
    ]);
    assert.equal(closeCode, 1000);

    // Late unregisterWsConnection after hub.close() must not fire onNodeOffline or restart reaper
    await hub.unregisterWsConnection(sess, origToken);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(offlineCount, 0);
    assert.equal(hub["httpReaperTimer"], undefined);

    await assert.rejects(
      () => hub.waitForNode("ws-close-node", 100),
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );

    // New WS connecting after hub.close() must be rejected with 1011 by nodeHttp adapter
    const wsAfterClose = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": "ws-after-close" },
    });
    const afterCloseCode = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("new WS after hub.close() not closed")), 2000);
      const afterSec = new sec.SecSession({ isAgent: true });
      wsAfterClose.once("close", (code) => {
        clearTimeout(timer);
        resolve(code);
      });
      wsAfterClose.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
      wsAfterClose.once("open", () => {
        wsAfterClose.send(afterSec.buildInit(TOKEN, "ws-rev:a2c:ws-after-close", "ws-after-close"), {
          binary: true,
        });
      });
      wsAfterClose.on("message", (data) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
        const rec = sec.peekRecord(buf);
        if (rec && rec.flags === sec.RecType.AUTH_RESP) {
          assert.equal(
            afterSec.handleResp(TOKEN, "ws-rev:c2a:ws-after-close", "ws-rev:ws-after-close", buf),
            true,
          );
          const hello = serializeEnvelope(
            makeEventEnvelope("sys.hello", { node_id: "ws-after-close" }),
          );
          const { pkt } = afterSec.wrapData(
            sec.RecType.DATA_CTRL,
            "ws-rev:a2c:ws-after-close",
            Buffer.from(hello, "utf8"),
          );
          wsAfterClose.send(pkt, { binary: true });
        }
      });
    });
    assert.equal(afterCloseCode, 1011);
  } finally {
    if (wsClient && wsClient.readyState <= WebSocket.OPEN) wsClient.close();
    await hub.close();
    await attached.detach();
    await new Promise((r) => server.close(r));
  }
});

test("ConsoleHub._sendRpc captures sendCtrlFn and skips microtask send on same-tick reconnect or disconnect", async () => {
  const hub = new ConsoleHub({ token: TOKEN, rpcTimeoutMs: 1000 });
  try {
    // 1. Same-tick reconnect: failed RPC from old connection must never be sent to new connection
    const sentOld = [];
    const sentNew = [];
    const reg1 = await hub.registerWsConnection(
      "ws-rpc-race",
      async (text) => {
        sentOld.push(text);
      },
      async () => {},
      { authNodeId: "ws-rpc-race" },
    );
    const node = hub.getNode("ws-rpc-race");
    const rpcPromise = node.rpc("sys.info", {});

    // Synchronously supersede in the same tick before _sendRpc microtask runs
    const reg2Promise = hub.registerWsConnection(
      "ws-rpc-race",
      async (text) => {
        sentNew.push(text);
      },
      async () => {},
      { authNodeId: "ws-rpc-race" },
    );
    await reg2Promise;

    await assert.rejects(
      () => rpcPromise,
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sentOld.length, 0);
    assert.equal(sentNew.length, 0);

    // 2. Same-tick disconnect without reconnect: no TypeError and no send
    const rpcPromise2 = node.rpc("sys.info", {});
    void hub.unregisterWsConnection(reg1.session, reg1.session.wsToken);
    await assert.rejects(
      () => rpcPromise2,
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sentNew.length, 0);

    // 3. Transport sendCtrlFn cleared before microtask without failActive rejects with OpsletError, not TypeError
    const sent3 = [];
    const reg3 = await hub.registerWsConnection(
      "ws-rpc-clear",
      async (text) => {
        sent3.push(text);
      },
      async () => {},
      { authNodeId: "ws-rpc-clear" },
    );
    const node3 = hub.getNode("ws-rpc-clear");
    const rpcPromise3 = node3.rpc("sys.info", {});
    reg3.session.sendCtrlFn = undefined;
    await assert.rejects(
      () => rpcPromise3,
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.equal(sent3.length, 0);

    // 4. Unserializable RPC payload rejects without leaking pendingRpcs or timers
    const reg4 = await hub.registerWsConnection(
      "ws-rpc-bad-payload",
      async () => {},
      async () => {},
      { authNodeId: "ws-rpc-bad-payload" },
    );
    const node4 = hub.getNode("ws-rpc-bad-payload");
    let timersCreated = 0;
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = ((...args) => {
      timersCreated += 1;
      return origSetTimeout(...args);
    });
    try {
      await assert.rejects(
        () => node4.rpc("sys.info", { bad: 1n }, { timeoutMs: 60_000 }),
        TypeError,
      );
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
    assert.equal(reg4.session.pendingRpcs.size, 0);
    assert.equal(timersCreated, 0);
  } finally {
    await hub.close();
  }
});

test("sys.hello nodeId rebind closes superseded prev session and token-omitted WS handlers stay compatible", async () => {
  const hub = new ConsoleHub({ token: TOKEN, rpcTimeoutMs: 2000 });
  try {
    const closeCalls = [];
    const offlineIds = [];
    hub.onNodeOffline((n) => offlineIds.push(n.nodeId));

    // 1. sys.hello rebinding nodeId supersedes prev session, invokes prev closeWs, and rejects stale messages
    const prevReg = await hub.registerWsConnection(
      "ws-rebind-target",
      async () => {},
      async () => {},
      {
        authNodeId: "ws-rebind-target",
        closeWs: (reason) => closeCalls.push(["prev", reason]),
      },
    );
    assert.equal(
      await hub.handleWsText(
        prevReg.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-rebind-target", hostname: "old-host" }),
        ),
        prevReg.token,
      ),
      true,
    );

    const newReg = await hub.registerWsConnection(
      "ws-rebind-temp",
      async () => {},
      async () => {},
      {
        deferOnlineNotify: true,
        closeWs: (reason) => closeCalls.push(["new", reason]),
      },
    );
    assert.equal(
      await hub.handleWsText(
        newReg.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-rebind-target", hostname: "new-host" }),
        ),
        newReg.token,
      ),
      true,
    );
    assert.equal(closeCalls.length, 1);
    assert.equal(closeCalls[0][0], "prev");
    assert.equal(prevReg.session.online, false);
    assert.equal(prevReg.session.wsToken, undefined);
    assert.deepEqual(offlineIds, ["ws-rebind-target"]);

    assert.equal(
      await hub.handleWsText(
        prevReg.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-rebind-target", hostname: "stale-host" }),
        ),
        prevReg.token,
      ),
      false,
    );
    assert.equal(
      await hub.handleWsBinary(
        prevReg.session,
        encodeFrame({
          kind: StreamKind.STDOUT,
          flags: 0,
          streamId: 902,
          seq: 1,
          payload: Buffer.from("stale-rebind-frame"),
        }),
        prevReg.token,
      ),
      false,
    );
    assert.equal(hub.getNode("ws-rebind-target").online, true);
    assert.equal(newReg.session.metadata.hostname, "new-host");
    assert.equal(newReg.session.mux.earlyFrames.size, 0);

    // 2. Legacy calls without token argument remain backward-compatible
    const legacyReg = await hub.registerWsConnection(
      "ws-legacy-call",
      async () => {},
      async () => {},
      { authNodeId: "ws-legacy-call", deferOnlineNotify: true },
    );
    assert.equal(
      await hub.handleWsText(
        legacyReg.session,
        serializeEnvelope(
          makeEventEnvelope("sys.hello", { node_id: "ws-legacy-call", hostname: "legacy-host" }),
        ),
      ),
      true,
    );
    assert.equal(legacyReg.session.metadata.hostname, "legacy-host");
    assert.equal(
      await hub.handleWsBinary(
        legacyReg.session,
        encodeFrame({
          kind: StreamKind.STDOUT,
          flags: 0,
          streamId: 903,
          seq: 1,
          payload: Buffer.from("legacy-frame"),
        }),
      ),
      true,
    );
    assert.equal(await hub.ensureWsOnlineNotified(legacyReg.session), true);

    assert.equal(await hub.removeNode("ws-legacy-call"), true);
    assert.equal(
      await hub.handleWsText(
        legacyReg.session,
        serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: "ws-legacy-call" })),
      ),
      false,
    );
  } finally {
    await hub.close();
  }
});

test("nodeHttp GET /file/{xfer_id} >1 MiB backpressure sync-destroy and TCP reset do not deadlock or leak temp files", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-bp-"));
  const hub = new ConsoleHub({ token: TOKEN });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    await hub.handleHttpPoll("bp-node", { node: { node_id: "bp-node" } });
    const sess = hub["sessions"].get("bp-node");

    // 1. Synchronous destruction inside res.write() returning false must not hang
    const syncTmp = path.join(tmpDir, "sync-destroy.bin");
    const bigPayload = crypto.randomBytes(1536 * 1024); // 1.5 MiB (>1 MiB streaming path)
    await fsp.writeFile(syncTmp, bigPayload);
    const syncStaged = new StagedFile({
      nodeId: "bp-node",
      xferId: "xfer-sync-destroy",
      streamId: 701,
      totalSize: bigPayload.length,
      filePath: syncTmp,
      tempOwned: true,
    });
    sess.stagedByXfer.set("xfer-sync-destroy", syncStaged);

    const reqPath = "/v1/agent/file/xfer-sync-destroy";
    const hdrs = signedHeaders("GET", reqPath, "bp-node");
    const lowerHeaders = Object.fromEntries(
      Object.entries(hdrs).map(([k, v]) => [k.toLowerCase(), v]),
    );
    const fakeReq = Object.assign(new Readable({ read() {} }), {
      method: "GET",
      url: reqPath,
      headers: lowerHeaders,
      socket: { destroyed: false },
    });
    fakeReq.push(null);

    const { EventEmitter } = await import("node:events");
    let writeCalls = 0;
    const fakeRes = Object.assign(new EventEmitter(), {
      destroyed: false,
      closed: false,
      writableEnded: false,
      writableAborted: false,
      headersSent: false,
      socket: Object.assign(new EventEmitter(), { destroyed: false }),
      writeHead() {
        this.headersSent = true;
        return this;
      },
      write() {
        writeCalls += 1;
        this.destroyed = true;
        this.closed = true;
        this.socket.destroyed = true;
        return false;
      },
      end() {
        this.writableEnded = true;
        return this;
      },
      destroy() {
        this.destroyed = true;
        this.closed = true;
        return this;
      },
    });

    server.emit("request", fakeReq, fakeRes);
    // Poll until write() fired and releaseDownload() ran so cleanup() unlinks syncTmp
    const deadline1 = Date.now() + 3000;
    while (writeCalls === 0 && Date.now() < deadline1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(writeCalls, 1, "expected first streaming chunk write");
    await syncStaged.cleanup();
    let syncRemoved = false;
    while (Date.now() < deadline1) {
      try {
        await fsp.access(syncTmp);
      } catch {
        syncRemoved = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(syncRemoved, true, "sync-destroyed download must release activeDownloads and unlink temp file");
    assert.equal(syncStaged["activeDownloads"], 0);

    // 2. Real TCP reset mid-download on >1 MiB file must also release activeDownloads and unlink temp file
    const rstTmp = path.join(tmpDir, "tcp-rst.bin");
    const rstPayload = crypto.randomBytes(2 * 1024 * 1024);
    await fsp.writeFile(rstTmp, rstPayload);
    const rstStaged = new StagedFile({
      nodeId: "bp-node",
      xferId: "xfer-tcp-rst",
      streamId: 702,
      totalSize: rstPayload.length,
      filePath: rstTmp,
      tempOwned: true,
    });
    sess.stagedByXfer.set("xfer-tcp-rst", rstStaged);

    const rstPath = "/v1/agent/file/xfer-tcp-rst";
    const rstHdrs = signedHeaders("GET", rstPath, "bp-node");
    await new Promise((resolve, reject) => {
      const sock = net.connect(port, "127.0.0.1", () => {
        const rawReq =
          `GET ${rstPath} HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${port}\r\n` +
          Object.entries(rstHdrs)
            .map(([k, v]) => `${k}: ${v}`)
            .join("\r\n") +
          "\r\n\r\n";
        sock.write(rawReq);
      });
      sock.once("data", () => {
        sock.resetAndDestroy();
        resolve();
      });
      sock.once("error", reject);
    });

    await rstStaged.cleanup();
    const deadline2 = Date.now() + 3000;
    let rstRemoved = false;
    while (Date.now() < deadline2) {
      try {
        await fsp.access(rstTmp);
      } catch {
        rstRemoved = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(rstRemoved, true, "TCP-reset download must release activeDownloads and unlink temp file");
    assert.equal(rstStaged["activeDownloads"], 0);
  } finally {
    await attached.detach();
    await new Promise((r) => server.close(r));
    await hub.close();
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("nodeHttp GET /file/{xfer_id} >1 MiB refreshes activity during slow hashing and streaming", async () => {
  const hub = new ConsoleHub({ token: TOKEN });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    await hub.handleHttpPoll("slow-node", { node: { node_id: "slow-node" } });
    const node = hub.getNode("slow-node");
    const sess = hub["sessions"].get("slow-node");

    const payload = crypto.randomBytes(1536 * 1024); // 1.5 MiB (24 x 64 KiB chunks)
    // Short idle timeout (220ms); both hashing (~288ms) and streaming (~288ms) exceed it individually
    const putPromise = node.putFile(payload, "/tmp/slow.bin", { timeoutMs: 220 });

    const poll = await hub.handleHttpPoll("slow-node", { node: { node_id: "slow-node" } });
    const initReq = poll.messages.find((m) => m.op === "file.put.init");
    assert.ok(initReq);

    await hub.handleHttpReply("slow-node", {
      node_id: "slow-node",
      messages: [
        makeRespOkEnvelope(initReq.id, "file.put.init", {
          xfer_id: "xfer-slow-js",
          stream_id: 711,
        }),
      ],
    });

    const staged = sess.stagedByXfer.get("xfer-slow-js");
    assert.ok(staged);
    const origStreamRange = staged.streamRange.bind(staged);
    let streamPasses = 0;
    let activityHits = 0;
    const origOnActivity = staged.onActivity;
    staged.onActivity = () => {
      activityHits += 1;
      origOnActivity?.();
    };
    staged.streamRange = async (start, end, onChunk, chunkSize) => {
      streamPasses += 1;
      return origStreamRange(
        start,
        end,
        async (chunk) => {
          await new Promise((r) => setTimeout(r, 12));
          return onChunk(chunk);
        },
        chunkSize,
      );
    };

    const dlPath = "/v1/agent/file/xfer-slow-js";
    const resp = await fetch(`http://127.0.0.1:${port}${dlPath}`, {
      headers: signedHeaders("GET", dlPath, "slow-node"),
    });
    assert.equal(resp.status, 200);
    const got = Buffer.from(await resp.arrayBuffer());
    assert.equal(got.length, payload.length);
    assert.equal(sec.sha256Hex(got), sec.sha256Hex(payload));
    assert.equal(streamPasses, 2, "expected separate hash and stream passes for >1 MiB");
    assert.ok(activityHits > 20, `expected mid-transfer activity refreshes, got ${activityHits}`);

    await hub.handleHttpReply("slow-node", {
      node_id: "slow-node",
      messages: [
        makeEventEnvelope("file.done", {
          xfer_id: "xfer-slow-js",
          stream_id: 711,
          size: payload.length,
        }),
      ],
    });

    const res = await putPromise;
    assert.equal(res.size, payload.length);
    assert.equal(res.xferId, "xfer-slow-js");
  } finally {
    await attached.detach();
    await new Promise((r) => server.close(r));
    await hub.close();
  }
});

test("reverse HTTP putFile validates xfer_id/stream_id, rejects conflicts without corrupting active transfers", async () => {
  const hub = new ConsoleHub({ token: TOKEN });

  try {
    await hub.handleHttpPoll("val-node", { node: { node_id: "val-node" } });
    const node = hub.getNode("val-node");
    const sess = hub["sessions"].get("val-node");

    const invalidReplies = [
      { stream_id: 10 },
      { xfer_id: "", stream_id: 10 },
      { xfer_id: "bad/xfer", stream_id: 10 },
      { xfer_id: 123, stream_id: 10 },
      { xfer_id: "ok-xfer" },
      { xfer_id: "ok-xfer", stream_id: 0 },
      { xfer_id: "ok-xfer", stream_id: -5 },
      { xfer_id: "ok-xfer", stream_id: 1.5 },
      { xfer_id: "ok-xfer", stream_id: "10" },
      { xfer_id: "ok-xfer", stream_id: 0x100000000 },
    ];

    for (const badData of invalidReplies) {
      const p = node.putFile(Readable.from([Buffer.from("invalid-id-test")]), "/tmp/bad.bin", {
        timeoutMs: 2000,
      });
      // Drain poll after microtask so stageStreamToTemp completes and RPC is queued
      let initReq;
      for (let i = 0; i < 50 && !initReq; i += 1) {
        const poll = await hub.handleHttpPoll("val-node", { node: { node_id: "val-node" } });
        initReq = poll.messages.find((m) => m.op === "file.put.init");
        if (!initReq) await new Promise((r) => setTimeout(r, 5));
      }
      assert.ok(initReq, "expected file.put.init request");
      await hub.handleHttpReply("val-node", {
        node_id: "val-node",
        messages: [makeRespOkEnvelope(initReq.id, "file.put.init", badData)],
      });
      await assert.rejects(
        () => p,
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(sess.stagedByXfer.size, 0);
      assert.equal(sess.stagedByStream.size, 0);
    }

    // Active transfer A
    const putA = node.putFile(Buffer.from("active-transfer-A"), "/tmp/a.bin", { timeoutMs: 3000 });
    const pollA = await hub.handleHttpPoll("val-node", { node: { node_id: "val-node" } });
    const initA = pollA.messages.find((m) => m.op === "file.put.init");
    assert.ok(initA);
    await hub.handleHttpReply("val-node", {
      node_id: "val-node",
      messages: [makeRespOkEnvelope(initA.id, "file.put.init", { xfer_id: "xfer-a", stream_id: 81 })],
    });
    const stagedA = sess.stagedByXfer.get("xfer-a");
    assert.ok(stagedA);

    // Conflicting transfer B with duplicate xfer_id must be rejected without aborting or removing A
    const putB = node.putFile(Readable.from([Buffer.from("conflict-B")]), "/tmp/b.bin", {
      timeoutMs: 3000,
    });
    let initB;
    for (let i = 0; i < 50 && !initB; i += 1) {
      const pollB = await hub.handleHttpPoll("val-node", { node: { node_id: "val-node" } });
      initB = pollB.messages.find((m) => m.op === "file.put.init");
      if (!initB) await new Promise((r) => setTimeout(r, 5));
    }
    assert.ok(initB);
    await hub.handleHttpReply("val-node", {
      node_id: "val-node",
      messages: [makeRespOkEnvelope(initB.id, "file.put.init", { xfer_id: "xfer-a", stream_id: 82 })],
    });
    await assert.rejects(
      () => putB,
      (err) => err instanceof OpsletError && err.code === ErrorCode.CONFLICT,
    );
    assert.equal(sess.stagedByXfer.get("xfer-a"), stagedA);
    assert.equal(sess.stagedByStream.get(81), stagedA);
    assert.equal(sess.stagedByStream.has(82), false);

    // Conflicting transfer C with duplicate stream_id must be rejected without aborting or removing A
    const putC = node.putFile(Buffer.from("conflict-C"), "/tmp/c.bin", { timeoutMs: 3000 });
    const pollC = await hub.handleHttpPoll("val-node", { node: { node_id: "val-node" } });
    const initC = pollC.messages.find((m) => m.op === "file.put.init");
    assert.ok(initC);
    await hub.handleHttpReply("val-node", {
      node_id: "val-node",
      messages: [makeRespOkEnvelope(initC.id, "file.put.init", { xfer_id: "xfer-c", stream_id: 81 })],
    });
    await assert.rejects(
      () => putC,
      (err) => err instanceof OpsletError && err.code === ErrorCode.CONFLICT,
    );
    assert.equal(sess.stagedByXfer.get("xfer-a"), stagedA);
    assert.equal(sess.stagedByStream.get(81), stagedA);
    assert.equal(sess.stagedByXfer.has("xfer-c"), false);

    // Ensure no spurious file.abort was queued for active transfer A
    const checkPoll = await hub.handleHttpPoll("val-node", { node: { node_id: "val-node" } });
    assert.equal(
      checkPoll.messages.some((m) => m.op === "file.abort"),
      false,
      "rejected conflicting putFile must not emit file.abort for existing transfer",
    );

    // Complete A cleanly
    await hub.handleHttpReply("val-node", {
      node_id: "val-node",
      messages: [
        makeEventEnvelope("file.done", {
          xfer_id: "xfer-a",
          stream_id: 81,
          size: Buffer.byteLength("active-transfer-A"),
        }),
      ],
    });
    const resA = await putA;
    assert.equal(resA.xferId, "xfer-a");
    assert.equal(resA.size, Buffer.byteLength("active-transfer-A"));
    assert.equal(sess.stagedByXfer.size, 0);
    assert.equal(sess.stagedByStream.size, 0);
  } finally {
    await hub.close();
  }
});

test("attachToServer stacked mounts: detaching inner first preserves outer mount, host routes, and WS upgrades without duplicate calls", async () => {
  const hubA = new ConsoleHub({ token: TOKEN });
  const hubB = new ConsoleHub({ token: TOKEN });

  const hostHttpHits = [];
  const hostUpgradeHits = [];
  const hostReqListener = (req, res) => {
    hostHttpHits.push(req.url);
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(`host:${req.url}`);
  };
  const hostWss = new WebSocketServer({ noServer: true });
  hostWss.on("connection", (ws, req) => {
    ws.on("message", (msg) => ws.send(`host-ws:${req.url}:${msg.toString()}`));
  });
  const hostUpgradeListener = (req, socket, head) => {
    hostUpgradeHits.push(req.url);
    hostWss.handleUpgrade(req, socket, head, (ws) => hostWss.emit("connection", ws, req));
  };

  const server = http.createServer(hostReqListener);
  server.on("upgrade", hostUpgradeListener);

  const attachedA = attachToServer(server, hubA, { prefix: "/v1/a" });
  const attachedB = attachToServer(server, hubB, { prefix: "/v1/b" });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  const connectOpsletWs = async (wsPath, nodeId, targetHub) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}${wsPath}`, {
      headers: { "X-Node-Id": nodeId },
    });
    const clientSec = new sec.SecSession({ isAgent: true });
    await new Promise((resolve, reject) => {
      ws.once("open", () => {
        ws.send(clientSec.buildInit(TOKEN, `ws-rev:a2c:${nodeId}`, nodeId), { binary: true });
      });
      ws.once("message", (data) => {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
        if (clientSec.handleResp(TOKEN, `ws-rev:c2a:${nodeId}`, `ws-rev:${nodeId}`, buf)) {
          resolve();
        } else {
          reject(new Error("handshake failed"));
        }
      });
      ws.once("error", reject);
      ws.once("unexpected-response", (_req, res) =>
        reject(new Error(`unexpected ws status ${res.statusCode}`)),
      );
    });
    const helloBytes = Buffer.from(
      serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: nodeId })),
      "utf8",
    );
    ws.send(clientSec.wrapData(sec.RecType.DATA_CTRL, `ws-rev:a2c:${nodeId}`, helloBytes).pkt, {
      binary: true,
    });
    const node = await targetHub.waitForNode(nodeId, 3000);
    assert.equal(node.nodeId, nodeId);
    ws.close();
  };

  const connectHostWs = (wsPath, payload) =>
    new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}${wsPath}`);
      ws.once("open", () => ws.send(payload));
      ws.once("message", (data) => {
        ws.close();
        resolve(data.toString());
      });
      ws.once("error", reject);
      ws.once("unexpected-response", (_req, res) =>
        reject(new Error(`unexpected host ws status ${res.statusCode}`)),
      );
    });

  const postPoll = async (pollPath, nodeId) => {
    const body = Buffer.from(JSON.stringify({ node: { node_id: nodeId }, wait_ms: 0 }), "utf8");
    return fetch(`http://127.0.0.1:${port}${pollPath}`, {
      method: "POST",
      headers: signedHeaders("POST", pollPath, nodeId, body),
      body,
    });
  };

  try {
    // Both mounts and host routes work before any detach
    assert.equal((await postPoll("/v1/a/poll", "node-a1")).status, 200);
    assert.equal((await postPoll("/v1/b/poll", "node-b1")).status, 200);
    await connectOpsletWs("/v1/a/ws", "ws-a1", hubA);
    await connectOpsletWs("/v1/b/ws", "ws-b1", hubB);

    const hostBefore = await fetch(`http://127.0.0.1:${port}/host-before`);
    assert.equal(hostBefore.status, 200);
    assert.equal(await hostBefore.text(), "host:/host-before");
    assert.deepEqual(hostHttpHits, ["/host-before"]);
    assert.equal(await connectHostWs("/host-ws", "ping1"), "host-ws:/host-ws:ping1");
    assert.deepEqual(hostUpgradeHits, ["/host-ws"]);

    // Detach INNER mount A first (and repeat detach to verify idempotency)
    await attachedA.detach();
    await attachedA.detach();

    // A's HTTP and WS prefixes must no longer be intercepted; they fall through to host ONCE
    hostHttpHits.length = 0;
    hostUpgradeHits.length = 0;

    const detachedAPoll = await postPoll("/v1/a/poll", "node-a2");
    assert.equal(detachedAPoll.status, 200);
    assert.equal(await detachedAPoll.text(), "host:/v1/a/poll");
    assert.deepEqual(hostHttpHits, ["/v1/a/poll"]);

    assert.equal(await connectHostWs("/v1/a/ws", "after-a"), "host-ws:/v1/a/ws:after-a");
    assert.deepEqual(hostUpgradeHits, ["/v1/a/ws"]);

    // Host HTTP and WS routes still run exactly once (no duplicate call / ERR_HTTP_HEADERS_SENT)
    hostHttpHits.length = 0;
    hostUpgradeHits.length = 0;
    const hostMid = await fetch(`http://127.0.0.1:${port}/host-mid`);
    assert.equal(hostMid.status, 200);
    assert.equal(await hostMid.text(), "host:/host-mid");
    assert.deepEqual(hostHttpHits, ["/host-mid"]);
    assert.equal(await connectHostWs("/host-ws", "ping2"), "host-ws:/host-ws:ping2");
    assert.deepEqual(hostUpgradeHits, ["/host-ws"]);

    // Outer mount B still handles both HTTP and WS cleanly
    assert.equal((await postPoll("/v1/b/poll", "node-b2")).status, 200);
    await connectOpsletWs("/v1/b/ws", "ws-b2", hubB);

    // Now detach OUTER mount B (and repeat detach for idempotency)
    await attachedB.detach();
    await attachedB.detach();

    // Original host listeners are restored cleanly with zero Opslet listeners remaining
    assert.deepEqual(server.listeners("request"), [hostReqListener]);
    assert.deepEqual(server.listeners("upgrade"), [hostUpgradeListener]);

    hostHttpHits.length = 0;
    hostUpgradeHits.length = 0;
    const detachedBPoll = await postPoll("/v1/b/poll", "node-b3");
    assert.equal(detachedBPoll.status, 200);
    assert.equal(await detachedBPoll.text(), "host:/v1/b/poll");
    assert.deepEqual(hostHttpHits, ["/v1/b/poll"]);
    assert.equal(await connectHostWs("/v1/b/ws", "after-b"), "host-ws:/v1/b/ws:after-b");
    assert.deepEqual(hostUpgradeHits, ["/v1/b/ws"]);
  } finally {
    await attachedA.detach();
    await attachedB.detach();
    await hubA.close();
    await hubB.close();
    for (const c of hostWss.clients) c.terminate();
    await new Promise((r) => hostWss.close(r));
    await new Promise((r) => server.close(r));
  }
});

test("attachToServer 3-layer out-of-order/concurrent detach preserves post-attach host listeners and registration order", async () => {
  const hubA = new ConsoleHub({ token: TOKEN });
  const hubB = new ConsoleHub({ token: TOKEN });
  const hubC = new ConsoleHub({ token: TOKEN });

  const reqOrder = [];
  const upgOrder = [];
  const hostWss = new WebSocketServer({ noServer: true });
  hostWss.on("connection", (ws) => {
    ws.on("message", (msg) => ws.send(`ok:${msg.toString()}`));
  });

  const req1 = (req, _res) => {
    reqOrder.push(`req1:${req.url}`);
  };
  const req2 = (req, res) => {
    reqOrder.push(`req2:${req.url}`);
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(reqOrder.join(","));
  };
  const reqOnce = (req, _res) => {
    reqOrder.push(`reqOnce:${req.url}`);
  };
  const upg1 = (req, _socket, _head) => {
    upgOrder.push(`upg1:${req.url}`);
  };
  const upg2 = (req, socket, head) => {
    upgOrder.push(`upg2:${req.url}`);
    hostWss.handleUpgrade(req, socket, head, (ws) => hostWss.emit("connection", ws, req));
  };

  const server = http.createServer();
  server.on("request", req1);
  server.on("upgrade", upg1);

  const attachedA = attachToServer(server, hubA, { prefix: "/v1/a" });
  const attachedB = attachToServer(server, hubB, { prefix: "/v1/b" });
  const attachedC = attachToServer(server, hubC, { prefix: "/v1/c" });

  // Add ordinary & once host listeners AFTER attachToServer
  server.on("request", req2);
  server.once("request", reqOnce);
  server.on("upgrade", upg2);

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  const postPoll = async (pollPath, nodeId) => {
    const body = Buffer.from(JSON.stringify({ node: { node_id: nodeId }, wait_ms: 0 }), "utf8");
    return fetch(`http://127.0.0.1:${port}${pollPath}`, {
      method: "POST",
      headers: signedHeaders("POST", pollPath, nodeId, body),
      body,
    });
  };

  const echoHostWs = (wsPath, payload) =>
    new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}${wsPath}`);
      ws.once("open", () => ws.send(payload));
      ws.once("message", (data) => {
        ws.close();
        resolve(data.toString());
      });
      ws.once("error", reject);
    });

  try {
    // Verify all 3 mounts and host listeners (including once listener)
    assert.equal((await postPoll("/v1/a/poll", "n3-a")).status, 200);
    assert.equal((await postPoll("/v1/b/poll", "n3-b")).status, 200);
    assert.equal((await postPoll("/v1/c/poll", "n3-c")).status, 200);

    reqOrder.length = 0;
    const r1 = await fetch(`http://127.0.0.1:${port}/host-1`);
    assert.equal(r1.status, 200);
    assert.deepEqual(reqOrder, ["req1:/host-1", "req2:/host-1", "reqOnce:/host-1"]);

    // Detach MIDDLE mount B concurrently twice (idempotent)
    await Promise.all([attachedB.detach(), attachedB.detach()]);

    // B now falls through to host (reqOnce must NOT fire again); A and C remain active
    reqOrder.length = 0;
    const rB = await postPoll("/v1/b/poll", "n3-b2");
    assert.equal(rB.status, 200);
    assert.deepEqual(reqOrder, ["req1:/v1/b/poll", "req2:/v1/b/poll"]);

    assert.equal((await postPoll("/v1/a/poll", "n3-a2")).status, 200);
    assert.equal((await postPoll("/v1/c/poll", "n3-c2")).status, 200);

    upgOrder.length = 0;
    assert.equal(await echoHostWs("/v1/b/ws", "mid"), "ok:mid");
    assert.deepEqual(upgOrder, ["upg1:/v1/b/ws", "upg2:/v1/b/ws"]);

    // Add another host listener synchronously right before concurrent detach of remaining mounts (A & C)
    const reqSync = (req, _res) => {
      reqOrder.push(`reqSync:${req.url}`);
    };
    server.on("request", reqSync);
    await Promise.all([attachedA.detach(), attachedC.detach()]);

    // Repeat detach on all mounts must not disturb restored host listeners
    await Promise.all([attachedA.detach(), attachedB.detach(), attachedC.detach()]);

    // All host listeners (pre-attach, post-attach, and sync-before-detach) are restored in exact order
    assert.deepEqual(server.listeners("request"), [req1, req2, reqSync]);
    assert.deepEqual(server.listeners("upgrade"), [upg1, upg2]);

    reqOrder.length = 0;
    const rFinal = await fetch(`http://127.0.0.1:${port}/v1/c/poll`);
    assert.equal(rFinal.status, 200);
    assert.deepEqual(reqOrder, ["req1:/v1/c/poll", "req2:/v1/c/poll", "reqSync:/v1/c/poll"]);

    upgOrder.length = 0;
    assert.equal(await echoHostWs("/v1/a/ws", "end"), "ok:end");
    assert.deepEqual(upgOrder, ["upg1:/v1/a/ws", "upg2:/v1/a/ws"]);
  } finally {
    await Promise.all([attachedA.detach(), attachedB.detach(), attachedC.detach()]);
    await hubA.close();
    await hubB.close();
    await hubC.close();
    for (const c of hostWss.clients) c.terminate();
    await new Promise((r) => hostWss.close(r));
    await new Promise((r) => server.close(r));
  }
});

test("nodeHttp reverse WS handles secretProvider errors with 1011 on handshake and keeps session alive on rekey", async () => {
  const nodeId = "js-ws-secret-err-node";
  const rxAad = `ws-rev:c2a:${nodeId}`;
  const txAad = `ws-rev:a2c:${nodeId}`;
  const channelId = `ws-rev:${nodeId}`;

  const warnings = [];
  const logger = {
    warn(msg, meta) {
      warnings.push({ msg, meta });
    },
    error() {},
  };

  let mode = "throw";
  let preCalls = 0;
  const hub = new ConsoleHub({
    logger,
    secretProvider: async () => {
      if (mode === "throw") {
        throw new Error("secret store unreachable");
      }
      if (mode === "throw-second") {
        preCalls += 1;
        if (preCalls === 1) return TOKEN;
        throw new Error("secret store failed on second pre-session init");
      }
      return TOKEN;
    },
  });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    // 1. Initial handshake secretProvider throw -> logs warning and closes with 1011 (not 4401).
    warnings.length = 0;
    const ws1 = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": nodeId },
    });
    const close1 = new Promise((resolve) => ws1.once("close", (code, reason) => resolve({ code, reason: reason.toString() })));
    await new Promise((resolve, reject) => {
      ws1.once("open", resolve);
      ws1.once("error", reject);
    });
    const sec1 = new sec.SecSession({ isAgent: true });
    ws1.send(sec1.buildInit(TOKEN, txAad, nodeId), { binary: true });
    const res1 = await close1;
    assert.equal(res1.code, 1011);
    assert.ok(warnings.some((w) => w.msg.includes("resolveSecret failed")));

    // 2. Pre-session second AUTH_INIT secretProvider throw -> closes with 1011.
    mode = "throw-second";
    preCalls = 0;
    warnings.length = 0;
    const ws2 = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": nodeId },
    });
    const close2 = new Promise((resolve) => ws2.once("close", (code) => resolve(code)));
    await new Promise((resolve, reject) => {
      ws2.once("open", resolve);
      ws2.once("error", reject);
    });
    const sec2 = new sec.SecSession({ isAgent: true });
    const firstResp2 = new Promise((resolve) => ws2.once("message", (d) => resolve(Buffer.from(d))));
    ws2.send(sec2.buildInit(TOKEN, txAad, nodeId), { binary: true });
    const respPkt2 = await firstResp2;
    assert.equal(sec2.handleResp(TOKEN, rxAad, channelId, respPkt2), true);
    ws2.send(sec2.buildInit(TOKEN, txAad, nodeId), { binary: true });
    const code2 = await close2;
    assert.equal(code2, 1011);
    assert.ok(warnings.some((w) => w.msg.includes("resolveSecret failed")));

    // 3. Active session: transient secretProvider throw during in-band rekey must log warning
    //    and keep connection alive (NOT close with 1002); recovery rekey must also succeed.
    mode = "ok";
    warnings.length = 0;
    const ws3 = new WebSocket(`ws://127.0.0.1:${port}/v1/agent/ws`, {
      headers: { "X-Node-Id": nodeId },
    });
    let ws3Closed = false;
    ws3.once("close", () => {
      ws3Closed = true;
    });
    await new Promise((resolve, reject) => {
      ws3.once("open", resolve);
      ws3.once("error", reject);
    });
    const sec3 = new sec.SecSession({ isAgent: true });
    const msgQueue = [];
    const waiters = [];
    ws3.on("message", (d) => {
      const buf = Buffer.from(d);
      if (waiters.length > 0) {
        waiters.shift()(buf);
      } else {
        msgQueue.push(buf);
      }
    });
    const nextMsg = () =>
      msgQueue.length > 0
        ? Promise.resolve(msgQueue.shift())
        : new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error("timed out waiting for ws msg")), 3000);
            waiters.push((b) => {
              clearTimeout(timer);
              resolve(b);
            });
          });

    ws3.send(sec3.buildInit(TOKEN, txAad, nodeId), { binary: true });
    const resp3 = await nextMsg();
    assert.equal(sec3.handleResp(TOKEN, rxAad, channelId, resp3), true);

    const helloEnv = makeEventEnvelope("sys.hello", { node: { node_id: nodeId } });
    ws3.send(sec3.wrapData(sec.RecType.DATA_CTRL, txAad, Buffer.from(serializeEnvelope(helloEnv), "utf8")).pkt, { binary: true });
    await hub.waitForNode(nodeId, 3000);
    const node = hub.getNode(nodeId);
    assert.equal(node.online, true);

    // Transient secretProvider failure during active session rekey.
    mode = "throw";
    ws3.send(sec3.buildInit(TOKEN, txAad, nodeId), { binary: true });

    // Session must remain open and handle sys.ping over existing keys.
    const pingPromise = node.ping(3000);
    const pingWire = await nextMsg();
    const unPing = sec3.unwrapData(rxAad, pingWire);
    assert.equal(unPing.status, "ok");
    const reqObj = parseEnvelope(unPing.payload.toString("utf8"));
    const pongEnv = makeRespOkEnvelope(reqObj.id, "sys.ping", { pong: true });
    ws3.send(sec3.wrapData(sec.RecType.DATA_CTRL, txAad, Buffer.from(serializeEnvelope(pongEnv), "utf8")).pkt, { binary: true });
    const pongRes = await pingPromise;
    assert.equal(pongRes.pong, true);
    assert.equal(ws3Closed, false);
    assert.equal(node.online, true);
    assert.ok(warnings.some((w) => w.msg.includes("resolveSecret failed") && w.meta?.rekey === true));

    // Subsequent rekey after secretProvider recovers must succeed and serve RPC on new keys.
    mode = "ok";
    ws3.send(sec3.buildInit(TOKEN, txAad, nodeId), { binary: true });
    const rekeyResp = await nextMsg();
    assert.equal(sec3.handleResp(TOKEN, rxAad, channelId, rekeyResp), true);

    const pingPromise2 = node.ping(3000);
    const pingWire2 = await nextMsg();
    const unPing2 = sec3.unwrapData(rxAad, pingWire2);
    assert.equal(unPing2.status, "ok");
    const reqObj2 = parseEnvelope(unPing2.payload.toString("utf8"));
    const pongEnv2 = makeRespOkEnvelope(reqObj2.id, "sys.ping", { pong: true });
    ws3.send(sec3.wrapData(sec.RecType.DATA_CTRL, txAad, Buffer.from(serializeEnvelope(pongEnv2), "utf8")).pkt, { binary: true });
    const pongRes2 = await pingPromise2;
    assert.equal(pongRes2.pong, true);

    ws3.close();
  } finally {
    await attached.detach();
    await hub.close();
    await new Promise((r) => server.close(r));
  }
});

test("ConsoleHub metadata protects canonical node_id and caps keys at 64 across transports", async () => {
  const hub = new ConsoleHub({ token: TOKEN, longPollMs: 0 });
  try {
    // 1. Reverse HTTP poll: malformed node_id values must never overwrite canonical metadata.node_id.
    await hub.handleHttpPoll("node-http", { node: { node_id: "node-http", role: "worker" } });
    for (const badId of ["", "   ", 0, false, null, 123, { a: 1 }, ["x"]]) {
      await hub.handleHttpPoll("node-http", {
        node: { node_id: badId, role: "updated", __proto__: { polluted: true } },
      });
      const meta = hub.getNode("node-http").metadata;
      assert.equal(meta.node_id, "node-http");
      assert.equal(meta.role, "updated");
      assert.equal(({}).polluted, undefined);
    }

    // Fill up to 64 total keys (including node_id + role = 2 existing, add 62 more + 10 overflow).
    const bulk = {};
    for (let i = 0; i < 72; i += 1) {
      bulk[`k${i}`] = `v${i}`;
    }
    await hub.handleHttpPoll("node-http", { node: bulk });
    const metaAtCap = hub.getNode("node-http").metadata;
    assert.equal(Object.keys(metaAtCap).length, 64);
    assert.equal(metaAtCap.node_id, "node-http");
    assert.equal(metaAtCap.k0, "v0");
    assert.equal(metaAtCap.k61, "v61");
    assert.equal("k62" in metaAtCap, false);

    // Existing key can still be updated in-place when at cap, while new keys are ignored.
    await hub.handleHttpPoll("node-http", {
      node: { node_id: "", k0: "v0-updated", extra_after_cap: "dropped" },
    });
    const metaAfterUpdate = hub.getNode("node-http").metadata;
    assert.equal(Object.keys(metaAfterUpdate).length, 64);
    assert.equal(metaAfterUpdate.node_id, "node-http");
    assert.equal(metaAfterUpdate.k0, "v0-updated");
    assert.equal("extra_after_cap" in metaAfterUpdate, false);

    // 2. Reverse WS sys.hello: malformed node_id never overwrites canonical node_id and cap holds.
    const { session: wsSess, token: wsTok } = await hub.registerWsConnection(
      "node-ws",
      async () => {},
      async () => {},
      { authNodeId: "node-ws" },
    );
    await hub.handleWsText(
      wsSess,
      serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: "", host: "ws-h1" })),
      wsTok,
    );
    assert.equal(hub.getNode("node-ws").metadata.node_id, "node-ws");
    assert.equal(hub.getNode("node-ws").metadata.host, "ws-h1");
    await hub.handleWsText(
      wsSess,
      serializeEnvelope(makeEventEnvelope("sys.hello", { node_id: 0, ...bulk })),
      wsTok,
    );
    assert.equal(Object.keys(hub.getNode("node-ws").metadata).length, 64);
    assert.equal(hub.getNode("node-ws").metadata.node_id, "node-ws");

    // 3. MQTT registerMqttNode & handleMqttCtrl: canonical node_id protected and capped at 64.
    await hub.registerMqttNode(
      "node-mqtt",
      async () => {},
      async () => {},
      { node_id: "", ...bulk },
    );
    assert.equal(Object.keys(hub.getNode("node-mqtt").metadata).length, 64);
    assert.equal(hub.getNode("node-mqtt").metadata.node_id, "node-mqtt");
    await hub.handleMqttCtrl(
      "node-mqtt",
      serializeEnvelope(
        makeEventEnvelope("sys.hello", { node_id: null, k0: "mqtt-updated", overflow_key: 1 }),
      ),
    );
    const mqttMeta = hub.getNode("node-mqtt").metadata;
    assert.equal(Object.keys(mqttMeta).length, 64);
    assert.equal(mqttMeta.node_id, "node-mqtt");
    assert.equal(mqttMeta.k0, "mqtt-updated");
    assert.equal("overflow_key" in mqttMeta, false);
  } finally {
    await hub.close();
  }
});

test("nodeHttp oversized Content-Length returns signed 413 without draining body", async () => {
  const hub = new ConsoleHub({ token: TOKEN, longPollMs: 0 });
  const server = http.createServer();
  const attached = attachToServer(server, hub, {
    prefix: "/v1/agent",
    maxCtrlBodyBytes: 1024,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    const hdrs = signedHeaders("POST", "/v1/agent/poll", "n-big", Buffer.from("{}", "utf8"));
    const startedAt = Date.now();
    const rawResp = await new Promise((resolve, reject) => {
      const sock = net.connect(port, "127.0.0.1", () => {
        const lines = [
          "POST /v1/agent/poll HTTP/1.1",
          `Host: 127.0.0.1:${port}`,
          "Content-Length: 104857600",
          ...Object.entries(hdrs).map(([k, v]) => `${k}: ${v}`),
          "",
          "partial-body-only",
        ];
        // Intentionally never send the remaining ~100MB of body.
        sock.write(lines.join("\r\n"));
      });
      let acc = "";
      sock.on("data", (chunk) => {
        acc += chunk.toString("utf8");
      });
      sock.on("end", () => resolve(acc));
      sock.on("close", () => resolve(acc));
      sock.on("error", (err) => {
        if (acc.includes("413")) {
          resolve(acc);
        } else {
          reject(err);
        }
      });
      setTimeout(() => {
        sock.destroy();
        reject(new Error("timed out waiting for non-draining 413 response"));
      }, 3000);
    });
    const elapsed = Date.now() - startedAt;
    assert.ok(elapsed < 2000, `expected immediate 413 without draining, took ${elapsed}ms`);
    assert.ok(rawResp.startsWith("HTTP/1.1 413 "), `unexpected response: ${rawResp}`);
    assert.match(rawResp, /\r\nconnection:\s*close\r\n/i);
    assert.match(rawResp, /\r\nx-opslet-sig:\s*OPSLET-HMAC-SHA256 /i);
    const bodyPart = rawResp.split("\r\n\r\n")[1] || "";
    const parsed = JSON.parse(bodyPart);
    assert.equal(parsed.err.code, ErrorCode.BAD_REQUEST);
  } finally {
    await hub.close();
    await attached.detach();
    await new Promise((r) => server.close(r));
  }
});

test("nodeHttp sanitizes unexpected exceptions (500), maps BUSY (503) & INTERNAL_ERROR (500), and validates JSON (400)", async () => {
  const warnings = [];
  const hub = new ConsoleHub({
    token: TOKEN,
    longPollMs: 0,
    maxSessions: 1,
    logger: {
      warn(msg, ctx) {
        warnings.push({ msg, ctx });
      },
    },
  });
  const server = http.createServer();
  const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  try {
    // 1. Invalid JSON on /poll and /reply returns signed 400 BAD_REQUEST.
    for (const ep of ["/v1/agent/poll", "/v1/agent/reply"]) {
      const badJson = Buffer.from("{bad-json", "utf8");
      const rBad = await fetch(`http://127.0.0.1:${port}${ep}`, {
        method: "POST",
        headers: signedHeaders("POST", ep, "n1", badJson),
        body: badJson,
      });
      assert.equal(rBad.status, 400);
      assert.ok((rBad.headers.get("x-opslet-sig") || "").startsWith("OPSLET-HMAC-SHA256 "));
      const payload = await rBad.json();
      assert.equal(payload.err.code, ErrorCode.BAD_REQUEST);
    }

    // 2. maxSessions overflow (ErrorCode.BUSY) maps to HTTP 503 across /poll, /reply, /frames.
    const pollN1 = Buffer.from(JSON.stringify({ node: { node_id: "n1" } }), "utf8");
    const rOk = await fetch(`http://127.0.0.1:${port}/v1/agent/poll`, {
      method: "POST",
      headers: signedHeaders("POST", "/v1/agent/poll", "n1", pollN1),
      body: pollN1,
    });
    assert.equal(rOk.status, 200);

    const pollN2 = Buffer.from(JSON.stringify({ node: { node_id: "n2" } }), "utf8");
    const rBusyPoll = await fetch(`http://127.0.0.1:${port}/v1/agent/poll`, {
      method: "POST",
      headers: signedHeaders("POST", "/v1/agent/poll", "n2", pollN2),
      body: pollN2,
    });
    assert.equal(rBusyPoll.status, 503);
    assert.ok((rBusyPoll.headers.get("x-opslet-sig") || "").startsWith("OPSLET-HMAC-SHA256 "));
    assert.equal((await rBusyPoll.json()).err.code, ErrorCode.BUSY);

    const replyN2 = Buffer.from(JSON.stringify({ node_id: "n2", messages: [] }), "utf8");
    const rBusyReply = await fetch(`http://127.0.0.1:${port}/v1/agent/reply`, {
      method: "POST",
      headers: signedHeaders("POST", "/v1/agent/reply", "n2", replyN2),
      body: replyN2,
    });
    assert.equal(rBusyReply.status, 503);
    assert.equal((await rBusyReply.json()).err.code, ErrorCode.BUSY);

    const framesN2 = Buffer.alloc(0);
    const rBusyFrames = await fetch(`http://127.0.0.1:${port}/v1/agent/frames`, {
      method: "POST",
      headers: signedHeaders("POST", "/v1/agent/frames", "n2", framesN2),
      body: framesN2,
    });
    assert.equal(rBusyFrames.status, 503);
    assert.equal((await rBusyFrames.json()).err.code, ErrorCode.BUSY);

    // 3. OpsletError(INTERNAL_ERROR) maps to HTTP 500 on /poll, /reply, /frames.
    const origPoll = hub.handleHttpPoll.bind(hub);
    const origReply = hub.handleHttpReply.bind(hub);
    const origFrames = hub.handleHttpFrames.bind(hub);

    hub.handleHttpPoll = async () => {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "hub internal state");
    };
    hub.handleHttpReply = async () => {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "hub internal state");
    };
    hub.handleHttpFrames = async () => {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "hub internal state");
    };

    for (const [ep, body] of [
      ["/v1/agent/poll", pollN1],
      ["/v1/agent/reply", Buffer.from(JSON.stringify({ node_id: "n1", messages: [] }), "utf8")],
      ["/v1/agent/frames", Buffer.alloc(0)],
    ]) {
      const rInt = await fetch(`http://127.0.0.1:${port}${ep}`, {
        method: "POST",
        headers: signedHeaders("POST", ep, "n1", body),
        body,
      });
      assert.equal(rInt.status, 500);
      assert.ok((rInt.headers.get("x-opslet-sig") || "").startsWith("OPSLET-HMAC-SHA256 "));
      const payload = await rInt.json();
      assert.equal(payload.err.code, ErrorCode.INTERNAL_ERROR);
      assert.equal(payload.err.msg, "hub internal state");
    }

    // 4. Unexpected non-OpsletError exceptions are sanitized to signed 500 "internal error" and logged.
    hub.handleHttpPoll = async () => {
      throw new Error("secret-internal-stack-token");
    };
    hub.handleHttpReply = async () => {
      throw new Error("secret-internal-stack-token");
    };
    hub.handleHttpFrames = async () => {
      throw new Error("secret-internal-stack-token");
    };

    warnings.length = 0;
    for (const [ep, body] of [
      ["/v1/agent/poll", pollN1],
      ["/v1/agent/reply", Buffer.from(JSON.stringify({ node_id: "n1", messages: [] }), "utf8")],
      ["/v1/agent/frames", Buffer.alloc(0)],
    ]) {
      const rErr = await fetch(`http://127.0.0.1:${port}${ep}`, {
        method: "POST",
        headers: signedHeaders("POST", ep, "n1", body),
        body,
      });
      assert.equal(rErr.status, 500);
      assert.ok((rErr.headers.get("x-opslet-sig") || "").startsWith("OPSLET-HMAC-SHA256 "));
      const text = await rErr.text();
      assert.equal(text.includes("secret-internal-stack-token"), false);
      const payload = JSON.parse(text);
      assert.equal(payload.err.code, ErrorCode.INTERNAL_ERROR);
      assert.equal(payload.err.msg, "internal error");
    }
    assert.equal(warnings.length, 3);

    hub.handleHttpPoll = origPoll;
    hub.handleHttpReply = origReply;
    hub.handleHttpFrames = origFrames;
  } finally {
    await hub.close();
    await attached.detach();
    await new Promise((r) => server.close(r));
  }
});

test("ConsoleHub.resolveSecret returns null for empty nodeId and _sendFileAbort times out within ~2s without unhandled rejections", async () => {
  let providerCalls = 0;
  const hubStatic = new ConsoleHub({ token: TOKEN });
  const hubProv = new ConsoleHub({
    secretProvider: () => {
      providerCalls += 1;
      return TOKEN;
    },
  });
  const client = new DirectClient("http://127.0.0.1:1", { token: TOKEN });

  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);

  try {
    assert.equal(await hubStatic.resolveSecret(""), null);
    assert.equal(await hubProv.resolveSecret(""), null);
    assert.equal(providerCalls, 0);
    assert.equal(await hubStatic.resolveSecret("node-1"), TOKEN);

    let rejectHubSend;
    const { session } = await hubStatic.registerWsConnection(
      "abort-node",
      () =>
        new Promise((_, reject) => {
          rejectHubSend = reject;
        }),
      async () => {},
      { authNodeId: "abort-node" },
    );

    let rejectDirectSend;
    client["ws"] = { readyState: WebSocket.OPEN };
    client["wsSendText"] = () =>
      new Promise((_, reject) => {
        rejectDirectSend = reject;
      });

    const t0 = Date.now();
    await Promise.all([
      hubStatic._sendFileAbort(session, "xfer-hang", 1, "cancelled"),
      client["sendFileAbort"]("xfer-hang", 1, "cancelled"),
    ]);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed >= 1800 && elapsed < 3500, `expected ~2000ms timeout, got ${elapsed}ms`);

    // Reject both underlying send promises AFTER timeout to verify no UnhandledPromiseRejection.
    rejectHubSend(new Error("late hub send failure"));
    rejectDirectSend(new Error("late direct send failure"));
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(unhandled.length, 0);
  } finally {
    process.off("unhandledRejection", onUnhandled);
    client["ws"] = undefined;
    await client.close();
    await hubStatic.close();
    await hubProv.close();
  }
});
