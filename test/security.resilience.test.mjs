// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsp from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import WebSocket, { WebSocketServer } from "ws";

import {
  AtomicFileWriter,
  ConsoleHub,
  DirectClient,
  ErrorCode,
  makeEventEnvelope,
  makeRespOkEnvelope,
  OpsletError,
  parseEnvelope,
  PROTO_VER,
  RemoteTask,
  sec,
  serializeEnvelope,
  SlidingWindowSender,
  StreamFileReceiver,
  StreamKind,
} from "../dist/index.js";
import { StagedFile } from "../dist/console.js";
import { attachToServer } from "../dist/adapters/nodeHttp.js";
import {
  MAX_CLOSED_STREAMS,
  MAX_EARLY_EVENTS_PER_STREAM,
  MAX_EARLY_FRAMES_PER_STREAM,
  MAX_EARLY_STREAMS,
  StreamMux,
} from "../dist/mux.js";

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

test("DirectClient HTTP download truncation and X-File-Sha256 mismatch delete .tmp", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-trunc-"));
  let mode = "truncate";

  const srv = net.createServer((sock) => {
    let reqBuf = "";
    sock.on("data", (chunk) => {
      reqBuf += chunk.toString("latin1");
      if (!reqBuf.includes("\r\n\r\n")) return;
      const lines = reqBuf.split("\r\n");
      const reqTarget = lines[0].split(" ")[1] || "/";
      const qIdx = reqTarget.indexOf("?");
      const reqPath = qIdx >= 0 ? reqTarget.slice(0, qIdx) : reqTarget;
      const rawQuery = qIdx >= 0 ? reqTarget.slice(qIdx + 1) : "";
      let reqNonce = "";
      for (const ln of lines.slice(1)) {
        if (ln.toLowerCase().startsWith("x-opslet-nonce:")) {
          reqNonce = ln.split(":", 2)[1].trim();
        }
      }
      const makeRespSigLines = (contentSha) => {
        const hdrs = sec.buildHttpRespHeaders(
          {
            method: "GET",
            path: reqPath,
            rawQuery,
            nodeId: "",
            reqNonce,
            reqContentSha256: sec.EMPTY_SHA256_HEX,
            reqTs: sec.wallMs(),
            sk: TOKEN,
          },
          200,
          contentSha,
        );
        return Object.entries(hdrs)
          .map(([k, v]) => `${k}: ${v}\r\n`)
          .join("");
      };
      if (mode === "truncate") {
        const fakeSha = sec.sha256Hex(Buffer.alloc(1024, 0x58));
        sock.write(
          "HTTP/1.1 200 OK\r\n" +
            "Content-Type: application/octet-stream\r\n" +
            "Content-Length: 1024\r\n" +
            makeRespSigLines(fakeSha) +
            "Connection: close\r\n\r\n" +
            "X".repeat(100),
        );
        sock.end();
      } else {
        const body = "corrupted-payload";
        sock.write(
          "HTTP/1.1 200 OK\r\n" +
            "Content-Type: application/octet-stream\r\n" +
            `Content-Length: ${body.length}\r\n` +
            makeRespSigLines("0".repeat(64)) +
            "Connection: close\r\n\r\n" +
            body,
        );
        sock.end();
      }
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;

  const client = new DirectClient(`http://127.0.0.1:${port}`, TOKEN, { transport: "http" });
  try {
    const dst1 = path.join(tmpDir, "trunc.bin");
    await assert.rejects(
      () => client.getFile("/tmp/a.bin", dst1),
      (err) => err instanceof OpsletError && err.code === ErrorCode.CHECKSUM_MISMATCH,
    );
    assert.deepEqual(await fsp.readdir(tmpDir), []);

    mode = "bad_sha";
    const dst2 = path.join(tmpDir, "badsha.bin");
    await assert.rejects(
      () => client.getFile("/tmp/b.bin", dst2),
      (err) => err instanceof OpsletError && err.code === ErrorCode.CHECKSUM_MISMATCH,
    );
    assert.deepEqual(await fsp.readdir(tmpDir), []);
  } finally {
    await client.close();
    await new Promise((r) => srv.close(r));
    await fsp.rm(tmpDir, { recursive: true, force: true });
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
    assert.equal(sess.earlyFrames.size, 0);
    assert.equal(sess.earlyEvents.size, 0);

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
    assert.equal(sess.streamReceivers.size, 0);
    assert.equal(sess.earlyFrames.size, 0);
    assert.equal(sess.earlyEvents.size, 0);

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
      await hub["dispatchEvent"](
        sess,
        makeEventEnvelope("exec.exit", { task_id: `t-${sid}`, stream_id: sid, exit_code: 0 }),
      );
    }
    assert.ok(sess.earlyFrames.size <= 64);
    assert.ok(sess.earlyEvents.size <= 64);
  } finally {
    await hub.close();
    assert.equal(sess.earlyFrames.size, 0);
    assert.equal(sess.earlyEvents.size, 0);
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
      assert.equal(wsSess.pendingMsgs.length, 0);
      assert.equal(wsSess.streamSenders.size, 0);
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
      assert.equal(reg.session.pendingMsgs.length, 0);
      assert.equal(reg.session.streamSenders.size, 0);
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
              const rcv = wsSess.streamReceivers.get(703);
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
      assert.equal(wsSess.streamReceivers.size, 0);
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
      assert.equal(sess.streamReceivers.size, 0);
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
      assert.equal(activeSess.streamSenders.size, 0);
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
        hub.removeNode("node-replaced-wait");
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
              hub.removeNode("node-removed-early");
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
  } finally {
    await hub.close();
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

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
  const reqK = sec.deriveHttpReqKey(skBuf, reqNonce, "node-a");
  const respK = sec.deriveHttpRespKey(skBuf, reqNonce, respNonce, "node-a");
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

test("StreamMux tombstones drop late frames/events with bounded FIFO eviction and clear on re-register or failAll", async () => {
  const mux = new StreamMux();
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });
  const makeTask = (streamId) =>
    new RemoteTask({
      taskId: `t-${streamId}`,
      streamId,
      expectEofFrame: true,
      rpcFn: async () => ({}),
    });

  // 1. Unregistering a stream drops subsequent late frames and events instead of leaking into early buffers
  const t10 = makeTask(10);
  mux.registerTask(10, t10);
  assert.equal(mux.unregisterTask(10, t10), true);

  await mux.dispatchFrame(makeStdoutFrame(10, 0, "late-frame"));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-10", stream_id: 10, exit_code: 0 }));
  assert.equal(mux.earlyFrames.has(10), false);
  assert.equal(mux.earlyEvents.has(10), false);

  // 2. Re-registering the same sid clears its tombstone
  const t10Reuse = makeTask(10);
  mux.registerTask(10, t10Reuse);
  await mux.dispatchFrame(makeStdoutFrame(10, 0, "reused", FLAG_EOF));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-10", stream_id: 10, exit_code: 0 }));
  const reuseRes = await t10Reuse.wait();
  assert.equal(reuseRes.exitCode, 0);
  assert.equal(reuseRes.stdout, "reused");
  mux.unregisterTask(10, t10Reuse);

  // 3. failAll() clears tombstones so post-reconnect stream_id reuse buffers early frames normally
  await mux.dispatchFrame(makeStdoutFrame(10, 1, "still-dropped"));
  assert.equal(mux.earlyFrames.has(10), false);

  mux.failAll("reconnecting");
  await mux.dispatchFrame(makeStdoutFrame(10, 0, "after-reconnect", FLAG_EOF));
  assert.equal(mux.earlyFrames.get(10)?.length, 1);

  const t10AfterReconnect = makeTask(10);
  mux.registerTask(10, t10AfterReconnect);
  await mux.flushEarly(10);
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-10", stream_id: 10, exit_code: 0 }));
  const afterReconnectRes = await t10AfterReconnect.wait();
  assert.equal(afterReconnectRes.stdout, "after-reconnect");
  mux.failAll("reset");

  // 4. Tombstone set is bounded by MAX_CLOSED_STREAMS with FIFO eviction
  const baseSid = 1001;
  for (let i = 0; i < MAX_CLOSED_STREAMS; i += 1) {
    mux.closeStream(baseSid + i);
  }
  await mux.dispatchFrame(makeStdoutFrame(baseSid, 0, "still-closed"));
  assert.equal(mux.earlyFrames.has(baseSid), false);

  // Closing one more stream evicts the oldest tombstone (baseSid)
  const newestSid = baseSid + MAX_CLOSED_STREAMS;
  mux.closeStream(newestSid);

  await mux.dispatchFrame(makeStdoutFrame(baseSid + 1, 0, "still-closed"));
  await mux.dispatchFrame(makeStdoutFrame(newestSid, 0, "newest-closed"));
  assert.equal(mux.earlyFrames.has(baseSid + 1), false);
  assert.equal(mux.earlyFrames.has(newestSid), false);

  await mux.dispatchFrame(makeStdoutFrame(baseSid, 0, "evicted-tombstone"));
  assert.equal(mux.earlyFrames.get(baseSid)?.length, 1);
});

test("StreamMux early frame/event overflow warns once, stays bounded, and fails streams explicitly on flushEarly", async () => {
  const warns = [];
  let extraConsumerActive = false;
  let extraFailed = null;
  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
    hasExtraConsumer: (sid) => extraConsumerActive && sid === 52,
    failExtraConsumer: (sid, err) => {
      if (!extraConsumerActive || sid !== 52) return false;
      extraConsumerActive = false;
      extraFailed = err;
      return true;
    },
  });
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Early frame overflow fails RemoteTask on flushEarly without delivering dropped stream data
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM + 5; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(30, i, `chunk-${i}`));
  }
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-30", stream_id: 30, exit_code: 0 }));
  assert.equal(mux.earlyFrames.get(30)?.length, MAX_EARLY_FRAMES_PER_STREAM);
  assert.equal(warns.length, 1);
  assert.equal(warns[0].meta?.streamId, 30);
  assert.equal(warns[0].meta?.kind, "frames");

  const receivedChunks = [];
  const task30 = new RemoteTask({
    taskId: "t-30",
    streamId: 30,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: (buf) => {
      receivedChunks.push(buf.toString("utf8"));
    },
    onCleanup: () => {
      mux.unregisterTask(30, task30);
    },
  });
  mux.registerTask(30, task30);
  await mux.flushEarly(30);

  await assert.rejects(
    () => task30.wait(),
    (err) =>
      err instanceof OpsletError &&
      err.code === ErrorCode.INTERNAL_ERROR &&
      /early frames buffer overflow/i.test(err.message),
  );
  assert.deepEqual(receivedChunks, []);
  assert.equal(mux.streamTasks.has(30), false);
  assert.equal(mux.earlyFrames.has(30), false);
  assert.equal(mux.earlyEvents.has(30), false);
  // Late frame after overflow failure is tombstoned
  await mux.dispatchFrame(makeStdoutFrame(30, 999, "late"));
  assert.equal(mux.earlyFrames.has(30), false);

  // 2. Early event overflow warns once and fails RemoteTask on flushEarly
  warns.length = 0;
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 3; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-31", stream_id: 31, exit_code: 0 }));
  }
  assert.equal(mux.earlyEvents.get(31)?.length, MAX_EARLY_EVENTS_PER_STREAM);
  assert.equal(warns.length, 1);
  assert.equal(warns[0].meta?.streamId, 31);
  assert.equal(warns[0].meta?.kind, "events");

  const received31 = [];
  const task31 = new RemoteTask({
    taskId: "t-31",
    streamId: 31,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: (buf) => {
      received31.push(buf.toString("utf8"));
    },
    onCleanup: () => {
      mux.unregisterTask(31, task31);
    },
  });
  mux.registerTask(31, task31);
  // A frame arriving after registerTask but before flushEarly on an event-overflowed stream
  // must be dropped rather than delivered directly to the doomed consumer.
  await mux.dispatchFrame(makeStdoutFrame(31, 0, "must-not-deliver"));
  assert.deepEqual(received31, []);
  await mux.flushEarly(31);
  await assert.rejects(
    () => task31.wait(),
    (err) =>
      err instanceof OpsletError &&
      err.code === ErrorCode.INTERNAL_ERROR &&
      /early events buffer overflow/i.test(err.message),
  );
  assert.deepEqual(received31, []);

  // 3. Overflow tracking is pruned when an unregistered stream is evicted by MAX_EARLY_STREAMS flood
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM + 1; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(40, i, "x"));
  }
  for (let sid = 41; sid <= 40 + MAX_EARLY_STREAMS; sid += 1) {
    await mux.dispatchFrame(makeStdoutFrame(sid, 0, "y"));
  }
  assert.equal(mux.earlyFrames.has(40), false);
  const task40 = new RemoteTask({
    taskId: "t-40",
    streamId: 40,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(40, task40);
  await mux.flushEarly(40);
  await mux.dispatchFrame(makeStdoutFrame(40, 0, "ok", FLAG_EOF));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-40", stream_id: 40, exit_code: 0 }));
  const res40 = await task40.wait();
  assert.equal(res40.exitCode, 0);
  assert.equal(res40.stdout, "ok");
  mux.failAll("reset");

  // 4. Early overflow also fails SlidingWindowSender, StreamFileReceiver, and extra consumers
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 1; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("file.seg.ack", { xfer_id: "x-50", stream_id: 50, seg_idx: i }));
  }
  const sender50 = new SlidingWindowSender(50, "x-50", 1024, 4, 1000);
  mux.registerSender(50, sender50);
  await mux.flushEarly(50);
  await assert.rejects(
    () => sender50.send(Buffer.from("abc"), async () => {}),
    (err) =>
      err instanceof OpsletError &&
      err.code === ErrorCode.INTERNAL_ERROR &&
      /early events buffer overflow/i.test(err.message),
  );
  assert.equal(mux.streamSenders.has(50), false);

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-mux-ovf-"));
  try {
    for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM + 1; i += 1) {
      await mux.dispatchFrame({
        ver: PROTO_VER,
        flags: 0,
        kind: StreamKind.FILE_CHUNK,
        streamId: 51,
        seq: i,
        payload: Buffer.from("d"),
      });
    }
    const writer51 = AtomicFileWriter.deferred(path.join(tmpDir, "dst.bin"));
    const receiver51 = StreamFileReceiver.fromWriter(writer51, {
      streamId: 51,
      xferId: "x-51",
      idleTimeoutMs: 1000,
    });
    mux.registerReceiver(51, receiver51);
    await mux.flushEarly(51);
    await assert.rejects(
      () => receiver51.wait(),
      (err) =>
        err instanceof OpsletError &&
        err.code === ErrorCode.INTERNAL_ERROR &&
        /early frames buffer overflow/i.test(err.message),
    );
    assert.equal(mux.streamReceivers.has(51), false);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }

  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 1; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("file.done", { xfer_id: "x-52", stream_id: 52, size: 1 }));
  }
  extraConsumerActive = true;
  mux.clearClosed(52);
  await mux.flushEarly(52);
  assert.ok(extraFailed instanceof OpsletError);
  assert.equal(extraFailed.code, ErrorCode.INTERNAL_ERROR);
  assert.match(extraFailed.message, /early events buffer overflow/i);
  // Late event after extra consumer failure is tombstoned
  await mux.dispatchEvent(makeEventEnvelope("file.done", { xfer_id: "x-52", stream_id: 52, size: 1 }));
  assert.equal(mux.earlyEvents.has(52), false);
});

test("StreamMux.flushEarly stops delivering remaining buffered frames and events if unregistered mid-flush", async () => {
  const mux = new StreamMux();
  for (let i = 0; i < 3; i += 1) {
    await mux.dispatchFrame({
      ver: PROTO_VER,
      flags: 0,
      kind: StreamKind.STDOUT,
      streamId: 70,
      seq: i,
      payload: Buffer.from(`f${i}`, "utf8"),
    });
  }
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-70", stream_id: 70, exit_code: 0 }));

  const delivered = [];
  const task70 = new RemoteTask({
    taskId: "t-70",
    streamId: 70,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async (buf) => {
      delivered.push(buf.toString("utf8"));
      // Unregister mid-flush after the first frame
      mux.unregisterTask(70, task70);
    },
  });
  mux.registerTask(70, task70);
  await mux.flushEarly(70);

  assert.deepEqual(delivered, ["f0"]);
  assert.equal(mux.earlyFrames.has(70), false);
  assert.equal(mux.earlyEvents.has(70), false);
  // Late frame after mid-flush unregister is dropped by tombstone
  await mux.dispatchFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 70,
    seq: 9,
    payload: Buffer.from("late", "utf8"),
  });
  assert.equal(mux.earlyFrames.has(70), false);
});

test("StreamMux.flushEarly across failAll does not clear or consume new-generation early buffers for the same sid", async () => {
  const mux = new StreamMux();
  const makeStdoutFrame = (streamId, seq, text, flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // Queue two early frames for sid = 1 on generation 0
  await mux.dispatchFrame(makeStdoutFrame(1, 0, "old-0"));
  await mux.dispatchFrame(makeStdoutFrame(1, 1, "old-1"));

  let releaseOldFlush;
  const oldFrameStarted = new Promise((resolve) => {
    releaseOldFlush = resolve;
  });
  let resumeOldCallback;
  const oldCallbackGate = new Promise((resolve) => {
    resumeOldCallback = resolve;
  });

  const oldDelivered = [];
  const oldTask = new RemoteTask({
    taskId: "t-old-1",
    streamId: 1,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async (buf) => {
      oldDelivered.push(buf.toString("utf8"));
      releaseOldFlush();
      await oldCallbackGate;
    },
  });
  mux.registerTask(1, oldTask);

  // Start flushing old generation; pause inside the first frame's onStdout callback
  const oldFlushPromise = mux.flushEarly(1);
  await oldFrameStarted;

  // Disconnect / reconnect resets the mux (increments resetGen) while oldFlushPromise is suspended
  mux.failAll("reconnecting");

  // New connection buffers an early frame for reused sid = 1 before registration
  await mux.dispatchFrame(makeStdoutFrame(1, 0, "new-0", FLAG_EOF));
  assert.equal(mux.earlyFrames.get(1)?.length, 1);

  // Resume suspended old flush: it must exit without touching the new generation's early buffer
  resumeOldCallback();
  await oldFlushPromise;

  assert.deepEqual(oldDelivered, ["old-0"]);
  assert.equal(mux.earlyFrames.get(1)?.length, 1);

  // Register new-generation task on sid = 1 and flush: new-0 must be delivered intact
  const newTask = new RemoteTask({
    taskId: "t-new-1",
    streamId: 1,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(1, newTask);
  await mux.flushEarly(1);
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-new-1", stream_id: 1, exit_code: 0 }));
  const newRes = await newTask.wait();
  assert.equal(newRes.exitCode, 0);
  assert.equal(newRes.stdout, "new-0");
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

test("StreamMux.flushEarly cleans up residual queues on error and bounds registered early queues without flusher", async () => {
  const warns = [];
  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
  });
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Throwing inside deliverFrame during flushEarly clears remaining early queues and avoids stuck state
  for (let i = 0; i < 3; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(80, i, `f${i}`));
  }
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-80", stream_id: 80, exit_code: 0 }));

  const delivered80 = [];
  let failFirst = true;
  const task80 = {
    onFrame: async (frame) => {
      if (failFirst) {
        failFirst = false;
        throw new Error("boom-in-flush");
      }
      delivered80.push(frame.payload.toString("utf8"));
    },
    onExit: () => {},
    onDisconnect: () => {},
  };
  mux.registerTask(80, task80);
  await assert.rejects(() => mux.flushEarly(80), /boom-in-flush/);
  assert.equal(mux.earlyFrames.has(80), false);
  assert.equal(mux.earlyEvents.has(80), false);

  // Subsequent frames deliver directly instead of accumulating unboundedly in an orphan early queue
  await mux.dispatchFrame(makeStdoutFrame(80, 10, "after-fail"));
  assert.deepEqual(delivered80, ["after-fail"]);
  assert.equal(mux.earlyFrames.has(80), false);
  mux.unregisterTask(80, task80);

  // 2. Registered stream with early frames but no active flusher enforces MAX_EARLY_FRAMES_PER_STREAM
  await mux.dispatchFrame(makeStdoutFrame(81, 0, "early-0"));
  const task81 = new RemoteTask({
    taskId: "t-81",
    streamId: 81,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(81, task81);
  for (let i = 1; i < MAX_EARLY_FRAMES_PER_STREAM + 10; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(81, i, `m-${i}`));
  }
  assert.equal(mux.earlyFrames.get(81)?.length, MAX_EARLY_FRAMES_PER_STREAM);
  await mux.flushEarly(81);
  await assert.rejects(
    () => task81.wait(),
    (err) => err instanceof OpsletError && /early frames buffer overflow/i.test(err.message),
  );

  // 3. Registered stream with early queue and no active flusher enforces MAX_EARLY_EVENTS_PER_STREAM
  await mux.dispatchFrame(makeStdoutFrame(82, 0, "early-0"));
  const task82 = new RemoteTask({
    taskId: "t-82",
    streamId: 82,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(82, task82);
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 5; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-82", stream_id: 82, exit_code: 0 }));
  }
  assert.equal(mux.earlyEvents.get(82)?.length, MAX_EARLY_EVENTS_PER_STREAM);
  await mux.flushEarly(82);
  await assert.rejects(
    () => task82.wait(),
    (err) => err instanceof OpsletError && /early events buffer overflow/i.test(err.message),
  );
  assert.ok(warns.length >= 2);
});

test("StreamMux FIFO eviction preserves active registered streams and drops unknown packets when all slots are active", async () => {
  const mux = new StreamMux();
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Active stream 90 is the oldest entry in both earlyFrames and earlyEvents while paused mid-flush
  await mux.dispatchFrame(makeStdoutFrame(90, 0, "f0"));
  await mux.dispatchFrame(makeStdoutFrame(90, 1, "f1", FLAG_EOF));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-90", stream_id: 90, exit_code: 0 }));

  let markStarted;
  const started = new Promise((r) => {
    markStarted = r;
  });
  let releaseGate;
  const gate = new Promise((r) => {
    releaseGate = r;
  });

  const chunks = [];
  const task90 = new RemoteTask({
    taskId: "t-90",
    streamId: 90,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async (buf) => {
      chunks.push(buf.toString("utf8"));
      if (chunks.length === 1) {
        markStarted();
        await gate;
      }
    },
  });
  mux.registerTask(90, task90);

  const flushPromise = mux.flushEarly(90);
  await started;

  // Flood more than MAX_EARLY_STREAMS unknown stream IDs
  for (let sid = 200; sid < 200 + MAX_EARLY_STREAMS + 20; sid += 1) {
    await mux.dispatchFrame(makeStdoutFrame(sid, 0, "spam"));
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: `u-${sid}`, stream_id: sid, exit_code: 1 }));
  }

  assert.equal(mux.earlyFrames.has(90), true);
  assert.equal(mux.earlyEvents.has(90), true);
  assert.equal(mux.earlyFrames.size, MAX_EARLY_STREAMS);
  assert.equal(mux.earlyEvents.size, MAX_EARLY_STREAMS);

  releaseGate();
  await flushPromise;
  const res90 = await task90.wait();
  assert.equal(res90.exitCode, 0);
  assert.deepEqual(chunks, ["f0", "f1"]);
  mux.failAll("reset");

  // 2. When all MAX_EARLY_STREAMS slots are occupied by active streams, new unknown packets are dropped
  for (let i = 0; i < MAX_EARLY_STREAMS; i += 1) {
    const sid = 300 + i;
    await mux.dispatchFrame(makeStdoutFrame(sid, 0, `a-${i}`));
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: `t-${sid}`, stream_id: sid, exit_code: 0 }));
    mux.registerTask(
      sid,
      new RemoteTask({
        taskId: `t-${sid}`,
        streamId: sid,
        expectEofFrame: true,
        rpcFn: async () => ({}),
      }),
    );
  }
  await mux.dispatchFrame(makeStdoutFrame(999, 0, "drop-me"));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-999", stream_id: 999, exit_code: 0 }));
  assert.equal(mux.earlyFrames.has(999), false);
  assert.equal(mux.earlyEvents.has(999), false);
  assert.equal(mux.earlyFrames.has(300), true);
  assert.equal(mux.earlyEvents.has(300), true);
});

test("StreamMux.failAll snapshots and clears internal state upfront and isolates callback exceptions", () => {
  const warns = [];
  let onFailAllCalled = false;
  let mapsClearedBeforeFirstCallback = false;
  let secondRpcRejected = false;
  let secondTaskDisconnected = false;
  let receiverDisconnected = false;

  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
    onFailAll: () => {
      onFailAllCalled = true;
      throw new Error("onFailAll-boom");
    },
  });

  mux.pendingRpcs.set("rpc-1", {
    resolve: () => {},
    reject: () => {
      mapsClearedBeforeFirstCallback =
        mux.pendingRpcs.size === 0 &&
        mux.streamTasks.size === 0 &&
        mux.streamSenders.size === 0 &&
        mux.streamReceivers.size === 0 &&
        mux.earlyFrames.size === 0 &&
        mux.earlyEvents.size === 0;
      throw new Error("rpc-1-boom");
    },
  });
  mux.pendingRpcs.set("rpc-2", {
    resolve: () => {},
    reject: () => {
      secondRpcRejected = true;
    },
  });

  mux.streamTasks.set(1, {
    onDisconnect: () => {
      throw new Error("task-1-boom");
    },
  });
  mux.streamTasks.set(2, {
    onDisconnect: () => {
      secondTaskDisconnected = true;
    },
  });
  mux.streamSenders.set(3, {
    onDisconnect: () => {
      throw new Error("sender-3-boom");
    },
  });
  mux.streamReceivers.set(4, {
    onDisconnect: () => {
      receiverDisconnected = true;
    },
  });
  mux.earlyFrames.set(5, []);
  mux.earlyEvents.set(5, []);

  assert.doesNotThrow(() => mux.failAll("disconnect-test"));
  assert.equal(mapsClearedBeforeFirstCallback, true);
  assert.equal(secondRpcRejected, true);
  assert.equal(secondTaskDisconnected, true);
  assert.equal(receiverDisconnected, true);
  assert.equal(onFailAllCalled, true);
  assert.equal(mux.pendingRpcs.size, 0);
  assert.equal(mux.streamTasks.size, 0);
  assert.equal(mux.streamSenders.size, 0);
  assert.equal(mux.streamReceivers.size, 0);
  assert.ok(warns.length >= 4);
});

test("StreamMux tolerates multi-hop async rpc -> onReply -> flushEarly at full early buffer and drops stale waiters across failAll", async () => {
  const warns = [];
  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
  });
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Buffer exactly MAX_EARLY_FRAMES_PER_STREAM frames before RPC reply arrives.
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(85, i, `c${i},`));
  }

  let createdTask;
  const rawRpc = (id, onReply) =>
    new Promise((resolve, reject) => {
      mux.pendingRpcs.set(id, { resolve, reject, onReply });
    });
  // Simulate nested async rpc wrappers (ConsoleNode.rpc -> _sendRpc -> exec) adding 3-4 microtask hops
  const innerRpc = async (id, onReply) => await rawRpc(id, onReply);
  const middleRpc = async (id, onReply) => await innerRpc(id, onReply);
  const outerExec = async () => {
    await middleRpc("rpc-85", (data) => {
      const sid = Number(data.stream_id);
      createdTask = new RemoteTask({
        taskId: String(data.task_id),
        streamId: sid,
        expectEofFrame: true,
        rpcFn: async () => ({}),
      });
      mux.registerTask(sid, createdTask);
    });
    await mux.flushEarly(createdTask.streamId);
    return createdTask;
  };

  const execPromise = outerExec();
  await mux.handleEnvelope(makeRespOkEnvelope("rpc-85", "exec.run", { task_id: "t-85", stream_id: 85 }));
  // Immediately dispatch the 65th frame before the multi-hop async chain reaches flushEarly
  await mux.dispatchFrame(makeStdoutFrame(85, MAX_EARLY_FRAMES_PER_STREAM, "last", FLAG_EOF));
  const task85 = await execPromise;
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-85", stream_id: 85, exit_code: 0 }));
  const res85 = await task85.wait();
  assert.equal(res85.exitCode, 0);
  assert.equal(res85.stdout.endsWith("last"), true);
  assert.equal(warns.length, 0);
  mux.failAll("reset");

  // 2. Packets suspended in drain waiters across failAll must not pollute new-generation early buffers
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(86, i, `f${i}`));
  }
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-86", stream_id: 86, exit_code: i }));
  }

  let markPaused;
  const paused = new Promise((r) => {
    markPaused = r;
  });
  let releaseFlush;
  const flushGate = new Promise((r) => {
    releaseFlush = r;
  });

  const task86 = new RemoteTask({
    taskId: "t-86",
    streamId: 86,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async () => {
      markPaused();
      await flushGate;
    },
  });
  mux.registerTask(86, task86);
  const flush86 = mux.flushEarly(86);
  await paused;

  // Refill the single popped slot so the next frame & event suspend on waitForEarlyDrain(86)
  await mux.dispatchFrame(makeStdoutFrame(86, 999, "refill"));
  const staleFrameDisp = mux.dispatchFrame(makeStdoutFrame(86, 1000, "stale-frame"));
  const staleEventDisp = mux.dispatchEvent(
    makeEventEnvelope("exec.exit", { task_id: "t-86", stream_id: 86, exit_code: 99 }),
  );
  await Promise.resolve();

  mux.failAll("reconnecting");
  await staleFrameDisp;
  await staleEventDisp;
  releaseFlush();
  await flush86;

  assert.equal(mux.earlyFrames.has(86), false);
  assert.equal(mux.earlyEvents.has(86), false);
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
    assert.equal(reg2.session.earlyFrames.size, 0);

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
    assert.equal(newReg.session.earlyFrames.size, 0);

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
