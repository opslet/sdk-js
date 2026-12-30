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
  AtomicFileWriter,
  ConsoleHub,
  DirectClient,
  encodeFrame,
  ErrorCode,
  FLAG_EOF,
  FLAG_ERR,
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
import { buildNodeTlsOptions } from "../dist/tls.js";
import { buildWsUrl } from "../dist/client.js";
import { buildHttpBase } from "../dist/httpTransport.js";
import { StagedFile } from "../dist/console.js";
import { getFileViaStream, putFileViaStream } from "../dist/xfer.js";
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
      assert.equal(wsSess.pendingMsgs.length, 1);
      assert.equal(wsSess.pendingMsgs[0].op, "file.abort");
      assert.equal(wsSess.pendingMsgs[0].data.resume_id, "res-put-fb-1");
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
      assert.equal(reg.session.pendingMsgs.length, 1);
      assert.equal(reg.session.pendingMsgs[0].op, "file.abort");
      assert.equal(reg.session.pendingMsgs[0].data.resume_id, "res-put-fb-2");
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
      assert.equal(sess.streamReceivers.size, 0);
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

test("DirectClient.ensureWsConnectedForResume serializes concurrent reconnects and terminates replaced sockets", async () => {
  const acceptedSockets = [];
  let connSeq = 0;
  const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  await new Promise((r) => wss.once("listening", r));
  const port = wss.address().port;

  wss.on("connection", (ws) => {
    const connId = ++connSeq;
    acceptedSockets.push(ws);
    const agentSec = new sec.SecSession({ isAgent: true, encrypt: false });
    let handshaken = false;
    ws.on("message", (raw) => {
      const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (!handshaken) {
        const hs = agentSec.handleInit(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", buf, {
          activateIfIdle: true,
        });
        if (!hs) {
          ws.close(4401);
          return;
        }
        handshaken = true;
        ws.send(hs.respPkt, { binary: true });
        return;
      }
      const res = agentSec.unwrapData("ws-dir:c2a", buf);
      if (res.status === "ok" && res.flags === sec.RecType.DATA_CTRL) {
        const env = parseEnvelope(res.payload.toString("utf8"));
        const resp = makeRespOkEnvelope(env.id, env.op, { pong: connId });
        const { pkt } = agentSec.wrapData(
          sec.RecType.DATA_CTRL,
          "ws-dir:a2c",
          Buffer.from(serializeEnvelope(resp), "utf8"),
        );
        ws.send(pkt, { binary: true });
      }
    });
  });

  const client = new DirectClient(`http://127.0.0.1:${port}`, TOKEN, {
    transport: "auto",
    timeoutMs: 3000,
  });

  try {
    // 1. Multiple concurrent ensureWsConnectedForResume() callers waiting on a shared connectPromise
    //    that finishes in HTTP mode must serialize into a single doConnect(gen, true) with no leaked WS.
    let resolveInitial;
    const initialPromise = new Promise((resolve) => {
      resolveInitial = resolve;
    }).finally(() => {
      if (client.connectPromise === initialPromise) {
        client.connectPromise = undefined;
      }
    });
    client.connectPromise = initialPromise;

    const p1 = client.ensureWsConnectedForResume();
    const p2 = client.ensureWsConnectedForResume();
    const p3 = client.ensureWsConnectedForResume();

    client.activeTransportMode = "http";
    resolveInitial();
    await Promise.all([p1, p2, p3]);

    assert.equal(acceptedSockets.length, 1, "concurrent resume reconnects must open only one WS");
    assert.equal(client.activeTransport, "ws");
    assert.deepEqual(await client.ping(), { pong: 1 });

    // 2. Installing a new WS via doConnect terminates any existing stale socket before replacing it.
    let prevTerminated = false;
    const staleWs = {
      readyState: WebSocket.CLOSING,
      on() {},
      terminate() {
        prevTerminated = true;
      },
    };
    const origWs = client.ws;
    client.ws = staleWs;
    await client.ensureWsConnectedForResume();
    assert.equal(prevTerminated, true, "doConnect must terminate existing socket before replacing this.ws");
    assert.equal(acceptedSockets.length, 2);
    assert.deepEqual(await client.ping(), { pong: 2 });
    origWs.terminate();

    // 3. close() while ensureWsConnectedForResume() is awaiting connectPromise must abort cleanly without reconnecting.
    await client.close();
    let resolveBlocked;
    const blockedPromise = new Promise((resolve) => {
      resolveBlocked = resolve;
    }).finally(() => {
      if (client.connectPromise === blockedPromise) {
        client.connectPromise = undefined;
      }
    });
    client.connectPromise = blockedPromise;

    const pAfterClose = client.ensureWsConnectedForResume();
    await client.close();
    resolveBlocked();
    await assert.rejects(pAfterClose, (err) => {
      return err instanceof OpsletError && /client closed/i.test(err.message);
    });
    assert.equal(acceptedSockets.length, 2, "closed client must not open a new WS");
  } finally {
    await client.close();
    for (const sock of acceptedSockets) sock.terminate();
    await new Promise((r) => wss.close(r));
  }
});

test("DirectClient isolates dispatchChain and resets wsSendChain across reconnects without leaking stale sends", async () => {
  let connSeq = 0;
  const serverSockets = new Map();
  const receivedCtrlByConn = new Map();
  const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  await new Promise((r) => wss.once("listening", r));
  const port = wss.address().port;

  wss.on("connection", (ws) => {
    const connId = ++connSeq;
    const agentSec = new sec.SecSession({ isAgent: true, encrypt: false });
    const received = [];
    receivedCtrlByConn.set(connId, received);
    let handshaken = false;
    serverSockets.set(connId, { ws, agentSec });

    ws.on("message", (raw) => {
      const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (!handshaken) {
        const hs = agentSec.handleInit(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", buf, {
          activateIfIdle: true,
        });
        if (!hs) {
          ws.close(4401);
          return;
        }
        handshaken = true;
        ws.send(hs.respPkt, { binary: true });
        return;
      }
      const res = agentSec.unwrapData("ws-dir:c2a", buf);
      if (res.status === "ok" && res.flags === sec.RecType.DATA_CTRL) {
        const env = parseEnvelope(res.payload.toString("utf8"));
        received.push(env.op);
        if (env.op === "sys.ping") {
          const resp = makeRespOkEnvelope(env.id, env.op, { pong: connId });
          const { pkt } = agentSec.wrapData(
            sec.RecType.DATA_CTRL,
            "ws-dir:a2c",
            Buffer.from(serializeEnvelope(resp), "utf8"),
          );
          ws.send(pkt, { binary: true });
        }
      }
    });
  });

  const client = new DirectClient(`ws://127.0.0.1:${port}`, TOKEN, {
    transport: "ws",
    timeoutMs: 1500,
  });

  try {
    // 1. A wedged dispatchChain on connection #1 must not block connection #2.
    await client.connect();
    const origHandleEnvelope = client.handleEnvelope.bind(client);
    let dispatchWedgedResolve;
    const dispatchWedged = new Promise((r) => {
      dispatchWedgedResolve = r;
    });
    client.handleEnvelope = async () => {
      dispatchWedgedResolve();
      await new Promise(() => {}); // permanently hung callback on old connection
    };

    const conn1 = serverSockets.get(1);
    const ev = makeEventEnvelope("custom.stall", {});
    const { pkt: evPkt } = conn1.agentSec.wrapData(
      sec.RecType.DATA_CTRL,
      "ws-dir:a2c",
      Buffer.from(serializeEnvelope(ev), "utf8"),
    );
    conn1.ws.send(evPkt, { binary: true });
    await dispatchWedged;

    // Disconnect connection #1 and reconnect as connection #2
    const closed1 = new Promise((r) => client.ws.once("close", r));
    conn1.ws.terminate();
    await closed1;
    client.handleEnvelope = origHandleEnvelope;

    await client.connect();
    assert.deepEqual(
      await client.ping(),
      { pong: 2 },
      "new connection dispatchChain must not be blocked by hung callback from old connection",
    );

    // 2. A stalled ws.send on connection #2 must not block connection #3, and stale queued sends
    //    from connection #2 must never leak onto connection #3 once unblocked.
    const ws2 = client.ws;
    let releaseStalledSend;
    ws2.send = (_data, _opts, cb) => {
      releaseStalledSend = () => cb && cb(new Error("stalled send closed"));
    };

    const oldSend1 = client.wsSendText(serializeEnvelope(makeEventEnvelope("stale.one", {})));
    const oldSend2 = client.wsSendText(serializeEnvelope(makeEventEnvelope("stale.two", {})));

    const closed2 = new Promise((r) => ws2.once("close", r));
    serverSockets.get(2).ws.terminate();
    await closed2;

    await client.connect();
    assert.deepEqual(
      await client.ping(),
      { pong: 3 },
      "new connection wsSendChain must not be blocked by stalled send from old connection",
    );

    // Unblock stalled send from connection #2 and verify queued oldSend2 rejects instead of leaking to conn #3
    releaseStalledSend();
    await assert.rejects(oldSend1);
    await assert.rejects(oldSend2, (err) => {
      return err instanceof OpsletError && /not connected/i.test(err.message);
    });
    assert.deepEqual(
      receivedCtrlByConn.get(3),
      ["sys.ping"],
      "stale queued sends from old connection must not leak onto new connection",
    );
  } finally {
    await client.close();
    for (const { ws } of serverSockets.values()) ws.terminate();
    await new Promise((r) => wss.close(r));
  }
});

test("DirectClient WS handshake classifies auth vs transport errors and falls back to HTTP in auto mode", async () => {
  let wsMode = "hang";
  let httpRpcCalls = 0;
  const openServerSockets = new Set();

  const wss = new WebSocketServer({ noServer: true });
  wss.on("connection", (ws) => {
    openServerSockets.add(ws);
    ws.once("close", () => openServerSockets.delete(ws));

    ws.on("message", (raw) => {
      const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (wsMode === "hang") {
        return;
      }
      if (wsMode === "drop_1006") {
        ws._socket?.destroy();
        return;
      }
      if (wsMode === "close_1000") {
        ws.close(1000, "normal close");
        return;
      }
      if (wsMode === "close_1011") {
        ws.close(1011, "server error");
        return;
      }
      if (wsMode === "close_4401") {
        ws.close(4401, "unauthorized");
        return;
      }
      if (wsMode === "text_frame") {
        ws.send("not-binary");
        return;
      }
      if (wsMode === "bad_mac" || wsMode === "bad_mac_encrypt") {
        const encrypt = wsMode === "bad_mac_encrypt";
        const agentSec = new sec.SecSession({ isAgent: true, encrypt });
        const hs = agentSec.handleInit(TOKEN, "ws-dir:c2a", "ws-dir:a2c", "ws-dir", buf, {
          activateIfIdle: true,
        });
        assert.ok(hs, "agent handleInit should accept valid AUTH_INIT");
        const tampered = Buffer.from(hs.respPkt);
        tampered[tampered.length - 1] ^= 0xff;
        ws.send(tampered, { binary: true });
        return;
      }
      if (wsMode === "ver_mismatch") {
        // Client runs encrypt=true (verAlg 0x12); reply with encrypt=false AUTH_RESP (verAlg 0x11)
        const fakeHdr = Buffer.alloc(sec.SEC_OVERHEAD + 32);
        fakeHdr[0] = 0x4f;
        fakeHdr[1] = 0x53;
        fakeHdr[2] = sec.SEC_VER_ALG;
        fakeHdr[3] = sec.RecType.AUTH_RESP;
        fakeHdr.writeBigUInt64BE(1n, 4);
        ws.send(fakeHdr, { binary: true });
      }
    });
  });

  const server = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/v1/rpc") {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        httpRpcCalls += 1;
        const body = Buffer.concat(chunks);
        const vr = sec.verifyHttpReq(
          TOKEN,
          "POST",
          "/v1/rpc",
          "",
          "",
          req.headers.authorization,
          req.headers["x-opslet-ts"],
          req.headers["x-opslet-nonce"],
          req.headers["x-opslet-content-sha256"],
          { actualBodySha256Hex: sec.sha256Hex(body) },
        );
        if (vr.status !== sec.HttpVerifyStatus.OK || !vr.ctx) {
          res.writeHead(401, { "Content-Type": "text/plain" });
          res.end("unauthorized");
          return;
        }
        const env = parseEnvelope(body.toString("utf8"));
        const respBuf = Buffer.from(
          serializeEnvelope(makeRespOkEnvelope(env.id, env.op, { pong: "http-fallback" })),
          "utf8",
        );
        const respHdrs = sec.buildHttpRespHeaders(vr.ctx, 200, sec.sha256Hex(respBuf));
        res.writeHead(200, { "Content-Type": "application/json", ...respHdrs });
        res.end(respBuf);
      });
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  server.on("upgrade", (req, socket, head) => {
    if (wsMode.startsWith("http_")) {
      const code = Number(wsMode.slice("http_".length));
      socket.write(`HTTP/1.1 ${code} Rejected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Post-upgrade non-auth failures: ws returns TIMEOUT / INTERNAL_ERROR, auto falls back to HTTP.
    const nonAuthPostUpgrade = [
      { mode: "hang", expectedCode: ErrorCode.TIMEOUT },
      { mode: "drop_1006", expectedCode: ErrorCode.INTERNAL_ERROR },
      { mode: "close_1000", expectedCode: ErrorCode.INTERNAL_ERROR },
      { mode: "close_1011", expectedCode: ErrorCode.INTERNAL_ERROR },
    ];
    for (const { mode, expectedCode } of nonAuthPostUpgrade) {
      wsMode = mode;
      const wsClient = new DirectClient(baseUrl, TOKEN, { transport: "ws", timeoutMs: 120 });
      try {
        await assert.rejects(
          () => wsClient.connect(),
          (err) => err instanceof OpsletError && err.code === expectedCode,
          `mode=${mode} in transport=ws must fail with ${expectedCode}`,
        );
      } finally {
        await wsClient.close();
      }

      httpRpcCalls = 0;
      const autoClient = new DirectClient(baseUrl, TOKEN, { transport: "auto", timeoutMs: 150 });
      try {
        const res = await autoClient.ping();
        assert.deepEqual(res, { pong: "http-fallback" });
        assert.equal(autoClient.activeTransport, "http", `mode=${mode} must fall back to HTTP`);
        assert.equal(httpRpcCalls, 1);
      } finally {
        await autoClient.close();
      }
    }

    // 2. Pre-upgrade HTTP non-auth errors (404/500/502/503/403): not UNAUTHORIZED in ws, fallback in auto.
    for (const status of [403, 404, 500, 502, 503]) {
      wsMode = `http_${status}`;
      const wsClient = new DirectClient(baseUrl, TOKEN, { transport: "ws", timeoutMs: 300 });
      try {
        await assert.rejects(
          () => wsClient.connect(),
          (err) => !(err instanceof OpsletError && err.code === ErrorCode.UNAUTHORIZED),
          `pre-upgrade HTTP ${status} in transport=ws must not be UNAUTHORIZED`,
        );
      } finally {
        await wsClient.close();
      }

      httpRpcCalls = 0;
      const autoClient = new DirectClient(baseUrl, TOKEN, { transport: "auto", timeoutMs: 300 });
      try {
        const res = await autoClient.ping();
        assert.deepEqual(res, { pong: "http-fallback" });
        assert.equal(autoClient.activeTransport, "http");
        assert.equal(httpRpcCalls, 1);
      } finally {
        await autoClient.close();
      }
    }

    // 3. Pre-upgrade HTTP 401: UNAUTHORIZED in transport=ws; falls back to signed HTTP in auto.
    wsMode = "http_401";
    const ws401 = new DirectClient(baseUrl, TOKEN, { transport: "ws", timeoutMs: 300 });
    try {
      await assert.rejects(
        () => ws401.connect(),
        (err) => err instanceof OpsletError && err.code === ErrorCode.UNAUTHORIZED,
      );
    } finally {
      await ws401.close();
    }
    httpRpcCalls = 0;
    const auto401 = new DirectClient(baseUrl, TOKEN, { transport: "auto", timeoutMs: 300 });
    try {
      const res = await auto401.ping();
      assert.deepEqual(res, { pong: "http-fallback" });
      assert.equal(auto401.activeTransport, "http");
      assert.equal(httpRpcCalls, 1);
    } finally {
      await auto401.close();
    }

    // 4. Explicit WS auth failures (4401, tampered MAC/tag, encrypt mismatch, non-binary frame):
    //    must fail with UNAUTHORIZED in BOTH ws and auto without falling back to HTTP.
    const authFailures = [
      { mode: "close_4401", encrypt: false },
      { mode: "bad_mac", encrypt: false },
      { mode: "bad_mac_encrypt", encrypt: true },
      { mode: "ver_mismatch", encrypt: true },
      { mode: "text_frame", encrypt: false },
    ];
    for (const { mode, encrypt } of authFailures) {
      wsMode = mode;
      for (const transport of ["ws", "auto"]) {
        httpRpcCalls = 0;
        const client = new DirectClient(baseUrl, TOKEN, { transport, encrypt, timeoutMs: 500 });
        try {
          await assert.rejects(
            () => client.ping(),
            (err) => err instanceof OpsletError && err.code === ErrorCode.UNAUTHORIZED,
            `auth failure mode=${mode} transport=${transport} must raise UNAUTHORIZED`,
          );
          assert.equal(
            httpRpcCalls,
            0,
            `auth failure mode=${mode} transport=${transport} must not fall back to HTTP`,
          );
        } finally {
          await client.close();
        }
      }
    }

    // 5. Direct performWsHandshake transport I/O errors (async send fail, sync send throw, socket error, <=0/NaN timeout, late error events).
    const unitClient = new DirectClient(baseUrl, TOKEN, { transport: "ws", timeoutMs: 500 });
    try {
      const asyncFailWs = new EventEmitter();
      asyncFailWs.send = (_data, _opts, cb) => {
        cb(new Error("EPIPE"));
        asyncFailWs.emit("error", new Error("late sync error after send cb"));
        process.nextTick(() => asyncFailWs.emit("error", new Error("late nextTick error after send cb")));
      };
      await assert.rejects(
        () => unitClient.performWsHandshake(asyncFailWs),
        (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
      );
      await new Promise((r) => process.nextTick(r));
      assert.equal(asyncFailWs.listenerCount("message"), 0);
      assert.equal(asyncFailWs.listenerCount("close"), 0);
      assert.ok(asyncFailWs.listenerCount("error") >= 1);

      const syncThrowWs = new EventEmitter();
      syncThrowWs.send = () => {
        throw new Error("socket not open");
      };
      await assert.rejects(
        () => unitClient.performWsHandshake(syncThrowWs),
        (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
      );
      syncThrowWs.emit("error", new Error("late sync error after throw"));
      process.nextTick(() => syncThrowWs.emit("error", new Error("late nextTick error after throw")));
      await new Promise((r) => process.nextTick(r));
      assert.equal(syncThrowWs.listenerCount("message"), 0);
      assert.equal(syncThrowWs.listenerCount("close"), 0);
      assert.ok(syncThrowWs.listenerCount("error") >= 1);

      const errEventWs = new EventEmitter();
      errEventWs.send = () => {
        queueMicrotask(() => {
          errEventWs.emit("error", new Error("ECONNRESET"));
          errEventWs.emit("error", new Error("second sync error"));
          process.nextTick(() => errEventWs.emit("error", new Error("late nextTick error")));
        });
      };
      await assert.rejects(
        () => unitClient.performWsHandshake(errEventWs),
        (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
      );
      await new Promise((r) => process.nextTick(r));
      assert.equal(errEventWs.listenerCount("message"), 0);
      assert.equal(errEventWs.listenerCount("close"), 0);
      assert.ok(errEventWs.listenerCount("error") >= 1);

      for (const badTimeoutMs of [0, Number.NaN]) {
        const badTimeoutClient = new DirectClient(baseUrl, TOKEN, {
          transport: "ws",
          timeoutMs: badTimeoutMs,
        });
        const unusedWs = new EventEmitter();
        unusedWs.send = () => {
          throw new Error("should not send on non-positive or NaN timeout");
        };
        await assert.rejects(
          () => badTimeoutClient.performWsHandshake(unusedWs),
          (err) => err instanceof OpsletError && err.code === ErrorCode.TIMEOUT,
        );
        await badTimeoutClient.close();
      }
    } finally {
      await unitClient.close();
    }
  } finally {
    for (const sock of openServerSockets) sock.terminate();
    await new Promise((r) => wss.close(r));
    await new Promise((r) => server.close(r));
  }
});

test("DirectClient HTTP GET idle timeout handles queued/non-positive requests and stalled/truncated error bodies", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-get-timeout-"));
  let mode = "hold";
  let reqCount = 0;
  let holdStartedResolve;
  const holdStarted = new Promise((r) => {
    holdStartedResolve = r;
  });
  const openSockets = new Set();

  const srv = net.createServer((sock) => {
    openSockets.add(sock);
    sock.on("close", () => openSockets.delete(sock));
    let reqBuf = "";
    sock.on("data", (chunk) => {
      reqBuf += chunk.toString("latin1");
      if (!reqBuf.includes("\r\n\r\n")) return;
      reqCount += 1;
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
      const makeRespSigLines = (statusCode, contentSha) => {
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
          statusCode,
          contentSha,
        );
        return Object.entries(hdrs)
          .map(([k, v]) => `${k}: ${v}\r\n`)
          .join("");
      };

      if (mode === "hold") {
        holdStartedResolve?.();
        // Keep socket open without replying to occupy the single Agent slot.
      } else if (mode === "stalled_413") {
        sock.write(
          "HTTP/1.1 413 Payload Too Large\r\n" +
            "Transfer-Encoding: chunked\r\n" +
            makeRespSigLines(413, sec.EMPTY_SHA256_HEX) +
            "\r\n",
        );
        // Intentionally never send the final 0\r\n\r\n chunk terminator.
      } else if (mode === "truncated_413") {
        sock.write(
          "HTTP/1.1 413 Payload Too Large\r\n" +
            "Content-Length: 64\r\n" +
            makeRespSigLines(413, sec.EMPTY_SHA256_HEX) +
            "Connection: close\r\n\r\n",
        );
        sock.end();
      }
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;

  const client = new DirectClient(`http://127.0.0.1:${port}`, TOKEN, { transport: "http" });
  try {
    await client.connect();

    // 1. Queued request waiting on http.Agent (no socket assigned yet) must reject with TIMEOUT instead of hanging.
    const agent = client.httpTransport.getHttpAgent();
    const prevMaxSockets = agent.maxSockets;
    agent.maxSockets = 1;
    const holdPromise = client.getFile("/tmp/hold.bin", path.join(tmpDir, "hold.bin"), {
      timeoutMs: 2000,
    });
    await holdStarted;
    const t0 = Date.now();
    await assert.rejects(
      () =>
        client.getFile("/tmp/queued.bin", path.join(tmpDir, "queued.bin"), {
          timeoutMs: 80,
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.TIMEOUT,
    );
    assert.ok(Date.now() - t0 < 1500, "queued GET should reject promptly on idle timeout");
    for (const s of openSockets) s.destroy();
    await assert.rejects(() => holdPromise);
    agent.maxSockets = prevMaxSockets;

    // 2. Non-positive and NaN idleTimeoutMs must fail immediately with TIMEOUT without hitting server.
    const beforeBadTimeoutReqs = reqCount;
    for (const badTimeoutMs of [0, -10, Number.NaN]) {
      await assert.rejects(
        () =>
          client.getFile("/tmp/bad-timeout.bin", path.join(tmpDir, "bad-timeout.bin"), {
            timeoutMs: badTimeoutMs,
          }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.TIMEOUT,
      );
    }
    assert.equal(reqCount, beforeBadTimeoutReqs);

    // 3. Stalled error response body (chunked 413 missing terminator) must throw TIMEOUT, not fall back to ranged GET.
    mode = "stalled_413";
    const beforeStalledReqs = reqCount;
    await assert.rejects(
      () =>
        client.getFile("/tmp/stalled-413.bin", path.join(tmpDir, "stalled-413.bin"), {
          timeoutMs: 80,
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.TIMEOUT,
    );
    assert.equal(reqCount, beforeStalledReqs + 1);
    for (const s of openSockets) s.destroy();

    // 4. Truncated error response body (413 closed early before Content-Length) must be rejected, not treated as valid 413.
    mode = "truncated_413";
    const beforeTruncReqs = reqCount;
    await assert.rejects(
      () =>
        client.getFile("/tmp/trunc-413.bin", path.join(tmpDir, "trunc-413.bin"), {
          timeoutMs: 1000,
        }),
      (err) =>
        err instanceof OpsletError &&
        (err.code === ErrorCode.INTERNAL_ERROR || err.code === ErrorCode.CHECKSUM_MISMATCH),
    );
    assert.equal(reqCount, beforeTruncReqs + 1);
    assert.deepEqual(await fsp.readdir(tmpDir), []);
  } finally {
    for (const s of openSockets) s.destroy();
    await client.close();
    await new Promise((r) => srv.close(r));
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("DirectClient HTTP 206 validates Content-Length against Content-Range and bounds chunked 206 streams", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-206-"));
  let mode = "cl_mismatch";
  const openSockets = new Set();

  const srv = net.createServer((sock) => {
    openSockets.add(sock);
    sock.on("close", () => openSockets.delete(sock));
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
          206,
          contentSha,
        );
        return Object.entries(hdrs)
          .map(([k, v]) => `${k}: ${v}\r\n`)
          .join("");
      };

      if (mode === "cl_mismatch") {
        // Content-Length (20) disagrees with Content-Range (10 bytes); keep socket open with no body to verify header-time rejection.
        sock.write(
          "HTTP/1.1 206 Partial Content\r\n" +
            "Content-Range: bytes 0-9/10\r\n" +
            "Content-Length: 20\r\n" +
            makeRespSigLines(sec.sha256Hex(Buffer.alloc(20, 0x61))) +
            "Connection: close\r\n\r\n",
        );
      } else if (mode === "chunked_short") {
        const body = "hello";
        sock.write(
          "HTTP/1.1 206 Partial Content\r\n" +
            "Content-Range: bytes 0-9/10\r\n" +
            "Transfer-Encoding: chunked\r\n" +
            makeRespSigLines(sec.sha256Hex(Buffer.from(body))) +
            "Connection: close\r\n\r\n" +
            `${body.length.toString(16)}\r\n${body}\r\n0\r\n\r\n`,
        );
        sock.end();
      } else if (mode === "chunked_long") {
        // Send two 8-byte chunks (> 10 byte range) and keep socket open (no EOF) to verify immediate mid-stream abort.
        sock.write(
          "HTTP/1.1 206 Partial Content\r\n" +
            "Content-Range: bytes 0-9/10\r\n" +
            "Transfer-Encoding: chunked\r\n" +
            makeRespSigLines(sec.sha256Hex(Buffer.from("12345678ABCDEFGH"))) +
            "Connection: close\r\n\r\n" +
            "8\r\n12345678\r\n8\r\nABCDEFGH\r\n",
        );
      } else if (mode === "chunked_ok") {
        const body = "0123456789";
        sock.write(
          "HTTP/1.1 206 Partial Content\r\n" +
            "Content-Range: bytes 0-9/10\r\n" +
            "Transfer-Encoding: chunked\r\n" +
            makeRespSigLines(sec.sha256Hex(Buffer.from(body))) +
            "Connection: close\r\n\r\n" +
            "4\r\n0123\r\n6\r\n456789\r\n0\r\n\r\n",
        );
        sock.end();
      }
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;

  const client = new DirectClient(`http://127.0.0.1:${port}`, TOKEN, { transport: "http" });
  try {
    // 1. Header mismatch between Content-Length and Content-Range rejects immediately without waiting for body/timeout.
    mode = "cl_mismatch";
    const t0 = Date.now();
    await assert.rejects(
      () =>
        client.getFile("/tmp/r.bin", path.join(tmpDir, "cl_mismatch.bin"), {
          range: "bytes=0-9",
          timeoutMs: 2000,
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.CHECKSUM_MISMATCH,
    );
    assert.ok(Date.now() - t0 < 1000, "206 Content-Length mismatch should reject on headers");
    for (const s of openSockets) s.destroy();

    // 2. Chunked 206 shorter than Content-Range rejects at EOF.
    mode = "chunked_short";
    await assert.rejects(
      () =>
        client.getFile("/tmp/r.bin", path.join(tmpDir, "short.bin"), {
          range: "bytes=0-9",
          timeoutMs: 2000,
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.CHECKSUM_MISMATCH,
    );

    // 3. Chunked 206 longer than Content-Range aborts mid-stream before unbounded write or timeout.
    mode = "chunked_long";
    let maxWritten = 0;
    const t1 = Date.now();
    await assert.rejects(
      () =>
        client.getFile("/tmp/r.bin", path.join(tmpDir, "long.bin"), {
          range: "bytes=0-9",
          timeoutMs: 2000,
          onProgress: (written) => {
            maxWritten = Math.max(maxWritten, written);
          },
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.CHECKSUM_MISMATCH,
    );
    assert.ok(Date.now() - t1 < 1000, "oversized chunked 206 should abort immediately mid-stream");
    assert.ok(maxWritten <= 10, `must not write past Content-Range length, wrote ${maxWritten}`);
    for (const s of openSockets) s.destroy();
    assert.deepEqual(await fsp.readdir(tmpDir), []);

    // 4. Valid chunked 206 matching Content-Range succeeds.
    mode = "chunked_ok";
    const okDst = path.join(tmpDir, "ok.bin");
    const res = await client.getFile("/tmp/r.bin", okDst, {
      range: "bytes=0-9",
      timeoutMs: 2000,
    });
    assert.equal(res.size, 10);
    assert.equal(await fsp.readFile(okDst, "utf8"), "0123456789");
  } finally {
    for (const s of openSockets) s.destroy();
    await client.close();
    await new Promise((r) => srv.close(r));
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("DirectHttpTransport close() prevents agent recreation in upload/download retries and abort cleanup", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-http-close-"));
  let deleteRequests = 0;
  let putSeg2Requests = 0;
  let range2Requests = 0;
  let holdPutSeg2 = false;
  let holdRange2 = false;
  let resolvePutSeg2Started;
  let putSeg2Started = new Promise((r) => {
    resolvePutSeg2Started = r;
  });
  let resolveRange2Started;
  let range2Started = new Promise((r) => {
    resolveRange2Started = r;
  });
  const openSockets = new Set();

  const srv = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const reqPath = reqUrl.pathname;
    const rawQuery = reqUrl.search ? reqUrl.search.slice(1) : "";
    const reqNonce = String(req.headers["x-opslet-nonce"] || "");
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const reqBody = Buffer.concat(chunks);
      const sendSigned = (status, bodyBuf, extraHeaders = {}) => {
        const hdrs = sec.buildHttpRespHeaders(
          {
            method: req.method || "GET",
            path: reqPath,
            rawQuery,
            nodeId: "",
            reqNonce,
            reqContentSha256: sec.sha256Hex(reqBody),
            reqTs: sec.wallMs(),
            sk: TOKEN,
          },
          status,
          sec.sha256Hex(bodyBuf),
        );
        res.writeHead(status, {
          "Content-Length": String(bodyBuf.length),
          ...hdrs,
          ...extraHeaders,
        });
        res.end(bodyBuf);
      };

      if (req.method === "POST" && reqPath === "/v1/rpc") {
        const env = parseEnvelope(reqBody.toString("utf8"));
        const respBuf = Buffer.from(
          serializeEnvelope(makeRespOkEnvelope(env.id, env.op, { pong: true })),
          "utf8",
        );
        sendSigned(200, respBuf, { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "POST" && reqPath === "/v1/file/upload/init") {
        const respBuf = Buffer.from(
          JSON.stringify({ upload_id: "up-js-1", resume_id: "up-js-1", offset: 0, segment_size: 4 }),
          "utf8",
        );
        sendSigned(200, respBuf, { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "PUT" && reqPath === "/v1/file/upload/up-js-1") {
        const off = Number(reqUrl.searchParams.get("offset") || "0");
        if (off >= 4) {
          putSeg2Requests += 1;
        }
        if (holdPutSeg2 && off >= 4) {
          resolvePutSeg2Started();
          return;
        }
        const respBuf = Buffer.from(JSON.stringify({ offset: off + reqBody.length }), "utf8");
        sendSigned(200, respBuf, { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "DELETE" && reqPath.startsWith("/v1/file/upload/")) {
        deleteRequests += 1;
        sendSigned(200, Buffer.from("{}", "utf8"), { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "GET" && reqPath === "/v1/file") {
        const rng = req.headers.range;
        if (!rng) {
          sendSigned(413, Buffer.alloc(0));
          return;
        }
        if (String(rng).startsWith("bytes=0-")) {
          sendSigned(206, Buffer.from("abcd", "utf8"), { "Content-Range": "bytes 0-3/8" });
          return;
        }
        range2Requests += 1;
        if (holdRange2) {
          resolveRange2Started();
          return;
        }
        sendSigned(206, Buffer.from("efgh", "utf8"), { "Content-Range": "bytes 4-7/8" });
        return;
      }
      sendSigned(404, Buffer.from("{}", "utf8"));
    });
  });
  srv.on("connection", (sock) => {
    openSockets.add(sock);
    sock.on("close", () => openSockets.delete(sock));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const client = new DirectClient(baseUrl, TOKEN, { transport: "http", timeoutMs: 2000 });
  try {
    // 1. Concurrent close() between putFile segments rejects promptly with INTERNAL_ERROR,
    //    skips abortUploadBestEffort DELETE, and never recreates httpAgent/httpsAgent.
    await client.connect();
    let closedPutBetween = false;
    const t0 = Date.now();
    await assert.rejects(
      () =>
        client.putFile(Buffer.from("abcdefgh", "utf8"), "/tmp/close-between.bin", {
          segmentSize: 4,
          timeoutMs: 2000,
          onProgress: async (sent) => {
            if (!closedPutBetween && sent >= 4) {
              closedPutBetween = true;
              await client.close();
            }
          },
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.ok(Date.now() - t0 < 1000, "putFile after close should fail promptly without retry sleep");
    assert.equal(deleteRequests, 0);
    assert.equal(client.httpTransport.httpAgent, undefined);
    assert.equal(client.httpTransport.httpsAgent, undefined);

    // 2. Closed transport refuses direct agent creation and requests without leaking agents.
    assert.throws(
      () => client.httpTransport.getHttpAgent(),
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.throws(
      () => client.httpTransport.getHttpsAgent(),
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    await assert.rejects(
      () =>
        client.httpTransport.requestText(`${baseUrl}/v1/rpc`, {
          method: "POST",
          body: "{}",
          timeoutMs: 1000,
          timeoutMsg: "timeout",
          op: "sys.ping",
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.equal(client.httpTransport.httpAgent, undefined);
    assert.equal(client.httpTransport.httpsAgent, undefined);

    // 3. Concurrent close() while a PUT segment is in flight destroys agent, aborts retry loop,
    //    skips DELETE abort, and leaves no newly created agent behind.
    holdPutSeg2 = true;
    putSeg2Started = new Promise((r) => {
      resolvePutSeg2Started = r;
    });
    await client.connect();
    const t1 = Date.now();
    const inflightPut = client.putFile(Buffer.from("abcdefgh", "utf8"), "/tmp/close-inflight.bin", {
      segmentSize: 4,
      timeoutMs: 2000,
    });
    await putSeg2Started;
    await client.close();
    await assert.rejects(
      () => inflightPut,
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.ok(Date.now() - t1 < 1000, "in-flight putFile on close should not enter retry backoff");
    assert.equal(deleteRequests, 0);
    assert.equal(client.httpTransport.httpAgent, undefined);
    assert.equal(client.httpTransport.httpsAgent, undefined);
    holdPutSeg2 = false;

    // 4. Concurrent close() during ranged getFile (between ranges and mid-flight) fails promptly
    //    with INTERNAL_ERROR, cleans up .tmp, and leaves no recreated agent behind.
    await client.connect();
    let closedGetBetween = false;
    const dstBetween = path.join(tmpDir, "between.bin");
    const t2 = Date.now();
    await assert.rejects(
      () =>
        client.getFile("/tmp/r.bin", dstBetween, {
          timeoutMs: 2000,
          onProgress: async (got) => {
            if (!closedGetBetween && got >= 4) {
              closedGetBetween = true;
              await client.close();
            }
          },
        }),
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.ok(Date.now() - t2 < 1000, "getFile between ranges on close should fail promptly");
    assert.equal(client.httpTransport.httpAgent, undefined);
    assert.equal(client.httpTransport.httpsAgent, undefined);
    assert.deepEqual(await fsp.readdir(tmpDir), []);

    holdRange2 = true;
    range2Started = new Promise((r) => {
      resolveRange2Started = r;
    });
    await client.connect();
    const dstInflight = path.join(tmpDir, "inflight.bin");
    const t3 = Date.now();
    const inflightGet = client.getFile("/tmp/r.bin", dstInflight, { timeoutMs: 2000 });
    await range2Started;
    await client.close();
    await assert.rejects(
      () => inflightGet,
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.ok(Date.now() - t3 < 1000, "in-flight getFile on close should not enter retry backoff");
    assert.equal(client.httpTransport.httpAgent, undefined);
    assert.equal(client.httpTransport.httpsAgent, undefined);
    assert.deepEqual(await fsp.readdir(tmpDir), []);
    holdRange2 = false;

    // 5. Explicit reconnect after close() clears closed flag and restores HTTP requests.
    await client.connect();
    assert.deepEqual(await client.ping(), { pong: true });

    // 6. close() + immediate connect() while putFile is in flight fails the stale upload
    //    promptly with INTERNAL_ERROR without retrying or sending DELETE, while the new
    //    generation remains usable.
    holdPutSeg2 = true;
    putSeg2Requests = 0;
    deleteRequests = 0;
    putSeg2Started = new Promise((r) => {
      resolvePutSeg2Started = r;
    });
    const t4 = Date.now();
    const inflightPutReopen = client.putFile(
      Buffer.from("abcdefgh", "utf8"),
      "/tmp/close-reopen-put.bin",
      {
        segmentSize: 4,
        timeoutMs: 2000,
      },
    );
    await putSeg2Started;
    await client.close();
    await client.connect();
    await assert.rejects(
      () => inflightPutReopen,
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.ok(Date.now() - t4 < 1000, "stale putFile after close+connect should fail promptly");
    assert.equal(putSeg2Requests, 1);
    assert.equal(deleteRequests, 0);
    assert.deepEqual(await client.ping(), { pong: true });
    holdPutSeg2 = false;

    // 7. close() + immediate connect() while getFile is in flight fails the stale download
    //    promptly with INTERNAL_ERROR (not CHECKSUM_MISMATCH), skips retry, cleans .tmp,
    //    and leaves the reconnected client healthy.
    holdRange2 = true;
    range2Requests = 0;
    range2Started = new Promise((r) => {
      resolveRange2Started = r;
    });
    const dstReopen = path.join(tmpDir, "reopen.bin");
    const t5 = Date.now();
    const inflightGetReopen = client.getFile("/tmp/r.bin", dstReopen, { timeoutMs: 2000 });
    await range2Started;
    await client.close();
    await client.connect();
    await assert.rejects(
      () => inflightGetReopen,
      (err) => err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR,
    );
    assert.ok(Date.now() - t5 < 1000, "stale getFile after close+connect should fail promptly");
    assert.equal(range2Requests, 1);
    assert.deepEqual(await fsp.readdir(tmpDir), []);
    assert.deepEqual(await client.ping(), { pong: true });
    holdRange2 = false;
  } finally {
    for (const s of openSockets) s.destroy();
    await client.close();
    await new Promise((r) => srv.close(r));
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("stream file transfer does not retry deterministic local I/O, commit(), or onProgress errors", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-xfer-det-"));
  try {
    const payload = Buffer.from("hello-stream-deterministic-payload", "utf8");
    const payloadSha = sec.sha256Hex(payload);

    // 1. getFileViaStream: localDst is an existing directory -> commit() fails with EISDIR
    //    immediately (0 retries, no "file writer already closed" masking, no .tmp left behind).
    {
      const existingDir = path.join(tmpDir, "existing-dir");
      await fsp.mkdir(existingDir);
      const mux = new StreamMux();
      let initCalls = 0;
      let reconnectCalls = 0;
      let abortCalls = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          getFileViaStream(
            "/remote/file.bin",
            existingDir,
            { chunkSize: 65536, idleTimeoutMs: 2000 },
            {
              mux,
              rpc: async (op, _data, rpcOpts) => {
                assert.equal(op, "file.get.init");
                initCalls += 1;
                const sid = initCalls;
                const xferId = `x-dir-${sid}`;
                const reply = { stream_id: sid, xfer_id: xferId, offset: 0, size: payload.length };
                rpcOpts?.onReply?.(reply);
                queueMicrotask(async () => {
                  await mux.dispatchFrame({
                    kind: StreamKind.FILE_CHUNK,
                    streamId: sid,
                    seq: 0,
                    flags: FLAG_EOF,
                    payload,
                  });
                  await mux.dispatchEvent(
                    makeEventEnvelope("file.seg.hash", {
                      stream_id: sid,
                      xfer_id: xferId,
                      seg_idx: 0,
                      offset: 0,
                      len: payload.length,
                      sha256: payloadSha,
                      eof: true,
                    }),
                  );
                  await mux.dispatchEvent(
                    makeEventEnvelope("file.done", {
                      stream_id: sid,
                      xfer_id: xferId,
                      size: payload.length,
                    }),
                  );
                });
                return reply;
              },
              sendFileAbort: async () => {
                abortCalls += 1;
              },
              ensureConnected: async () => {
                reconnectCalls += 1;
              },
            },
          ),
        (err) => {
          assert.ok(err instanceof Error);
          assert.ok(!(err instanceof OpsletError), `expected OS error, got ${err}`);
          assert.notEqual(err.message, "file writer already closed");
          assert.ok(
            err.code === "EISDIR" || err.code === "EPERM" || err.code === "EACCES",
            `unexpected OS error code: ${err.code}`,
          );
          return true;
        },
      );
      assert.ok(Date.now() - t0 < 500, "directory commit failure must not enter retry backoff");
      assert.equal(initCalls, 1);
      assert.equal(reconnectCalls, 0);
      assert.equal(abortCalls, 0);
      assert.deepEqual(
        (await fsp.readdir(tmpDir)).filter((n) => n.endsWith(".tmp")),
        [],
      );
    }

    // 2. getFileViaStream: writer.write() fails with ENOTDIR -> immediate real OS error, 0 retries.
    {
      const blockerFile = path.join(tmpDir, "not-a-dir");
      await fsp.writeFile(blockerFile, "x");
      const badDst = path.join(blockerFile, "child.bin");
      const mux = new StreamMux();
      let initCalls = 0;
      let reconnectCalls = 0;
      let abortCalls = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          getFileViaStream(
            "/remote/file.bin",
            badDst,
            { chunkSize: 65536, idleTimeoutMs: 2000 },
            {
              mux,
              rpc: async (_op, _data, rpcOpts) => {
                initCalls += 1;
                const sid = 10 + initCalls;
                const xferId = `x-io-${sid}`;
                const reply = { stream_id: sid, xfer_id: xferId, offset: 0, size: payload.length };
                rpcOpts?.onReply?.(reply);
                queueMicrotask(() => {
                  void mux.dispatchFrame({
                    kind: StreamKind.FILE_CHUNK,
                    streamId: sid,
                    seq: 0,
                    flags: FLAG_EOF,
                    payload,
                  });
                });
                return reply;
              },
              sendFileAbort: async () => {
                abortCalls += 1;
              },
              ensureConnected: async () => {
                reconnectCalls += 1;
              },
            },
          ),
        (err) =>
          err instanceof Error &&
          !(err instanceof OpsletError) &&
          (err.code === "ENOTDIR" || err.code === "EEXIST"),
      );
      assert.ok(Date.now() - t0 < 500);
      assert.equal(initCalls, 1);
      assert.equal(reconnectCalls, 0);
      assert.equal(abortCalls, 1);
    }

    // 3. getFileViaStream: onProgress throws (both regular Error and OpsletError(INTERNAL_ERROR))
    //    -> immediate abort with exact error, 0 retries, .tmp cleaned.
    for (const cbErr of [
      new Error("user cancelled download"),
      new OpsletError(ErrorCode.INTERNAL_ERROR, "user stop via OpsletError"),
    ]) {
      const dst = path.join(tmpDir, `cb-get-${Math.random().toString(16).slice(2)}.bin`);
      const mux = new StreamMux();
      let initCalls = 0;
      let reconnectCalls = 0;
      let abortCalls = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          getFileViaStream(
            "/remote/file.bin",
            dst,
            {
              chunkSize: 65536,
              idleTimeoutMs: 2000,
              onProgress: () => {
                throw cbErr;
              },
            },
            {
              mux,
              rpc: async (_op, _data, rpcOpts) => {
                initCalls += 1;
                const sid = 20 + initCalls;
                const xferId = `x-cb-${sid}`;
                const reply = { stream_id: sid, xfer_id: xferId, offset: 0, size: payload.length };
                rpcOpts?.onReply?.(reply);
                queueMicrotask(() => {
                  void mux.dispatchFrame({
                    kind: StreamKind.FILE_CHUNK,
                    streamId: sid,
                    seq: 0,
                    flags: FLAG_EOF,
                    payload,
                  });
                });
                return reply;
              },
              sendFileAbort: async () => {
                abortCalls += 1;
              },
              ensureConnected: async () => {
                reconnectCalls += 1;
              },
            },
          ),
        (err) => err === cbErr,
      );
      assert.ok(Date.now() - t0 < 500);
      assert.equal(initCalls, 1);
      assert.equal(reconnectCalls, 0);
      assert.equal(abortCalls, 1);
      assert.deepEqual(
        (await fsp.readdir(tmpDir)).filter((n) => n.endsWith(".tmp")),
        [],
      );
    }

    // 4. putFileViaStream: onProgress throws (regular Error & OpsletError(INTERNAL_ERROR)) and
    //    local file read/open failure -> immediate abort with exact error, 0 retries.
    for (const cbErr of [
      new Error("user cancelled upload"),
      new OpsletError(ErrorCode.INTERNAL_ERROR, "user stop upload"),
    ]) {
      const mux = new StreamMux();
      let initCalls = 0;
      let reconnectCalls = 0;
      let abortCalls = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          putFileViaStream(
            payload,
            "/remote/up.bin",
            {
              overwrite: true,
              chunkSize: 65536,
              ackTimeoutMs: 2000,
              onProgress: () => {
                throw cbErr;
              },
            },
            {
              mux,
              rpc: async (_op, _data, rpcOpts) => {
                initCalls += 1;
                const reply = {
                  stream_id: 30 + initCalls,
                  xfer_id: `u-cb-${initCalls}`,
                  resume_id: "res-cb-1",
                  offset: 0,
                };
                rpcOpts?.onReply?.(reply);
                return reply;
              },
              sendFrame: async () => {},
              sendEvent: async () => {},
              sendFileAbort: async () => {
                abortCalls += 1;
              },
              ensureConnected: async () => {
                reconnectCalls += 1;
              },
            },
          ),
        (err) => err === cbErr,
      );
      assert.ok(Date.now() - t0 < 500);
      assert.equal(initCalls, 1);
      assert.equal(reconnectCalls, 0);
      assert.equal(abortCalls, 1);
    }

    // Local source file deleted between statLocalSource and SlidingWindowSender.send() -> ENOENT, 0 retries.
    {
      const srcFile = path.join(tmpDir, "vanishing-src.bin");
      await fsp.writeFile(srcFile, payload);
      const mux = new StreamMux();
      let initCalls = 0;
      let reconnectCalls = 0;
      let abortCalls = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          putFileViaStream(
            srcFile,
            "/remote/vanish.bin",
            { overwrite: true, chunkSize: 65536, ackTimeoutMs: 2000 },
            {
              mux,
              rpc: async (_op, _data, rpcOpts) => {
                initCalls += 1;
                await fsp.unlink(srcFile);
                const reply = {
                  stream_id: 40 + initCalls,
                  xfer_id: `u-fs-${initCalls}`,
                  resume_id: "res-fs-1",
                  offset: 0,
                };
                rpcOpts?.onReply?.(reply);
                return reply;
              },
              sendFrame: async () => {},
              sendEvent: async () => {},
              sendFileAbort: async () => {
                abortCalls += 1;
              },
              ensureConnected: async () => {
                reconnectCalls += 1;
              },
            },
          ),
        (err) => err instanceof Error && !(err instanceof OpsletError) && err.code === "ENOENT",
      );
      assert.ok(Date.now() - t0 < 500);
      assert.equal(initCalls, 1);
      assert.equal(reconnectCalls, 0);
      assert.equal(abortCalls, 1);
    }

    // 5. Genuine transient network disconnect still retries and succeeds.
    {
      const dst = path.join(tmpDir, "recovered.bin");
      const mux = new StreamMux();
      let initCalls = 0;
      let reconnectCalls = 0;
      const res = await getFileViaStream(
        "/remote/recover.bin",
        dst,
        { chunkSize: 65536, idleTimeoutMs: 100 },
        {
          mux,
          rpc: async (_op, _data, rpcOpts) => {
            initCalls += 1;
            const sid = 50 + initCalls;
            const xferId = `x-rec-${sid}`;
            const reply = { stream_id: sid, xfer_id: xferId, offset: 0, size: payload.length };
            rpcOpts?.onReply?.(reply);
            if (initCalls === 1) {
              queueMicrotask(() => {
                mux.failAll("transient disconnect");
              });
            } else {
              queueMicrotask(async () => {
                await mux.dispatchFrame({
                  kind: StreamKind.FILE_CHUNK,
                  streamId: sid,
                  seq: 0,
                  flags: FLAG_EOF,
                  payload,
                });
                await mux.dispatchEvent(
                  makeEventEnvelope("file.seg.hash", {
                    stream_id: sid,
                    xfer_id: xferId,
                    seg_idx: 0,
                    offset: 0,
                    len: payload.length,
                    sha256: payloadSha,
                    eof: true,
                  }),
                );
                await mux.dispatchEvent(
                  makeEventEnvelope("file.done", {
                    stream_id: sid,
                    xfer_id: xferId,
                    size: payload.length,
                  }),
                );
              });
            }
            return reply;
          },
          sendFileAbort: async () => {},
          ensureConnected: async () => {
            reconnectCalls += 1;
          },
        },
      );
      assert.equal(res.size, payload.length);
      assert.equal(initCalls, 2);
      assert.equal(reconnectCalls, 1);
      assert.deepEqual(await fsp.readFile(dst), payload);
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("DirectHttpTransport putFile and getFile do not retry deterministic local I/O or onProgress errors", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-http-det-"));
  let putRequests = 0;
  let rangeRequests = 0;
  let dropFirstRangeSocket = false;
  let putStatusMode = "200";
  let onPutResponseEnded = null;
  const openSockets = new Set();

  const srv = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const reqPath = reqUrl.pathname;
    const rawQuery = reqUrl.search ? reqUrl.search.slice(1) : "";
    const reqNonce = String(req.headers["x-opslet-nonce"] || "");
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const reqBody = Buffer.concat(chunks);
      const sendSigned = (status, bodyBuf, extraHeaders = {}, onEnd = null) => {
        const hdrs = sec.buildHttpRespHeaders(
          {
            method: req.method || "GET",
            path: reqPath,
            rawQuery,
            nodeId: "",
            reqNonce,
            reqContentSha256: sec.sha256Hex(reqBody),
            reqTs: sec.wallMs(),
            sk: TOKEN,
          },
          status,
          sec.sha256Hex(bodyBuf),
        );
        const resolvedExtra =
          typeof extraHeaders === "function" ? extraHeaders(hdrs) : extraHeaders;
        res.writeHead(status, {
          "Content-Length": String(bodyBuf.length),
          ...hdrs,
          ...resolvedExtra,
        });
        res.end(bodyBuf, () => {
          onEnd?.();
        });
      };

      if (req.method === "POST" && reqPath === "/v1/file/upload/init") {
        const respBuf = Buffer.from(
          JSON.stringify({ upload_id: "up-det-1", resume_id: "up-det-1", offset: 0, segment_size: 4 }),
          "utf8",
        );
        sendSigned(200, respBuf, { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "POST" && reqPath === "/v1/file/upload/up-det-1/commit") {
        const bodyObj = JSON.parse(reqBody.toString("utf8") || "{}");
        const respBuf = Buffer.from(JSON.stringify({ size: Number(bodyObj.size ?? 0) }), "utf8");
        sendSigned(200, respBuf, { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "PUT" && reqPath === "/v1/file/upload/up-det-1") {
        putRequests += 1;
        const notifyEnd = onPutResponseEnded;
        if (putStatusMode === "401-skew") {
          const respBuf = Buffer.from("{}", "utf8");
          sendSigned(
            401,
            respBuf,
            (hdrs) => ({
              "Content-Type": "application/json",
              "X-Opslet-Server-Ts": hdrs["X-Opslet-Ts"],
            }),
            notifyEnd,
          );
          return;
        }
        if (putStatusMode === "401") {
          sendSigned(401, Buffer.from("{}", "utf8"), { "Content-Type": "application/json" }, notifyEnd);
          return;
        }
        const off = Number(reqUrl.searchParams.get("offset") || "0");
        const respBuf = Buffer.from(JSON.stringify({ offset: off + reqBody.length }), "utf8");
        sendSigned(200, respBuf, { "Content-Type": "application/json" }, notifyEnd);
        return;
      }
      if (req.method === "DELETE" && reqPath.startsWith("/v1/file/upload/")) {
        sendSigned(200, Buffer.from("{}", "utf8"), { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "GET" && reqPath === "/v1/file") {
        const rng = req.headers.range;
        if (!rng) {
          sendSigned(413, Buffer.alloc(0));
          return;
        }
        rangeRequests += 1;
        if (dropFirstRangeSocket && rangeRequests === 1) {
          res.socket?.destroy();
          return;
        }
        const body = Buffer.from("abcdefgh", "utf8");
        sendSigned(206, body, { "Content-Range": "bytes 0-7/8" });
        return;
      }
      sendSigned(404, Buffer.from("{}", "utf8"));
    });
  });
  srv.on("connection", (sock) => {
    openSockets.add(sock);
    sock.on("close", () => openSockets.delete(sock));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const client = new DirectClient(baseUrl, TOKEN, { transport: "http", timeoutMs: 2000 });

  const activeAgentSockets = () =>
    Object.values(client.httpTransport.httpAgent?.sockets ?? {}).reduce(
      (sum, arr) => sum + (Array.isArray(arr) ? arr.length : 0),
      0,
    );

  try {
    await client.connect();

    // 1. putFile: sync and async onProgress errors (including OpsletError(INTERNAL_ERROR)) abort
    //    immediately without retrying the segment and leave zero leaked active sockets.
    for (const makeCb of [
      () => {
        const err = new Error("user aborted upload");
        return { err, fn: () => { throw err; }, waitResp: false };
      },
      () => {
        const err = new OpsletError(ErrorCode.INTERNAL_ERROR, "user stop http upload");
        return {
          err,
          waitResp: true,
          fn: async (waitForResp) => {
            await waitForResp();
            await new Promise((r) => setTimeout(r, 15));
            throw err;
          },
        };
      },
    ]) {
      const { err: expectedErr, fn, waitResp } = makeCb();
      let resolveRespEnded;
      let respEnded = new Promise((r) => {
        resolveRespEnded = r;
      });
      onPutResponseEnded = () => resolveRespEnded();
      putRequests = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          client.putFile(Buffer.from("abcdefgh", "utf8"), "/tmp/up-cb.bin", {
            segmentSize: 4,
            timeoutMs: 2000,
            onProgress: waitResp ? () => fn(() => respEnded) : fn,
          }),
        (err) => err === expectedErr,
      );
      onPutResponseEnded = null;
      assert.ok(Date.now() - t0 < 500, "onProgress error in HTTP putFile must not sleep/retry");
      assert.ok(putRequests <= 1, `expected at most 1 PUT request, got ${putRequests}`);
      assert.equal(
        activeAgentSockets(),
        0,
        "httpAgent.sockets must have no leaked active sockets after putFile onProgress error",
      );
    }

    // 1b. putFile: async onProgress completing normally AFTER 200 response finishes req cleanly
    //     with zero leaked active sockets in httpAgent.sockets.
    {
      let putRespCount = 0;
      let waitNextPutResp = null;
      const waitForPutResp = (n) =>
        putRespCount >= n
          ? Promise.resolve()
          : new Promise((r) => {
              waitNextPutResp = () => {
                if (putRespCount >= n) {
                  waitNextPutResp = null;
                  r();
                }
              };
            });
      onPutResponseEnded = () => {
        putRespCount += 1;
        waitNextPutResp?.();
      };
      putRequests = 0;
      let progressCalls = 0;
      const res = await client.putFile(Buffer.from("abcdefgh", "utf8"), "/tmp/up-late-ok.bin", {
        segmentSize: 4,
        timeoutMs: 2000,
        onProgress: async () => {
          progressCalls += 1;
          await waitForPutResp(progressCalls);
          await new Promise((r) => setTimeout(r, 15));
        },
      });
      onPutResponseEnded = null;
      assert.equal(res.size, 8);
      assert.equal(putRequests, 2);
      assert.equal(
        activeAgentSockets(),
        0,
        "httpAgent.sockets must have no leaked active sockets after late async onProgress completion",
      );
    }

    // 1c. putFile: 401 (with clock-skew retrySkew and without) racing with late async onProgress
    //     error must NOT trigger a second PUT retry, must preserve the callback error (never masked
    //     by UNAUTHORIZED), and must leave zero leaked active sockets.
    for (const mode of ["401-skew", "401"]) {
      const cbErr = new Error(`user aborted during ${mode}`);
      let resolveRespEnded;
      const respEnded = new Promise((r) => {
        resolveRespEnded = r;
      });
      putStatusMode = mode;
      onPutResponseEnded = () => resolveRespEnded();
      putRequests = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          client.putFile(Buffer.from("abcdefgh", "utf8"), `/tmp/up-${mode}.bin`, {
            segmentSize: 4,
            timeoutMs: 2000,
            onProgress: async () => {
              await respEnded;
              await new Promise((r) => setTimeout(r, 15));
              throw cbErr;
            },
          }),
        (err) => err === cbErr,
      );
      putStatusMode = "200";
      onPutResponseEnded = null;
      assert.ok(Date.now() - t0 < 500, `${mode} race with onProgress must fail promptly`);
      assert.equal(putRequests, 1, `${mode} race with onProgress must not trigger a 2nd PUT retry`);
      assert.equal(
        activeAgentSockets(),
        0,
        `httpAgent.sockets must have no leaked active sockets after ${mode} race`,
      );
    }

    // 2. getFile (413 -> ranged 206): onProgress error containing "aborted" keyword must NOT be
    //    rewritten to CHECKSUM_MISMATCH and must NOT retry.
    for (const cbErr of [
      new Error("user aborted download"),
      new OpsletError(ErrorCode.INTERNAL_ERROR, "user stop http download"),
    ]) {
      rangeRequests = 0;
      const dst = path.join(tmpDir, `http-cb-${Math.random().toString(16).slice(2)}.bin`);
      const t0 = Date.now();
      await assert.rejects(
        () =>
          client.getFile("/tmp/r.bin", dst, {
            timeoutMs: 2000,
            onProgress: () => {
              throw cbErr;
            },
          }),
        (err) => err === cbErr,
      );
      assert.ok(Date.now() - t0 < 500);
      assert.equal(rangeRequests, 1);
      assert.deepEqual(
        (await fsp.readdir(tmpDir)).filter((n) => n.endsWith(".tmp")),
        [],
      );
    }

    // 3. getFile (413 -> ranged 206): local disk write error (ENOTDIR) and commit() error (EISDIR)
    //    fail immediately with exact OS error and 0 retries.
    {
      const blocker = path.join(tmpDir, "http-not-a-dir");
      await fsp.writeFile(blocker, "x");
      rangeRequests = 0;
      const t0 = Date.now();
      await assert.rejects(
        () => client.getFile("/tmp/r.bin", path.join(blocker, "child.bin"), { timeoutMs: 2000 }),
        (err) =>
          err instanceof Error &&
          !(err instanceof OpsletError) &&
          (err.code === "ENOTDIR" || err.code === "EEXIST"),
      );
      assert.ok(Date.now() - t0 < 500);
      assert.equal(rangeRequests, 1);
    }
    {
      const existingDir = path.join(tmpDir, "http-existing-dir");
      await fsp.mkdir(existingDir);
      rangeRequests = 0;
      const t0 = Date.now();
      await assert.rejects(
        () => client.getFile("/tmp/r.bin", existingDir, { timeoutMs: 2000 }),
        (err) =>
          err instanceof Error &&
          !(err instanceof OpsletError) &&
          (err.code === "EISDIR" || err.code === "EPERM" || err.code === "EACCES"),
      );
      assert.ok(Date.now() - t0 < 500);
      assert.equal(rangeRequests, 1);
      assert.deepEqual(
        (await fsp.readdir(tmpDir)).filter((n) => n.endsWith(".tmp")),
        [],
      );
    }

    // 4. Genuine transient socket reset during ranged HTTP GET still retries and succeeds.
    {
      dropFirstRangeSocket = true;
      rangeRequests = 0;
      const okDst = path.join(tmpDir, "http-recover.bin");
      const res = await client.getFile("/tmp/r.bin", okDst, { timeoutMs: 2000 });
      dropFirstRangeSocket = false;
      assert.equal(res.size, 8);
      assert.equal(rangeRequests, 2);
      assert.equal(await fsp.readFile(okDst, "utf8"), "abcdefgh");
    }
  } finally {
    for (const s of openSockets) s.destroy();
    await client.close();
    await new Promise((r) => srv.close(r));
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }
});

test("xfer validates file.put.init/file.get.init params, stream_id conflicts, and frame/event state machine", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-xfer-proto-js-"));
  try {
    // 1. Direct constructor validation rejects NaN/Infinity/negative/non-integer params.
    for (const badSeg of [0, -65536, NaN, Infinity, 65536.5]) {
      assert.throws(
        () => new SlidingWindowSender(1, "x-1", 65536, 4, 1000, { segmentSize: badSeg }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.throws(
        () =>
          StreamFileReceiver.fromWriter(AtomicFileWriter.deferred(path.join(tmpDir, "c.bin")), {
            streamId: 1,
            xferId: "x-1",
            segmentSize: badSeg,
          }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }
    for (const badOff of [-1, NaN, Infinity, 1.5]) {
      assert.throws(
        () => new SlidingWindowSender(1, "x-1", 65536, 4, 1000, { startOffset: badOff }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.throws(
        () =>
          StreamFileReceiver.fromWriter(AtomicFileWriter.deferred(path.join(tmpDir, "c.bin")), {
            streamId: 1,
            xferId: "x-1",
            startOffset: badOff,
          }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }
    for (const badAck of [0, -2, NaN, Infinity, 1.5]) {
      assert.throws(
        () =>
          StreamFileReceiver.fromWriter(AtomicFileWriter.deferred(path.join(tmpDir, "c.bin")), {
            streamId: 1,
            xferId: "x-1",
            ackInterval: badAck,
          }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }

    // 2. putFileViaStream: non-seekable offset > 0, offset > totalSize, negative/non-int offset,
    //    unaligned offset, invalid segment_size, invalid stream_id, and duplicate stream_id.
    {
      const mux = new StreamMux();
      let initCalls = 0;
      await assert.rejects(
        () =>
          putFileViaStream(
            Readable.from([Buffer.from("stream-data")]),
            "/tmp/nonseek.bin",
            { overwrite: true, chunkSize: 4096, ackTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                initCalls += 1;
                const reply = { xfer_id: "x-ns", stream_id: 10, offset: 65536, segment_size: 65536 };
                opts?.onReply?.(reply);
                return reply;
              },
              sendFrame: async () => {},
              sendEvent: async () => {},
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(initCalls, 1);
      assert.equal(mux.streamSenders.size, 0);
    }

    for (const badReply of [
      { xfer_id: "x-1", stream_id: 11, offset: 70001, segment_size: 65536 }, // > totalSize (70000)
      { xfer_id: "x-1", stream_id: 11, offset: -1, segment_size: 65536 }, // negative
      { xfer_id: "x-1", stream_id: 11, offset: 1.5, segment_size: 65536 }, // float
      { xfer_id: "x-1", stream_id: 11, offset: "0", segment_size: 65536 }, // non-number
      { xfer_id: "x-1", stream_id: 11, offset: 100, segment_size: 65536 }, // unaligned (< totalSize)
      { xfer_id: "x-1", stream_id: 11, offset: 0, segment_size: 0 }, // invalid segment_size
      { xfer_id: "x-1", stream_id: 11, offset: 0, segment_size: NaN }, // NaN segment_size
      { xfer_id: "x-1", stream_id: 11, offset: 0, segment_size: 65536.5 }, // float segment_size
      { xfer_id: "x-1", stream_id: 0, offset: 0, segment_size: 65536 }, // stream_id 0
      { xfer_id: "x-1", stream_id: -5, offset: 0, segment_size: 65536 }, // stream_id < 0
      { xfer_id: "x-1", stream_id: 0x100000000, offset: 0, segment_size: 65536 }, // stream_id > u32
      { xfer_id: "x-1", stream_id: 1.5, offset: 0, segment_size: 65536 }, // non-int stream_id
      { xfer_id: "x-1", stream_id: "11", offset: 0, segment_size: 65536 }, // string stream_id
    ]) {
      const mux = new StreamMux();
      let initCalls = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          putFileViaStream(
            Buffer.alloc(70000, 0x61),
            "/tmp/bad-put.bin",
            { overwrite: true, chunkSize: 4096, resumeId: "r-existing", ackTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                initCalls += 1;
                opts?.onReply?.(badReply);
                return badReply;
              },
              sendFrame: async () => {},
              sendEvent: async () => {},
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(initCalls, 1);
      assert.ok(Date.now() - t0 < 500);
      assert.equal(mux.streamSenders.size, 0);
    }

    // 3. Duplicate stream_id conflict in both putFileViaStream and getFileViaStream preserves existing consumer.
    {
      const mux = new StreamMux();
      const existing = new SlidingWindowSender(77, "x-active", 65536, 4, 1000);
      mux.registerSender(77, existing);
      let putInitCalls = 0;
      await assert.rejects(
        () =>
          putFileViaStream(
            Buffer.from("hello"),
            "/tmp/dup-put.bin",
            { overwrite: true, chunkSize: 4096, resumeId: "r-dup", ackTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                putInitCalls += 1;
                const reply = { xfer_id: "x-dup-put", stream_id: 77, offset: 0, segment_size: 65536 };
                opts?.onReply?.(reply);
                return reply;
              },
              sendFrame: async () => {},
              sendEvent: async () => {},
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.CONFLICT,
      );
      assert.equal(putInitCalls, 1);
      assert.equal(mux.streamSenders.get(77), existing);

      let getInitCalls = 0;
      await assert.rejects(
        () =>
          getFileViaStream(
            "/tmp/dup-get.bin",
            path.join(tmpDir, "dup-get.bin"),
            { chunkSize: 4096, idleTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                getInitCalls += 1;
                const reply = { xfer_id: "x-dup-get", stream_id: 77, offset: 0, size: 5, segment_size: 65536 };
                opts?.onReply?.(reply);
                return reply;
              },
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.CONFLICT,
      );
      assert.equal(getInitCalls, 1);
      assert.equal(mux.streamSenders.get(77), existing);
      assert.equal(mux.streamReceivers.size, 0);
      mux.unregisterSender(77, existing);
    }

    // 4. Resume segment_size change is rejected with CONFLICT on both upload and download.
    {
      const mux = new StreamMux();
      let putAttempts = 0;
      await assert.rejects(
        () =>
          putFileViaStream(
            Buffer.alloc(131072, 0x42),
            "/tmp/seg-change-put.bin",
            { overwrite: true, chunkSize: 65536, segmentSize: 65536, ackTimeoutMs: 200 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                putAttempts += 1;
                const reply =
                  putAttempts === 1
                    ? { xfer_id: "x-sc-1", stream_id: 101, resume_id: "r-sc-1", offset: 0, segment_size: 65536 }
                    : { xfer_id: "x-sc-2", stream_id: 102, resume_id: "r-sc-1", offset: 65536, segment_size: 131072 };
                opts?.onReply?.(reply);
                return reply;
              },
              sendFrame: async () => {},
              sendEvent: async (_op, ev) => {
                if (putAttempts === 1 && ev.seg_idx === 0) {
                  const snd = mux.streamSenders.get(101);
                  snd?.onSegAck({ seg_idx: 0, confirmed_offset: 65536 });
                  snd?.onDisconnect("simulated drop after seg 0");
                }
              },
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.CONFLICT,
      );
      assert.equal(putAttempts, 2);
    }
    {
      const mux = new StreamMux();
      let getAttempts = 0;
      const seg0 = Buffer.alloc(65536, 0x43);
      const seg0Sha = crypto.createHash("sha256").update(seg0).digest("hex");
      await assert.rejects(
        () =>
          getFileViaStream(
            "/tmp/seg-change-get.bin",
            path.join(tmpDir, "seg-change-get.bin"),
            { chunkSize: 65536, segmentSize: 65536, idleTimeoutMs: 200 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                getAttempts += 1;
                const reply =
                  getAttempts === 1
                    ? { xfer_id: "x-gsc-1", stream_id: 111, offset: 0, size: 131072, segment_size: 65536 }
                    : { xfer_id: "x-gsc-2", stream_id: 112, offset: 65536, size: 131072, segment_size: 131072 };
                opts?.onReply?.(reply);
                if (getAttempts === 1) {
                  queueMicrotask(async () => {
                    await mux.dispatchFrame({
                      kind: StreamKind.FILE_CHUNK,
                      streamId: 111,
                      seq: 0,
                      flags: 0,
                      payload: seg0,
                    });
                    await mux.dispatchEvent(
                      makeEventEnvelope("file.seg.hash", {
                        stream_id: 111,
                        xfer_id: "x-gsc-1",
                        seg_idx: 0,
                        offset: 0,
                        len: 65536,
                        sha256: seg0Sha,
                        eof: false,
                      }),
                    );
                    mux.streamReceivers.get(111)?.onDisconnect("simulated drop after seg 0");
                  });
                }
                return reply;
              },
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.CONFLICT,
      );
      assert.equal(getAttempts, 2);
    }

    // 5. getFileViaStream rejects invalid stream_id and invalid ack_interval without retrying.
    for (const badGetReply of [
      { xfer_id: "x-g1", stream_id: 0, offset: 0, size: 10 },
      { xfer_id: "x-g1", stream_id: 0x100000000, offset: 0, size: 10 },
      { xfer_id: "x-g1", stream_id: 120, offset: 0, size: 10, ack_interval: 0 },
      { xfer_id: "x-g1", stream_id: 120, offset: 0, size: 10, ack_interval: NaN },
      { xfer_id: "x-g1", stream_id: 120, offset: 0, size: 10, ack_interval: 1.5 },
      { xfer_id: "x-g1", stream_id: 120, offset: 0, size: 10, segment_size: -1 },
    ]) {
      const mux = new StreamMux();
      let calls = 0;
      await assert.rejects(
        () =>
          getFileViaStream(
            "/tmp/bad-get.bin",
            path.join(tmpDir, `bad-get-${Math.random().toString(16).slice(2)}.bin`),
            { chunkSize: 4096, idleTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                calls += 1;
                opts?.onReply?.(badGetReply);
                return badGetReply;
              },
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(calls, 1);
    }

    // 6. StreamFileReceiver rejects trailing frame after EOF and non-FILE_CHUNK frames.
    {
      const acks = [];
      const writer = AtomicFileWriter.deferred(path.join(tmpDir, "after-eof.bin"));
      const rcv = StreamFileReceiver.fromWriter(writer, {
        streamId: 201,
        xferId: "x-eof",
        idleTimeoutMs: 5000,
        sendAck: async (f) => {
          acks.push(f);
        },
      });
      await rcv.onChunk({
        kind: StreamKind.FILE_CHUNK,
        streamId: 201,
        seq: 0,
        flags: FLAG_EOF,
        payload: Buffer.from("abc"),
      });
      assert.equal(writer.bytesWritten, 3);
      await rcv.onChunk({
        kind: StreamKind.FILE_CHUNK,
        streamId: 201,
        seq: 1,
        flags: 0,
        payload: Buffer.from("extra"),
      });
      await assert.rejects(
        () => rcv.wait(),
        (err) =>
          err instanceof OpsletError &&
          err.code === ErrorCode.BAD_REQUEST &&
          /after eof/i.test(err.message),
      );
      assert.equal(writer.bytesWritten, 3);
      assert.ok(acks.some((f) => (f.flags & FLAG_ERR) !== 0 && f.seq === 1));
    }
    {
      const writer = AtomicFileWriter.deferred(path.join(tmpDir, "wrong-kind.bin"));
      const rcv = StreamFileReceiver.fromWriter(writer, {
        streamId: 202,
        xferId: "x-kind",
        idleTimeoutMs: 5000,
      });
      await rcv.onChunk({
        kind: StreamKind.STDOUT,
        streamId: 202,
        seq: 0,
        flags: FLAG_EOF,
        payload: Buffer.from("not-a-file-chunk"),
      });
      await assert.rejects(
        () => rcv.wait(),
        (err) =>
          err instanceof OpsletError &&
          err.code === ErrorCode.BAD_REQUEST &&
          /frame kind/i.test(err.message),
      );
      assert.equal(writer.bytesWritten, 0);
    }

    // 7. StreamFileReceiver fails immediately on malformed file.seg.hash instead of idling.
    for (const badSegHash of [
      { seg_idx: 0, offset: 0, len: 3, sha256: "short", eof: true },
      { seg_idx: 0, offset: 0, len: 3, sha256: "g".repeat(64), eof: true },
      { seg_idx: -1, offset: 0, len: 3, sha256: "a".repeat(64), eof: true },
      { seg_idx: 0, offset: -1, len: 3, sha256: "a".repeat(64), eof: true },
      { seg_idx: 0, offset: 0, len: -1, sha256: "a".repeat(64), eof: true },
      { seg_idx: 0, offset: 1.5, len: 3, sha256: "a".repeat(64), eof: true },
      { seg_idx: 0, offset: 0, len: 3, sha256: "a".repeat(64), eof: "yes" },
    ]) {
      const rcv = StreamFileReceiver.fromWriter(
        AtomicFileWriter.deferred(path.join(tmpDir, `bad-hash-${Math.random().toString(16).slice(2)}.bin`)),
        { streamId: 203, xferId: "x-hash", idleTimeoutMs: 5000 },
      );
      const t0 = Date.now();
      rcv.onSegHash(badSegHash);
      await assert.rejects(
        () => rcv.wait(),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.ok(Date.now() - t0 < 500);
    }

    // 8. SlidingWindowSender requires valid non-negative integer file.done.size and does not retry malformed values.
    for (const badDone of [
      { xfer_id: "x-done", stream_id: 210 }, // missing size
      { xfer_id: "x-done", stream_id: 210, size: null },
      { xfer_id: "x-done", stream_id: 210, size: "5" },
      { xfer_id: "x-done", stream_id: 210, size: true },
      { xfer_id: "x-done", stream_id: 210, size: -1 },
      { xfer_id: "x-done", stream_id: 210, size: 5.5 },
      { xfer_id: "x-done", stream_id: 210, size: NaN },
    ]) {
      const mux = new StreamMux();
      let putCalls = 0;
      const t0 = Date.now();
      await assert.rejects(
        () =>
          putFileViaStream(
            Buffer.from("hello"),
            "/tmp/bad-done.bin",
            { overwrite: true, chunkSize: 4096, resumeId: "r-done", ackTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                putCalls += 1;
                const reply = { xfer_id: "x-done", stream_id: 210, resume_id: "r-done", offset: 0, segment_size: 65536 };
                opts?.onReply?.(reply);
                return reply;
              },
              sendFrame: async () => {},
              sendEvent: async () => {
                queueMicrotask(() => {
                  mux.streamSenders.get(210)?.onDone(badDone);
                });
              },
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(putCalls, 1);
      assert.ok(Date.now() - t0 < 500);
    }

    // 9. Valid mismatched file.done.size still throws CHECKSUM_MISMATCH, and duplicate already-verified
    //    file.seg.hash is cleanly ignored (QoS 1 redelivery) without failing completion.
    {
      const sndMismatch = new SlidingWindowSender(211, "x-mm", 65536, 4, 1000);
      sndMismatch.onDone({ xfer_id: "x-mm", stream_id: 211, size: 999 });
      await assert.rejects(
        () => sndMismatch.send(Buffer.from("hello"), async () => {}),
        (err) => err instanceof OpsletError && err.code === ErrorCode.CHECKSUM_MISMATCH,
      );

      const sndDirectNs = new SlidingWindowSender(212, "x-dns", 65536, 4, 1000, { startOffset: 65536 });
      await assert.rejects(
        () => sndDirectNs.send(Readable.from([Buffer.from("abc")]), async () => {}),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );

      const sndDirectOob = new SlidingWindowSender(213, "x-doob", 65536, 4, 1000, { startOffset: 65536 });
      await assert.rejects(
        () => sndDirectOob.send(Buffer.from("abc"), async () => {}),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );

      const seg0Data = Buffer.alloc(65536, 0x55);
      const seg1Data = Buffer.from("tail");
      const seg0Hash = crypto.createHash("sha256").update(seg0Data).digest("hex");
      const seg1Hash = crypto.createHash("sha256").update(seg1Data).digest("hex");
      const dupDst = path.join(tmpDir, "dup-seghash-ok.bin");
      const rcvDupHash = StreamFileReceiver.fromWriter(AtomicFileWriter.deferred(dupDst), {
        streamId: 214,
        xferId: "x-duph",
        expectedSize: seg0Data.length + seg1Data.length,
        segmentSize: 65536,
        idleTimeoutMs: 2000,
      });
      await rcvDupHash.onChunk({
        kind: StreamKind.FILE_CHUNK,
        streamId: 214,
        seq: 0,
        flags: 0,
        payload: seg0Data,
      });
      rcvDupHash.onSegHash({
        seg_idx: 0,
        offset: 0,
        len: seg0Data.length,
        sha256: seg0Hash,
        eof: false,
      });
      // Redelivered valid file.seg.hash for already-verified seg 0 must be ignored cleanly.
      rcvDupHash.onSegHash({
        seg_idx: 0,
        offset: 0,
        len: seg0Data.length,
        sha256: seg0Hash,
        eof: false,
      });
      await rcvDupHash.onChunk({
        kind: StreamKind.FILE_CHUNK,
        streamId: 214,
        seq: 1,
        flags: FLAG_EOF,
        payload: seg1Data,
      });
      rcvDupHash.onSegHash({
        seg_idx: 1,
        offset: seg0Data.length,
        len: seg1Data.length,
        sha256: seg1Hash,
        eof: true,
      });
      rcvDupHash.onDone({
        stream_id: 214,
        xfer_id: "x-duph",
        size: seg0Data.length + seg1Data.length,
      });
      const dupRes = await rcvDupHash.wait();
      assert.equal(dupRes.size, seg0Data.length + seg1Data.length);
    }

    // 10. Optional integer fields in file.put.init / file.get.init reject explicit null,
    //     while omitting them falls back to defaults; file.seg.hash rejects eof: null and defaults when omitted.
    for (const badNullPut of [
      { xfer_id: "x-np", stream_id: 220, offset: null },
      { xfer_id: "x-np", stream_id: 220, segment_size: null },
      { xfer_id: "x-np", stream_id: 220, chunk_size: null },
      { xfer_id: "x-np", stream_id: 220, window: null },
    ]) {
      const mux = new StreamMux();
      let calls = 0;
      await assert.rejects(
        () =>
          putFileViaStream(
            Buffer.from("hello"),
            "/tmp/null-put.bin",
            { overwrite: true, chunkSize: 4096, resumeId: "r-np", ackTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                calls += 1;
                opts?.onReply?.(badNullPut);
                return badNullPut;
              },
              sendFrame: async () => {},
              sendEvent: async () => {},
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(calls, 1);
    }
    for (const badNullGet of [
      { xfer_id: "x-ng", stream_id: 221, offset: null },
      { xfer_id: "x-ng", stream_id: 221, segment_size: null },
      { xfer_id: "x-ng", stream_id: 221, ack_interval: null },
      { xfer_id: "x-ng", stream_id: 221, size: null },
      { xfer_id: "x-ng", stream_id: 221, mtime_ms: null },
    ]) {
      const mux = new StreamMux();
      let calls = 0;
      await assert.rejects(
        () =>
          getFileViaStream(
            "/tmp/null-get.bin",
            path.join(tmpDir, `null-get-${Math.random().toString(16).slice(2)}.bin`),
            { chunkSize: 4096, idleTimeoutMs: 1000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                calls += 1;
                opts?.onReply?.(badNullGet);
                return badNullGet;
              },
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(calls, 1);
    }
    {
      // Omitted optional fields in file.put.init fall back to defaults and succeed.
      const mux = new StreamMux();
      const res = await putFileViaStream(
        Buffer.from("hello"),
        "/tmp/omit-put.bin",
        { overwrite: true, chunkSize: 4096, ackTimeoutMs: 1000 },
        {
          mux,
          rpc: async (_op, _data, opts) => {
            const reply = { xfer_id: "x-op", stream_id: 222 };
            opts?.onReply?.(reply);
            return reply;
          },
          sendFrame: async () => {},
          sendEvent: async () => {
            queueMicrotask(() => {
              mux.streamSenders.get(222)?.onDone({ xfer_id: "x-op", stream_id: 222, size: 5 });
            });
          },
          sendFileAbort: async () => {},
        },
      );
      assert.equal(res.size, 5);

      // Omitted optional fields in file.get.init and omitted eof in file.seg.hash fall back to defaults.
      const muxG = new StreamMux();
      const seg0 = Buffer.alloc(65536, 0x31);
      const seg1 = Buffer.from("end");
      const seg0Sha = crypto.createHash("sha256").update(seg0).digest("hex");
      const seg1Sha = crypto.createHash("sha256").update(seg1).digest("hex");
      const omitDst = path.join(tmpDir, "omit-get.bin");
      const getRes = await getFileViaStream(
        "/tmp/omit-get.bin",
        omitDst,
        { chunkSize: 65536, segmentSize: 65536, idleTimeoutMs: 2000 },
        {
          mux: muxG,
          rpc: async (_op, _data, opts) => {
            const reply = { xfer_id: "x-og", stream_id: 223 };
            opts?.onReply?.(reply);
            queueMicrotask(async () => {
              await muxG.dispatchFrame({
                kind: StreamKind.FILE_CHUNK,
                streamId: 223,
                seq: 0,
                flags: 0,
                payload: seg0,
              });
              await muxG.dispatchEvent(
                makeEventEnvelope("file.seg.hash", {
                  stream_id: 223,
                  xfer_id: "x-og",
                  seg_idx: 0,
                  offset: 0,
                  len: seg0.length,
                  sha256: seg0Sha,
                }),
              );
              await muxG.dispatchFrame({
                kind: StreamKind.FILE_CHUNK,
                streamId: 223,
                seq: 1,
                flags: FLAG_EOF,
                payload: seg1,
              });
              await muxG.dispatchEvent(
                makeEventEnvelope("file.seg.hash", {
                  stream_id: 223,
                  xfer_id: "x-og",
                  seg_idx: 1,
                  offset: seg0.length,
                  len: seg1.length,
                  sha256: seg1Sha,
                  eof: true,
                }),
              );
              await muxG.dispatchEvent(
                makeEventEnvelope("file.done", {
                  stream_id: 223,
                  xfer_id: "x-og",
                  size: seg0.length + seg1.length,
                }),
              );
            });
            return reply;
          },
          sendFileAbort: async () => {},
        },
      );
      assert.equal(getRes.size, seg0.length + seg1.length);

      // Explicit eof: null in file.seg.hash fails immediately with BAD_REQUEST.
      const rcvNullEof = StreamFileReceiver.fromWriter(
        AtomicFileWriter.deferred(path.join(tmpDir, "null-eof-hash.bin")),
        { streamId: 224, xferId: "x-neh", idleTimeoutMs: 5000 },
      );
      const t0 = Date.now();
      rcvNullEof.onSegHash({ seg_idx: 0, offset: 0, len: 3, sha256: "a".repeat(64), eof: null });
      await assert.rejects(
        () => rcvNullEof.wait(),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.ok(Date.now() - t0 < 500);
    }

    // 11. Positive boundaries: empty file (totalSize === 0) and offset === totalSize (non-multiple of segment_size).
    for (const [srcBuf, startOff, sid] of [
      [Buffer.alloc(0), 0, 225],
      [Buffer.alloc(70000, 0x62), 70000, 226],
    ]) {
      const mux = new StreamMux();
      const frames = [];
      const events = [];
      const res = await putFileViaStream(
        srcBuf,
        `/tmp/pos-boundary-${sid}.bin`,
        { overwrite: true, chunkSize: 4096, segmentSize: 65536, resumeId: `r-pb-${sid}`, ackTimeoutMs: 1000 },
        {
          mux,
          rpc: async (_op, _data, opts) => {
            const reply = { xfer_id: `x-pb-${sid}`, stream_id: sid, resume_id: `r-pb-${sid}`, offset: startOff, segment_size: 65536 };
            opts?.onReply?.(reply);
            return reply;
          },
          sendFrame: async (f) => {
            frames.push(f);
          },
          sendEvent: async (op, ev) => {
            events.push({ op, ev });
            queueMicrotask(() => {
              mux.streamSenders.get(sid)?.onDone({ xfer_id: `x-pb-${sid}`, stream_id: sid, size: srcBuf.length });
            });
          },
          sendFileAbort: async () => {},
        },
      );
      assert.equal(res.size, srcBuf.length);
      assert.equal(frames.length, 1);
      assert.equal(frames[0].payload.byteLength, 0);
      assert.ok((frames[0].flags & FLAG_EOF) !== 0);
      assert.equal(events.length, 1);
      assert.equal(events[0].ev.offset, startOff);
      assert.equal(events[0].ev.len, 0);
      assert.equal(events[0].ev.eof, true);
    }

    // 12. file.seg.hash bounds checks: len > segment_size, offset > expected_size, offset + len > expected_size.
    for (const oobHash of [
      { seg_idx: 0, offset: 0, len: 65537, sha256: "a".repeat(64), eof: false },
      { seg_idx: 1, offset: 70001, len: 0, sha256: "a".repeat(64), eof: true },
      { seg_idx: 1, offset: 65536, len: 4465, sha256: "a".repeat(64), eof: true },
    ]) {
      const rcvOob = StreamFileReceiver.fromWriter(
        AtomicFileWriter.deferred(path.join(tmpDir, `oob-hash-${Math.random().toString(16).slice(2)}.bin`)),
        { streamId: 227, xferId: "x-oob", expectedSize: 70000, segmentSize: 65536, idleTimeoutMs: 5000 },
      );
      const t0 = Date.now();
      rcvOob.onSegHash(oobHash);
      await assert.rejects(
        () => rcvOob.wait(),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.ok(Date.now() - t0 < 500);
    }

    // 13. getFileViaStream does 0 retries on trailing frame after EOF, non-FILE_CHUNK frame (with FLAG_ERR ACK),
    //     and malformed file.seg.hash.
    for (const scenario of ["after-eof", "non-file-chunk", "malformed-seg-hash"]) {
      const mux = new StreamMux();
      const acks = [];
      let initCalls = 0;
      const sid = 230;
      const dst = path.join(tmpDir, `get-noretry-${scenario}.bin`);
      await assert.rejects(
        () =>
          getFileViaStream(
            `/tmp/${scenario}.bin`,
            dst,
            { chunkSize: 4096, segmentSize: 65536, idleTimeoutMs: 2000 },
            {
              mux,
              rpc: async (_op, _data, opts) => {
                initCalls += 1;
                const reply = { xfer_id: `x-nr-${scenario}`, stream_id: sid, offset: 0, size: 10, segment_size: 65536 };
                opts?.onReply?.(reply);
                queueMicrotask(async () => {
                  if (scenario === "after-eof") {
                    await mux.dispatchFrame({
                      kind: StreamKind.FILE_CHUNK,
                      streamId: sid,
                      seq: 0,
                      flags: FLAG_EOF,
                      payload: Buffer.from("0123456789"),
                    });
                    await mux.dispatchFrame({
                      kind: StreamKind.FILE_CHUNK,
                      streamId: sid,
                      seq: 1,
                      flags: 0,
                      payload: Buffer.from("x"),
                    });
                  } else if (scenario === "non-file-chunk") {
                    await mux.dispatchFrame({
                      kind: StreamKind.STDOUT,
                      streamId: sid,
                      seq: 0,
                      flags: 0,
                      payload: Buffer.from("bad"),
                    });
                  } else {
                    await mux.dispatchEvent(
                      makeEventEnvelope("file.seg.hash", {
                        stream_id: sid,
                        xfer_id: `x-nr-${scenario}`,
                        seg_idx: 0,
                        offset: 0,
                        len: 65537,
                        sha256: "a".repeat(64),
                        eof: true,
                      }),
                    );
                  }
                });
                return reply;
              },
              sendAck: async (f) => {
                acks.push(f);
              },
              sendFileAbort: async () => {},
            },
          ),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      assert.equal(initCalls, 1, `${scenario} must not retry`);
      if (scenario === "after-eof") {
        assert.ok(acks.some((f) => (f.flags & FLAG_ERR) !== 0 && f.seq === 1));
      } else if (scenario === "non-file-chunk") {
        assert.ok(acks.some((f) => (f.flags & FLAG_ERR) !== 0 && f.seq === 0));
      }
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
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

test("direct HTTP URL fragment stripping, upload param/init validation, and taskId path-traversal checks", async () => {
  // 1. buildHttpBase and buildWsUrl strip #fragment while keeping expected path/query semantics.
  assert.equal(
    buildHttpBase("http://127.0.0.1:8080/prefix?a=1#frag"),
    "http://127.0.0.1:8080/prefix",
  );
  assert.equal(
    buildHttpBase("ws://127.0.0.1:8080/prefix/v1/ws?x=2#section"),
    "http://127.0.0.1:8080/prefix",
  );
  assert.equal(
    buildHttpBase("https://127.0.0.1:8443/#frag"),
    "https://127.0.0.1:8443",
  );
  assert.equal(
    buildWsUrl("http://127.0.0.1:8080/prefix?k=v#frag"),
    "ws://127.0.0.1:8080/prefix/v1/ws?k=v",
  );
  assert.equal(
    buildWsUrl("wss://127.0.0.1:8443/v1/ws#frag"),
    "wss://127.0.0.1:8443/v1/ws",
  );

  let nextInitResponse = {
    upload_id: "0123456789abcdef0123456789abcdef",
    resume_id: "0123456789abcdef0123456789abcdef",
    offset: 0,
    segment_size: 4,
  };
  let nextSpawnTaskId = "t-1";
  let initCalls = 0;
  let followUpUploadCalls = 0;
  let logCalls = 0;
  const seenPaths = [];

  const srv = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    const reqPath = reqUrl.pathname;
    const rawQuery = reqUrl.search ? reqUrl.search.slice(1) : "";
    const reqNonce = String(req.headers["x-opslet-nonce"] || "");
    seenPaths.push(`${req.method} ${reqPath}`);
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const reqBody = Buffer.concat(chunks);
      const sendSigned = (status, bodyBuf, extraHeaders = {}) => {
        const hdrs = sec.buildHttpRespHeaders(
          {
            method: req.method || "GET",
            path: reqPath,
            rawQuery,
            nodeId: "",
            reqNonce,
            reqContentSha256: sec.sha256Hex(reqBody),
            reqTs: sec.wallMs(),
            sk: TOKEN,
          },
          status,
          sec.sha256Hex(bodyBuf),
        );
        res.writeHead(status, {
          "Content-Length": String(bodyBuf.length),
          ...hdrs,
          ...extraHeaders,
        });
        res.end(bodyBuf);
      };

      if (req.method === "POST" && reqPath === "/v1/file/upload/init") {
        initCalls += 1;
        sendSigned(200, Buffer.from(JSON.stringify(nextInitResponse), "utf8"), {
          "Content-Type": "application/json",
        });
        return;
      }
      if (req.method === "PUT" && reqPath.startsWith("/v1/file/upload/")) {
        followUpUploadCalls += 1;
        const off = Number(reqUrl.searchParams.get("offset") || "0");
        sendSigned(200, Buffer.from(JSON.stringify({ offset: off + reqBody.length }), "utf8"), {
          "Content-Type": "application/json",
        });
        return;
      }
      if (req.method === "POST" && reqPath.startsWith("/v1/file/upload/") && reqPath.endsWith("/commit")) {
        followUpUploadCalls += 1;
        const parsed = JSON.parse(reqBody.toString("utf8"));
        sendSigned(200, Buffer.from(JSON.stringify({ size: parsed.size }), "utf8"), {
          "Content-Type": "application/json",
        });
        return;
      }
      if (req.method === "DELETE" && reqPath.startsWith("/v1/file/upload/")) {
        followUpUploadCalls += 1;
        sendSigned(200, Buffer.from("{}", "utf8"), { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "GET" && reqPath.startsWith("/v1/tasks/") && reqPath.endsWith("/log")) {
        logCalls += 1;
        const body = serializeEnvelope(
          makeRespOkEnvelope("log-1", "exec.log", {
            data: "ok\n",
            next_offset: 3,
            finished: true,
          }),
        );
        sendSigned(200, Buffer.from(body, "utf8"), { "Content-Type": "application/json" });
        return;
      }
      if (req.method === "POST" && reqPath === "/v1/rpc") {
        const env = parseEnvelope(reqBody.toString("utf8"));
        if (env.op === "exec.run") {
          const body = serializeEnvelope(
            makeRespOkEnvelope(env.id, env.op, { task_id: nextSpawnTaskId, stream_id: 1 }),
          );
          sendSigned(200, Buffer.from(body, "utf8"), { "Content-Type": "application/json" });
          return;
        }
      }
      sendSigned(404, Buffer.from("{}", "utf8"));
    });
  });

  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  // Base URL intentionally includes #fragment to verify HTTP routes still resolve properly.
  const client = new DirectClient(`http://127.0.0.1:${port}/#frag-must-be-stripped`, TOKEN, {
    transport: "http",
    timeoutMs: 3000,
  });

  try {
    // 2. Caller invalid segmentSize fails fast before sending /v1/file/upload/init.
    for (const badSeg of [0, -1, -65536, NaN, Infinity, -Infinity, 1.5, "16", true]) {
      await assert.rejects(
        () => client.putFile(Buffer.from("hello"), "/tmp/a.bin", { segmentSize: badSeg }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      await assert.rejects(
        () => client.putFile(Readable.from([Buffer.from("hello")]), "/tmp/a.bin", { segmentSize: badSeg }),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }
    assert.equal(initCalls, 0);

    // 3. Server invalid segment_size in /v1/file/upload/init is rejected without PUT/DELETE/commit.
    for (const badSrvSeg of [0, -1, -4096, 1.5, "16", true, null]) {
      nextInitResponse = {
        upload_id: "up-valid-1",
        resume_id: "up-valid-1",
        offset: 0,
        segment_size: badSrvSeg,
      };
      await assert.rejects(
        () => client.putFile(Readable.from([Buffer.from("hello")]), "/tmp/b.bin"),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }
    assert.equal(followUpUploadCalls, 0);

    // 4. Server invalid upload_id in /v1/file/upload/init is rejected without follow-up requests.
    for (const badUploadId of [
      undefined,
      "",
      ".",
      "..",
      "a/b",
      "a\\b",
      "a?x=1",
      "a#frag",
      "init",
      "a\nb",
      "x".repeat(64),
      123,
    ]) {
      nextInitResponse = {
        offset: 0,
        segment_size: 4,
        ...(badUploadId !== undefined ? { upload_id: badUploadId } : {}),
      };
      await assert.rejects(
        () => client.putFile(Buffer.from("hello"), "/tmp/c.bin"),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }
    assert.equal(followUpUploadCalls, 0);

    // 5. Server invalid initial offset is rejected without follow-up requests.
    for (const badOffset of [-1, 1.5, "0", true, null, 999]) {
      nextInitResponse = {
        upload_id: "up-valid-2",
        offset: badOffset,
        segment_size: 4,
      };
      await assert.rejects(
        () => client.putFile(Buffer.from("hello"), "/tmp/d.bin"),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }
    assert.equal(followUpUploadCalls, 0);

    // 6. Missing server segment_size falls back to requested valid segmentSize and succeeds.
    nextInitResponse = { upload_id: "0123456789abcdef0123456789abcdef", offset: 0 };
    const putRes = await client.putFile(Buffer.from("hello!"), "/tmp/ok.bin", { segmentSize: 4 });
    assert.equal(putRes.size, 6);
    assert.equal(putRes.resumeId, "0123456789abcdef0123456789abcdef");

    // 7. taskId path-traversal and malformed ID checks on execLog, fetchLog, and spawn(HTTP).
    for (const badTaskId of [
      "",
      ".",
      "..",
      "../rpc",
      "a/b",
      "a\\b",
      "a?x=1",
      "a#frag",
      "%2e%2e",
      "a\nb",
      "a b",
      "t".repeat(64),
    ]) {
      await assert.rejects(
        () => client.execLog(badTaskId),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
      await assert.rejects(
        () => client.httpTransport.fetchLog(badTaskId, 0, 1024),
        (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
      );
    }
    assert.equal(logCalls, 0);

    // Valid task IDs succeed and route to /v1/tasks/{taskId}/log despite #frag in base URL.
    for (const goodTaskId of ["t-1", "task_1", "task.1"]) {
      const logRes = await client.execLog(goodTaskId);
      assert.equal(logRes.data, "ok\n");
      assert.ok(seenPaths.includes(`GET /v1/tasks/${goodTaskId}/log`));
    }
    assert.equal(logCalls, 3);

    // Malicious server returning task_id=".." from exec.run in HTTP mode is rejected before polling.
    nextSpawnTaskId = "..";
    await assert.rejects(
      () => client.spawn("echo hi"),
      (err) => err instanceof OpsletError && err.code === ErrorCode.BAD_REQUEST,
    );
    assert.equal(logCalls, 3);
  } finally {
    await client.close();
    await new Promise((r) => srv.close(r));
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

test("DirectClient validates transport and defaults wsPingIntervalMs to 20000", async () => {
  for (const badTransport of ["https", "websocket", "", null, 123]) {
    assert.throws(
      () => new DirectClient("http://127.0.0.1:1", TOKEN, { transport: badTransport }),
      (err) =>
        err instanceof OpsletError &&
        err.code === ErrorCode.BAD_REQUEST &&
        err.op === "client.init",
    );
  }

  for (const goodTransport of [undefined, "auto", "http", "ws"]) {
    const c = new DirectClient("http://127.0.0.1:1", TOKEN, { transport: goodTransport });
    assert.equal(c.requestedTransport, goodTransport ?? "auto");
    assert.equal(c["wsPingIntervalMs"], 20000);
    await c.close();
  }

  const cDisabledZero = new DirectClient("http://127.0.0.1:1", TOKEN, { wsPingIntervalMs: 0 });
  const cDisabledNeg = new DirectClient("http://127.0.0.1:1", TOKEN, { wsPingIntervalMs: -500 });
  const cNonFinite = new DirectClient("http://127.0.0.1:1", TOKEN, { wsPingIntervalMs: Number.NaN });
  const cInf = new DirectClient("http://127.0.0.1:1", TOKEN, {
    wsPingIntervalMs: Number.POSITIVE_INFINITY,
  });
  const cCustom = new DirectClient("http://127.0.0.1:1", TOKEN, { wsPingIntervalMs: 5000 });
  try {
    assert.equal(cDisabledZero["wsPingIntervalMs"], 0);
    assert.equal(cDisabledNeg["wsPingIntervalMs"], 0);
    assert.equal(cNonFinite["wsPingIntervalMs"], 20000);
    assert.equal(cInf["wsPingIntervalMs"], 20000);
    assert.equal(cCustom["wsPingIntervalMs"], 5000);
  } finally {
    await Promise.all([
      cDisabledZero.close(),
      cDisabledNeg.close(),
      cNonFinite.close(),
      cInf.close(),
      cCustom.close(),
    ]);
  }
});

test("DirectClient.close() immediately aborts in-flight WS upgrade and binary auth handshake", async () => {
  // 1. Stalled TCP/HTTP upgrade server (accepts socket, never replies)
  const acceptedSockets = new Set();
  const stalledServer = net.createServer((socket) => {
    acceptedSockets.add(socket);
    socket.on("close", () => acceptedSockets.delete(socket));
  });
  await new Promise((r) => stalledServer.listen(0, "127.0.0.1", r));
  const stalledPort = stalledServer.address().port;

  // 2. WS server that completes HTTP upgrade, receives AUTH_INIT, but never sends AUTH_RESP
  const httpServer = http.createServer();
  const wss = new WebSocketServer({ server: httpServer, path: "/v1/ws" });
  const hsSockets = new Set();
  let onAuthInitSeen = null;
  wss.on("connection", (ws) => {
    hsSockets.add(ws);
    ws.on("close", () => hsSockets.delete(ws));
    ws.once("message", () => {
      if (onAuthInitSeen) {
        const fn = onAuthInitSeen;
        onAuthInitSeen = null;
        fn();
      }
    });
  });
  await new Promise((r) => httpServer.listen(0, "127.0.0.1", r));
  const hsPort = httpServer.address().port;

  try {
    for (const transport of ["ws", "auto"]) {
      // Phase A: close() during WS upgrade
      let onAccepted;
      const acceptedPromise = new Promise((r) => {
        onAccepted = r;
      });
      stalledServer.once("connection", onAccepted);

      const clientUpgrade = new DirectClient(`http://127.0.0.1:${stalledPort}`, TOKEN, {
        transport,
        timeoutMs: 10000,
      });
      const connectPromise = clientUpgrade.connect();
      await acceptedPromise;

      const t0 = Date.now();
      await clientUpgrade.close();
      await assert.rejects(
        () => connectPromise,
        (err) =>
          err instanceof OpsletError &&
          err.code === ErrorCode.INTERNAL_ERROR &&
          err.msg === "client closed" &&
          err.op === "client.connect",
      );
      const elapsed = Date.now() - t0;
      assert.ok(elapsed < 1000, `upgrade close(${transport}) took too long: ${elapsed}ms`);
      assert.equal(clientUpgrade.activeTransport, undefined);
      assert.equal(clientUpgrade["connectingWs"], undefined);

      // Phase B: close() during binary AUTH handshake
      const authInitReceived = new Promise((r) => {
        onAuthInitSeen = r;
      });
      const clientHs = new DirectClient(`http://127.0.0.1:${hsPort}`, TOKEN, {
        transport,
        timeoutMs: 10000,
      });
      const hsConnectPromise = clientHs.connect();
      await authInitReceived;

      const t1 = Date.now();
      await clientHs.close();
      await assert.rejects(
        () => hsConnectPromise,
        (err) =>
          err instanceof OpsletError &&
          err.code === ErrorCode.INTERNAL_ERROR &&
          err.msg === "client closed" &&
          err.op === "client.connect",
      );
      const hsElapsed = Date.now() - t1;
      assert.ok(hsElapsed < 1000, `handshake close(${transport}) took too long: ${hsElapsed}ms`);
      assert.equal(clientHs.activeTransport, undefined);
      assert.equal(clientHs["connectingWs"], undefined);
    }
  } finally {
    for (const s of acceptedSockets) s.destroy();
    for (const ws of hsSockets) ws.terminate();
    await new Promise((r) => stalledServer.close(r));
    await new Promise((r) => wss.close(r));
    await new Promise((r) => httpServer.close(r));
  }
});

test("putFileViaStream sends file.abort with resumeId when ensureConnected fails without masking connErr", async () => {
  const mux = new StreamMux();
  const aborts = [];
  const connErr = new OpsletError(ErrorCode.NOT_FOUND, "node session gone", "file.put");

  await assert.rejects(
    () =>
      putFileViaStream(
        Buffer.from("payload-for-abort-on-reconnect-fail"),
        "/tmp/remote.bin",
        {
          overwrite: true,
          chunkSize: 32768,
          ackTimeoutMs: 100,
        },
        {
          mux,
          rpc: async (op, _data, opts) => {
            assert.equal(op, "file.put.init");
            const reply = {
              xfer_id: "x-conn-fail-1",
              stream_id: 901,
              resume_id: "res-conn-fail-1",
              chunk_size: 32768,
              window: 4,
            };
            opts?.onReply?.(reply);
            return reply;
          },
          sendFrame: async () => {
            throw new OpsletError(ErrorCode.INTERNAL_ERROR, "transient socket drop");
          },
          sendEvent: async () => {},
          sendFileAbort: async (xferId, streamId, reason, resumeId) => {
            aborts.push({ xferId, streamId, reason, resumeId });
            throw new Error("best-effort abort failed");
          },
          ensureConnected: async () => {
            throw connErr;
          },
        },
      ),
    (err) => err === connErr,
  );

  assert.equal(aborts.length, 1);
  assert.deepEqual(aborts[0], {
    xferId: "",
    streamId: 0,
    reason: connErr.message,
    resumeId: "res-conn-fail-1",
  });
});
