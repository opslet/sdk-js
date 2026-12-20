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
  ConsoleHub,
  DirectClient,
  ErrorCode,
  makeEventEnvelope,
  makeRespOkEnvelope,
  OpsletError,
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
