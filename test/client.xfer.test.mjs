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
  DirectClient,
  ErrorCode,
  FLAG_EOF,
  FLAG_ERR,
  makeEventEnvelope,
  makeRespOkEnvelope,
  OpsletError,
  parseEnvelope,
  sec,
  serializeEnvelope,
  SlidingWindowSender,
  StreamFileReceiver,
  StreamKind,
} from "../dist/index.js";
import { buildWsUrl } from "../dist/client.js";
import { buildHttpBase } from "../dist/httpTransport.js";
import { getFileViaStream, putFileViaStream } from "../dist/xfer.js";
import { StreamMux } from "../dist/mux.js";

const TOKEN = "js-sec-test-token-777";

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
