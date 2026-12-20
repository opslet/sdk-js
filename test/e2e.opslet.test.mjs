// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Readable, Writable } from "node:stream";
import { after, before, describe, test } from "node:test";

import {
  ConsoleHub,
  DirectClient,
  ErrorCode,
  hashFileStreaming,
  MqttBridge,
  OpsletError,
} from "../dist/index.js";
import { attachToServer } from "../dist/adapters/nodeHttp.js";
import { MiniMqttBroker } from "./miniMqttBroker.mjs";

const TOKEN = "sdk-js-test-token-67890";
const ENV_OPSLET_BIN = process.env.OPSLET_BIN?.trim() || "";
const REQUIRE_E2E = process.env.OPSLET_E2E_REQUIRE === "1";
const SKIP_REASON =
  !ENV_OPSLET_BIN && !REQUIRE_E2E
    ? "OPSLET_BIN is not set; skipping C opslet E2E tests"
    : false;

let OPSLET_BIN = null;

function resolveOpsletBin() {
  if (!ENV_OPSLET_BIN) {
    throw new Error("OPSLET_E2E_REQUIRE=1 is set, but OPSLET_BIN is not configured");
  }
  if (!fs.existsSync(ENV_OPSLET_BIN)) {
    throw new Error(`OPSLET_BIN binary does not exist: ${ENV_OPSLET_BIN}`);
  }
  OPSLET_BIN = ENV_OPSLET_BIN;
}

async function* asyncChunkSource(buf, step = 70000) {
  for (let pos = 0; pos < buf.length; pos += step) {
    await new Promise((r) => setImmediate(r));
    yield buf.subarray(pos, Math.min(pos + step, buf.length));
  }
}

function makeBufferWritable() {
  const chunks = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(chunk));
      cb();
    },
  });
  return {
    stream,
    toBuffer: () => Buffer.concat(chunks),
  };
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitTcp(port, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await new Promise((resolve, reject) => {
        const s = net.connect(port, "127.0.0.1", () => {
          s.destroy();
          resolve();
        });
        s.on("error", reject);
      });
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  throw new Error(`port ${port} did not open within ${timeoutMs}ms`);
}

function spawnOpslet(args) {
  return spawn(OPSLET_BIN, args, { stdio: ["ignore", "pipe", "pipe"] });
}

async function stopProc(proc) {
  if (!proc || proc.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
      resolve();
    }, 4000);
    proc.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    proc.kill("SIGTERM");
  });
}

async function writeRandomFile(filePath, size) {
  const hash = crypto.createHash("sha256");
  const fh = await fsp.open(filePath, "w");
  try {
    let rem = size;
    while (rem > 0) {
      const chunk = crypto.randomBytes(Math.min(262144, rem));
      await fh.write(chunk);
      hash.update(chunk);
      rem -= chunk.length;
    }
  } finally {
    await fh.close();
  }
  return hash.digest("hex");
}

async function assertNoTmpFiles(...dirs) {
  for (const dir of dirs) {
    const entries = await fsp.readdir(dir, { recursive: true });
    const tmps = entries.filter((e) => String(e).endsWith(".tmp"));
    assert.deepEqual(tmps, [], `leftover .tmp files in ${dir}: ${tmps.join(", ")}`);
  }
}

describe("Node.js SDK E2E against real C opslet", { skip: SKIP_REASON }, () => {
  before(() => {
    resolveOpsletBin();
  });

  for (const transport of ["http", "ws", "auto"]) {
    test(`DirectClient full flow (${transport})`, async () => {
      const baseDir = await fsp.mkdtemp(path.join(os.tmpdir(), `opslet-js-direct-${transport}-`));
      const agentRoot = path.join(baseDir, "agent_root");
      const localDir = path.join(baseDir, "local");
      await fsp.mkdir(agentRoot);
      await fsp.mkdir(localDir);

      const port = await getFreePort();
      const proc = spawnOpslet([
        "--listen",
        `http://127.0.0.1:${port}`,
        "--token",
        TOKEN,
        "--id",
        `js-direct-${transport}`,
        "--root-dir",
        agentRoot,
      ]);

      try {
        await waitTcp(port);

        // Unauthorized check
        const badClient = new DirectClient(`http://127.0.0.1:${port}`, "bad-token", { transport });
        await assert.rejects(
          async () => {
            await badClient.ping();
          },
          (err) => err instanceof OpsletError && err.code === ErrorCode.UNAUTHORIZED,
        );
        await badClient.close();

        const client = new DirectClient(`http://127.0.0.1:${port}`, TOKEN, { transport });
        try {
          await client.connect();
          assert.equal(client.activeTransport, transport === "auto" ? "ws" : transport);

          const info = await client.info();
          assert.equal(info.node_id, `js-direct-${transport}`);
          const ping = await client.ping();
          assert.equal(typeof ping.uptime_sec, "number");

          // exec with cwd, env, multi-line script
          const sub = path.join(agentRoot, "sub");
          await fsp.mkdir(sub);
          const res = await client.exec({
            script: "pwd\necho $MY_VAR\necho err_js >&2\nexit 0\n",
            cwd: sub,
            env: { MY_VAR: "opslet_js_ok" },
          });
          assert.equal(res.exitCode, 0);
          assert.equal(res.reason, "ok");
          assert.ok(res.stdout.includes(sub));
          assert.ok(res.stdout.includes("opslet_js_ok"));
          assert.ok(res.stderr.includes("err_js"));

          // spawn + incremental writeStdin + async iteration
          const task = await client.spawn({ cmd: "cat", stdinEof: false });
          await task.writeStdin("one-", false);
          await task.writeStdin("two\n", true);
          let streamed = "";
          for await (const chunk of task.output()) {
            streamed += chunk.text;
          }
          const catRes = await task.wait();
          assert.equal(catRes.exitCode, 0);
          assert.ok(streamed.includes("one-two"));

          // spawn + kill process tree
          const killTask = await client.spawn({ cmd: "sleep 30 & wait", stdinEof: true });
          await new Promise((r) => setTimeout(r, 150));
          await killTask.kill();
          const killRes = await killTask.wait();
          assert.equal(killRes.reason, "killed");

          // 0B file put & get
          const emptySrc = path.join(localDir, "empty.bin");
          await fsp.writeFile(emptySrc, Buffer.alloc(0));
          const emptyRemote = path.join(agentRoot, "empty_remote.bin");
          const put0 = await client.putFile(emptySrc, emptyRemote);
          assert.equal(put0.size, 0);
          const emptyDst = path.join(localDir, "empty_dst.bin");
          const get0 = await client.getFile(emptyRemote, emptyDst);
          assert.equal(get0.size, 0);
          assert.equal((await fsp.readFile(emptyDst)).length, 0);

          // >=10MB file put & get
          const bigSize = 10 * 1024 * 1024 + 246;
          const bigSrc = path.join(localDir, "big_src.bin");
          const expectedSha = await writeRandomFile(bigSrc, bigSize);
          const bigRemote = path.join(agentRoot, "big_remote.bin");

          const progress = [];
          const putBig = await client.putFile(bigSrc, bigRemote, {
            onProgress: (done) => {
              progress.push(done);
            },
          });
          assert.equal(putBig.size, bigSize);
          assert.equal(progress[progress.length - 1], bigSize);
          assert.deepEqual(await hashFileStreaming(bigRemote), {
            size: bigSize,
            sha256: expectedSha,
          });

          const bigDst = path.join(localDir, "big_dst.bin");
          const getBig = await client.getFile(bigRemote, bigDst);
          assert.equal(getBig.size, bigSize);
          assert.deepEqual(await hashFileStreaming(bigDst), {
            size: bigSize,
            sha256: expectedSha,
          });

          // Readable stream + AsyncIterable (>64KB chunk) upload & Writable stream download
          const streamPayload = crypto.randomBytes(200_000);
          const streamSha = crypto.createHash("sha256").update(streamPayload).digest("hex");

          const rsRemote = path.join(agentRoot, "stream_readable.bin");
          const putRs = await client.putFile(Readable.from([streamPayload.subarray(0, 80_000), streamPayload.subarray(80_000)]), rsRemote);
          assert.equal(putRs.size, streamPayload.length);

          const outW = makeBufferWritable();
          const getW = await client.getFile(rsRemote, outW.stream);
          assert.equal(getW.size, streamPayload.length);
          assert.deepEqual(outW.toBuffer(), streamPayload);

          const aiRemote = path.join(agentRoot, "stream_asynciter.bin");
          const putAi = await client.putFile(asyncChunkSource(streamPayload, 70000), aiRemote);
          assert.equal(putAi.size, streamPayload.length);
          assert.deepEqual(await hashFileStreaming(aiRemote), {
            size: streamPayload.length,
            sha256: streamSha,
          });

          // Special characters in path (space, +, &, %, Chinese UTF-8)
          const specialName = "测试 文件+a&b%20.bin";
          const specialPayload = Buffer.from("special-path-js-content-123456");
          const specialRemote = path.join(agentRoot, specialName);
          const putSp = await client.putFile(Readable.from([specialPayload]), specialRemote);
          assert.equal(putSp.size, specialPayload.length);
          assert.deepEqual(await fsp.readFile(specialRemote), specialPayload);

          const spOut = makeBufferWritable();
          const getSp = await client.getFile(specialRemote, spOut.stream);
          assert.equal(getSp.size, specialPayload.length);
          assert.deepEqual(spOut.toBuffer(), specialPayload);

          await assertNoTmpFiles(agentRoot, localDir);
        } finally {
          await client.close();
        }
      } finally {
        await stopProc(proc);
        await fsp.rm(baseDir, { recursive: true, force: true });
      }
    });
  }

  test("ConsoleHub + attachToServer reverse HTTP (long-poll + 10MB bidirectional)", async () => {
    const baseDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-rev-http-"));
    const agentRoot = path.join(baseDir, "agent_root");
    const localDir = path.join(baseDir, "local");
    await fsp.mkdir(agentRoot);
    await fsp.mkdir(localDir);

    const hub = new ConsoleHub({
      secretProvider: async (nodeId) => (nodeId === "js-http-node" ? TOKEN : null),
      pollIntervalMs: 3000,
      longPollMs: 4000,
    });

    // Verify coexistence with existing app routes on the same node:http server
    const server = http.createServer((req, res) => {
      if (req.url === "/health") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("healthy");
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;

    const proc = spawnOpslet([
      "--console",
      `http://127.0.0.1:${port}`,
      "--token",
      TOKEN,
      "--id",
      "js-http-node",
      "--poll-sec",
      "2",
      "--root-dir",
      agentRoot,
    ]);

    try {
      // Existing route still works
      const healthRes = await fetch(`http://127.0.0.1:${port}/health`);
      assert.equal(await healthRes.text(), "healthy");

      const node = await hub.waitForNode("js-http-node", 8000);
      assert.equal(node.transportType, "http");

      const t0 = Date.now();
      const info = await node.info();
      assert.equal(info.node_id, "js-http-node");
      assert.ok(Date.now() - t0 < 2500);

      const res = await node.exec({
        script: "echo rev_http_js\necho $EV1\necho err_rev_js >&2\n",
        env: { EV1: "VAL1" },
      });
      assert.equal(res.exitCode, 0);
      assert.ok(res.stdout.includes("rev_http_js"));
      assert.ok(res.stdout.includes("VAL1"));
      assert.ok(res.stderr.includes("err_rev_js"));

      // spawn + writeStdin + kill
      const catTask = await node.spawn({ cmd: "cat", stdinEof: false });
      await catTask.writeStdin("hello-rev-http\n", true);
      const catRes = await catTask.wait();
      assert.equal(catRes.exitCode, 0);
      assert.ok(catRes.stdout.includes("hello-rev-http"));

      const killTask = await node.spawn({ cmd: "sleep 30", stdinEof: true });
      await new Promise((r) => setTimeout(r, 200));
      await killTask.kill();
      const killRes = await killTask.wait();
      assert.equal(killRes.reason, "killed");

      // 0B file
      const emptySrc = path.join(localDir, "empty.bin");
      await fsp.writeFile(emptySrc, Buffer.alloc(0));
      const emptyRemote = path.join(agentRoot, "empty.bin");
      const put0 = await node.putFile(emptySrc, emptyRemote);
      assert.equal(put0.size, 0);
      const emptyDst = path.join(localDir, "empty_back.bin");
      const get0 = await node.getFile(emptyRemote, emptyDst);
      assert.equal(get0.size, 0);

      // >=10MB file put (Range 206) & get (/v1/agent/frames)
      const bigSize = 10 * 1024 * 1024 + 432;
      const bigSrc = path.join(localDir, "big_rev_http.bin");
      const expectedSha = await writeRandomFile(bigSrc, bigSize);
      const bigRemote = path.join(agentRoot, "big_rev_http_remote.bin");

      const putBig = await node.putFile(bigSrc, bigRemote);
      assert.equal(putBig.size, bigSize);
      assert.deepEqual(await hashFileStreaming(bigRemote), { size: bigSize, sha256: expectedSha });

      const bigDst = path.join(localDir, "big_rev_http_dst.bin");
      const getBig = await node.getFile(bigRemote, bigDst);
      assert.equal(getBig.size, bigSize);
      assert.deepEqual(await hashFileStreaming(bigDst), { size: bigSize, sha256: expectedSha });

      // AsyncIterable upload + Writable download over reverse HTTP
      const sData = crypto.randomBytes(150_000);
      const sRemote = path.join(agentRoot, "rev_http_stream.bin");
      const putS = await node.putFile(asyncChunkSource(sData, 50000), sRemote);
      assert.equal(putS.size, sData.length);
      const sOut = makeBufferWritable();
      const getS = await node.getFile(sRemote, sOut.stream);
      assert.equal(getS.size, sData.length);
      assert.deepEqual(sOut.toBuffer(), sData);

      await assertNoTmpFiles(agentRoot, localDir);
    } finally {
      await stopProc(proc);
      await hub.close();
      await attached.detach();
      await new Promise((resolve) => server.close(() => resolve()));
      await fsp.rm(baseDir, { recursive: true, force: true });
    }
  });

  test("ConsoleHub + attachToServer reverse WS (10MB bidirectional)", async () => {
    const baseDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-rev-ws-"));
    const agentRoot = path.join(baseDir, "agent_root");
    const localDir = path.join(baseDir, "local");
    await fsp.mkdir(agentRoot);
    await fsp.mkdir(localDir);

    const hub = new ConsoleHub({ token: TOKEN });
    const server = http.createServer();
    const attached = attachToServer(server, hub, { prefix: "/v1/agent" });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;

    const proc = spawnOpslet([
      "--console",
      `ws://127.0.0.1:${port}/v1/agent/ws`,
      "--token",
      TOKEN,
      "--id",
      "js-ws-node",
      "--root-dir",
      agentRoot,
    ]);

    try {
      const node = await hub.waitForNode("js-ws-node", 8000);
      assert.equal(node.transportType, "ws");
      assert.equal(hub.getNode("js-ws-node").nodeId, "js-ws-node");

      const info = await node.info();
      assert.equal(info.node_id, "js-ws-node");

      const res = await node.exec("echo rev_ws_js && echo rev_ws_js_err >&2");
      assert.equal(res.exitCode, 0);
      assert.ok(res.stdout.includes("rev_ws_js"));
      assert.ok(res.stderr.includes("rev_ws_js_err"));

      const task = await node.spawn({ cmd: "cat", stdinEof: false });
      await task.writeStdin("ws-a-", false);
      await task.writeStdin("ws-b\n", true);
      const catRes = await task.wait();
      assert.equal(catRes.exitCode, 0);
      assert.ok(catRes.stdout.includes("ws-a-ws-b"));

      // >=10MB file put & get
      const bigSize = 10 * 1024 * 1024 + 654;
      const bigSrc = path.join(localDir, "big_rev_ws.bin");
      const expectedSha = await writeRandomFile(bigSrc, bigSize);
      const bigRemote = path.join(agentRoot, "big_rev_ws_remote.bin");

      const putBig = await node.putFile(bigSrc, bigRemote);
      assert.equal(putBig.size, bigSize);
      assert.deepEqual(await hashFileStreaming(bigRemote), { size: bigSize, sha256: expectedSha });

      const bigDst = path.join(localDir, "big_rev_ws_dst.bin");
      const getBig = await node.getFile(bigRemote, bigDst);
      assert.equal(getBig.size, bigSize);
      assert.deepEqual(await hashFileStreaming(bigDst), { size: bigSize, sha256: expectedSha });

      // AsyncIterable upload + Writable download over reverse WS
      const sData = crypto.randomBytes(150_000);
      const sRemote = path.join(agentRoot, "rev_ws_stream.bin");
      const putS = await node.putFile(asyncChunkSource(sData, 70000), sRemote);
      assert.equal(putS.size, sData.length);
      const sOut = makeBufferWritable();
      const getS = await node.getFile(sRemote, sOut.stream);
      assert.equal(getS.size, sData.length);
      assert.deepEqual(sOut.toBuffer(), sData);

      await assertNoTmpFiles(agentRoot, localDir);
    } finally {
      await stopProc(proc);
      await hub.close();
      await attached.detach();
      await new Promise((resolve) => server.close(() => resolve()));
      await fsp.rm(baseDir, { recursive: true, force: true });
    }
  });

  test("ConsoleHub + MqttBridge with real C opslet --mqtt", async () => {
    const baseDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-js-mqtt-"));
    const agentRoot = path.join(baseDir, "agent_root");
    const localDir = path.join(baseDir, "local");
    await fsp.mkdir(agentRoot);
    await fsp.mkdir(localDir);

    const broker = new MiniMqttBroker();
    const port = await broker.start();
    const hub = new ConsoleHub({ token: TOKEN });
    const bridge = new MqttBridge(hub, `mqtt://127.0.0.1:${port}`, { prefix: "opslet" });

    let proc = null;
    try {
      await bridge.start();
      proc = spawnOpslet([
        "--mqtt",
        `mqtt://127.0.0.1:${port}`,
        "--mqtt-prefix",
        "opslet",
        "--token",
        TOKEN,
        "--id",
        "js-mqtt-node",
        "--root-dir",
        agentRoot,
      ]);

      const node = await hub.waitForNode("js-mqtt-node", 8000);
      assert.equal(node.transportType, "mqtt");

      const info = await node.info();
      assert.equal(info.node_id, "js-mqtt-node");

      const res = await node.exec("echo mqtt_js_ok");
      assert.equal(res.exitCode, 0);
      assert.ok(res.stdout.includes("mqtt_js_ok"));

      const bigSize = 1024 * 1024 + 888;
      const bigSrc = path.join(localDir, "mqtt_big.bin");
      const expectedSha = await writeRandomFile(bigSrc, bigSize);
      const bigRemote = path.join(agentRoot, "mqtt_big_remote.bin");

      const putBig = await node.putFile(bigSrc, bigRemote);
      assert.equal(putBig.size, bigSize);
      assert.deepEqual(await hashFileStreaming(bigRemote), { size: bigSize, sha256: expectedSha });

      const bigDst = path.join(localDir, "mqtt_big_dst.bin");
      const getBig = await node.getFile(bigRemote, bigDst);
      assert.equal(getBig.size, bigSize);
      assert.deepEqual(await hashFileStreaming(bigDst), { size: bigSize, sha256: expectedSha });

      // LWT offline immediately fails pending task and cleans all session maps
      const sleepTask = await node.spawn({ cmd: "sleep 30", stdinEof: true });
      let resolveOffline;
      const offlinePromise = new Promise((r) => {
        resolveOffline = r;
      });
      hub.onNodeOffline((n) => {
        if (n.nodeId === "js-mqtt-node") resolveOffline();
      });

      proc.kill("SIGKILL");
      await new Promise((r) => proc.once("exit", r));
      proc = null;

      await Promise.race([
        offlinePromise,
        new Promise((_, rej) => setTimeout(() => rej(new Error("LWT offline timeout")), 10000)),
      ]);
      assert.equal(node.online, false);
      await assert.rejects(() => sleepTask.wait(3000), OpsletError);

      await assertNoTmpFiles(agentRoot, localDir);
    } finally {
      await stopProc(proc);
      await bridge.stop();
      await hub.close();
      await broker.stop();
      await fsp.rm(baseDir, { recursive: true, force: true });
    }
  });
});
