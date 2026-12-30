// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import {
  AtomicFileWriter,
  decodeFrameOne,
  encodeFrame,
  ErrorCode,
  errorName,
  FLAG_ACK,
  FLAG_EOF,
  FRAME_MAGIC,
  FrameDecoder,
  isBinaryFrame,
  isJsonEnvelope,
  makeReqEnvelope,
  makeRespErrEnvelope,
  MAX_FRAME_PAYLOAD,
  OpsletError,
  parseEnvelope,
  PROTO_VER,
  ProtocolError,
  serializeEnvelope,
  StreamKind,
} from "../dist/index.js";

const GOLDEN_HDR_HEX = "4f110400000007d10000000300000005";
const GOLDEN_PAYLOAD = Buffer.from("hello", "utf8");

test("golden 16B binary frame vector roundtrip", () => {
  const encoded = encodeFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.FILE_CHUNK,
    streamId: 0x000007d1,
    seq: 0x00000003,
    payload: GOLDEN_PAYLOAD,
  });

  assert.equal(encoded.subarray(0, 16).toString("hex"), GOLDEN_HDR_HEX);
  assert.deepEqual(encoded.subarray(16), GOLDEN_PAYLOAD);
  assert.equal(isBinaryFrame(encoded), true);
  assert.equal(isJsonEnvelope(encoded), false);

  const decoded = decodeFrameOne(encoded);
  assert.equal(decoded.ver, PROTO_VER);
  assert.equal(decoded.flags, FLAG_EOF);
  assert.equal(decoded.kind, StreamKind.FILE_CHUNK);
  assert.equal(decoded.streamId, 0x000007d1);
  assert.equal(decoded.seq, 0x00000003);
  assert.deepEqual(Buffer.from(decoded.payload), GOLDEN_PAYLOAD);
});

test("FrameDecoder handles concatenated and 1-byte fragmented frames", () => {
  const f1 = encodeFrame({
    kind: StreamKind.STDOUT,
    streamId: 1001,
    seq: 0,
    payload: Buffer.from("line1\n"),
  });
  const f2 = encodeFrame({
    kind: StreamKind.STDERR,
    streamId: 1001,
    seq: 1,
    payload: Buffer.from("err1\n"),
  });
  const f3 = encodeFrame({
    kind: StreamKind.FILE_ACK,
    streamId: 2002,
    seq: 7,
    flags: FLAG_ACK,
  });
  const f4 = encodeFrame({
    kind: StreamKind.STDOUT,
    streamId: 1001,
    seq: 2,
    flags: FLAG_EOF,
  });

  const combined = Buffer.concat([f1, f2, f3, f4]);

  const decAll = new FrameDecoder();
  const outAll = decAll.feed(combined);
  assert.equal(outAll.length, 4);
  assert.equal(decAll.pendingBytes, 0);
  assert.equal(Buffer.from(outAll[0].payload).toString("utf8"), "line1\n");
  assert.equal(Buffer.from(outAll[1].payload).toString("utf8"), "err1\n");
  assert.equal(outAll[2].kind, StreamKind.FILE_ACK);
  assert.equal(outAll[2].seq, 7);
  assert.equal(outAll[3].flags, FLAG_EOF);

  const decFrag = new FrameDecoder();
  const outFrag = [];
  for (let i = 0; i < combined.length; i += 1) {
    outFrag.push(...decFrag.feed(combined.subarray(i, i + 1)));
  }
  assert.equal(outFrag.length, 4);
  assert.equal(decFrag.pendingBytes, 0);
  assert.deepEqual(
    outFrag.map((f) => [f.kind, f.streamId, f.seq, f.flags, Buffer.from(f.payload).toString()]),
    outAll.map((f) => [f.kind, f.streamId, f.seq, f.flags, Buffer.from(f.payload).toString()]),
  );
});

test("frame validation rejects invalid headers, stream_id == 0, and non-zero FILE_ACK", () => {
  assert.throws(
    () => encodeFrame({ kind: StreamKind.STDOUT, streamId: 0, seq: 0, payload: Buffer.from("a") }),
    ProtocolError,
  );
  assert.throws(
    () =>
      encodeFrame({
        kind: StreamKind.FILE_ACK,
        streamId: 1,
        seq: 0,
        flags: FLAG_ACK,
        payload: Buffer.from("x"),
      }),
    ProtocolError,
  );

  const makeHdr = (magic, verFlags, kind, reserved, sid, seq, len) => {
    const b = Buffer.alloc(16);
    b[0] = magic;
    b[1] = verFlags;
    b[2] = kind;
    b[3] = reserved;
    b.writeUInt32BE(sid, 4);
    b.writeUInt32BE(seq, 8);
    b.writeUInt32BE(len, 12);
    return b;
  };

  // stream_id == 0
  assert.throws(
    () => decodeFrameOne(makeHdr(FRAME_MAGIC, 0x10, StreamKind.STDOUT, 0, 0, 0, 0)),
    ProtocolError,
  );
  // FILE_ACK len != 0
  const badAck = Buffer.concat([
    makeHdr(FRAME_MAGIC, 0x12, StreamKind.FILE_ACK, 0, 1, 0, 1),
    Buffer.from("x"),
  ]);
  assert.throws(() => decodeFrameOne(badAck), ProtocolError);
  assert.throws(() => new FrameDecoder().feed(badAck), ProtocolError);

  // bad magic / version / flags / kind / overflow
  assert.throws(
    () => decodeFrameOne(makeHdr(0x50, 0x10, StreamKind.STDOUT, 0, 1, 0, 0)),
    ProtocolError,
  );
  assert.throws(
    () => decodeFrameOne(makeHdr(FRAME_MAGIC, 0x20, StreamKind.STDOUT, 0, 1, 0, 0)),
    ProtocolError,
  );
  assert.throws(
    () => decodeFrameOne(makeHdr(FRAME_MAGIC, 0x18, StreamKind.STDOUT, 0, 1, 0, 0)),
    ProtocolError,
  );
  assert.throws(
    () => decodeFrameOne(makeHdr(FRAME_MAGIC, 0x10, 0x06, 0, 1, 0, 0)),
    ProtocolError,
  );
  assert.throws(
    () =>
      decodeFrameOne(
        makeHdr(FRAME_MAGIC, 0x10, StreamKind.FILE_CHUNK, 0, 1, 0, MAX_FRAME_PAYLOAD + 1),
      ),
    ProtocolError,
  );

  // non-zero reserved byte ignored on decode
  const okRes = Buffer.concat([
    makeHdr(FRAME_MAGIC, 0x10, StreamKind.STDOUT, 0xcd, 9, 2, 2),
    Buffer.from("hi"),
  ]);
  const dec = decodeFrameOne(okRes);
  assert.equal(dec.streamId, 9);
  assert.equal(Buffer.from(dec.payload).toString("utf8"), "hi");

  // truncated and trailing bytes rejected
  const valid = encodeFrame({
    kind: StreamKind.STDOUT,
    streamId: 1,
    seq: 0,
    payload: Buffer.from("abc"),
  });
  assert.throws(() => decodeFrameOne(valid.subarray(0, valid.length - 1)), ProtocolError);
  assert.throws(() => decodeFrameOne(Buffer.concat([valid, Buffer.from("z")])), ProtocolError);
});

test("JSON envelope codec and OpsletError mapping", () => {
  const req = makeReqEnvelope("exec.run", { cmd: "echo hi" }, "js-1");
  const json = serializeEnvelope(req);
  assert.equal(isJsonEnvelope(json), true);
  assert.equal(isBinaryFrame(Buffer.from(json)), false);

  const parsed = parseEnvelope(json);
  assert.equal(parsed.id, "js-1");
  assert.equal(parsed.op, "exec.run");
  assert.deepEqual(parsed.data, { cmd: "echo hi" });

  // isJsonEnvelope string branch accepts only RFC 8259 ASCII whitespace, rejecting BOM and Unicode spaces.
  assert.equal(isJsonEnvelope(" \t\r\n{\"v\":1}"), true);
  assert.equal(isJsonEnvelope(Buffer.from(" \t\r\n{\"v\":1}", "utf8")), true);
  assert.equal(isJsonEnvelope("\ufeff{\"v\":1}"), false);
  assert.equal(isJsonEnvelope(Buffer.from("\ufeff{\"v\":1}", "utf8")), false);
  assert.equal(isJsonEnvelope("\u00a0{\"v\":1}"), false);
  assert.equal(isJsonEnvelope("\u3000{\"v\":1}"), false);
  assert.equal(isJsonEnvelope("   "), false);
  assert.equal(isJsonEnvelope(""), false);

  const errEnv = makeRespErrEnvelope("js-1", "file.put.init", ErrorCode.CHECKSUM_MISMATCH, "bad");
  const parsedErr = parseEnvelope(serializeEnvelope(errEnv));
  assert.equal(parsedErr.err?.code, ErrorCode.CHECKSUM_MISMATCH);
  assert.equal(errorName(4001), "UNAUTHORIZED");

  const oerr = new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized", "sys.auth");
  assert.equal(oerr.code, 4001);
  assert.equal(oerr.errorName, "UNAUTHORIZED");

  assert.throws(() => parseEnvelope('{"v":2,"id":"a","type":"req","op":"sys.ping"}'), ProtocolError);
  assert.throws(
    () => parseEnvelope('{"v":1,"id":"bad id","type":"req","op":"sys.ping"}'),
    ProtocolError,
  );
  assert.throws(() => parseEnvelope('{"v":1,"id":"a","type":"req","op":"nodot"}'), ProtocolError);

  // resp cannot carry both non-null data and err (parse and serialize)
  assert.throws(
    () =>
      parseEnvelope(
        '{"v":1,"id":"r1","type":"resp","op":"sys.ping","data":{},"err":{"code":4000,"msg":"bad"}}',
      ),
    ProtocolError,
  );
  assert.throws(
    () =>
      serializeEnvelope({
        v: PROTO_VER,
        id: "r1",
        type: "resp",
        op: "sys.ping",
        data: {},
        err: { code: ErrorCode.BAD_REQUEST, msg: "bad" },
      }),
    ProtocolError,
  );
  // null data with err, or data with null err, remain valid
  const errWithNullData = parseEnvelope(
    '{"v":1,"id":"r2","type":"resp","op":"sys.ping","data":null,"err":{"code":4000,"msg":"bad"}}',
  );
  assert.equal(errWithNullData.data, undefined);
  assert.equal(errWithNullData.err?.code, ErrorCode.BAD_REQUEST);
  const okWithNullErr = parseEnvelope(
    '{"v":1,"id":"r3","type":"resp","op":"sys.ping","data":{"ok":true},"err":null}',
  );
  assert.deepEqual(okWithNullErr.data, { ok: true });
  assert.equal(okWithNullErr.err, undefined);

  // ts must be within JS safe integer range (null/undefined allowed)
  const tsMax = parseEnvelope(
    `{"v":1,"id":"t1","type":"req","op":"sys.ping","ts":${Number.MAX_SAFE_INTEGER}}`,
  );
  assert.equal(tsMax.ts, Number.MAX_SAFE_INTEGER);
  const tsMin = parseEnvelope(
    `{"v":1,"id":"t2","type":"req","op":"sys.ping","ts":${Number.MIN_SAFE_INTEGER}}`,
  );
  assert.equal(tsMin.ts, Number.MIN_SAFE_INTEGER);
  const tsNull = parseEnvelope('{"v":1,"id":"t3","type":"req","op":"sys.ping","ts":null}');
  assert.equal(tsNull.ts, undefined);
  for (const badTs of [
    Number.MAX_SAFE_INTEGER + 1,
    Number.MIN_SAFE_INTEGER - 1,
    1e20,
    1.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
  ]) {
    assert.throws(
      () =>
        serializeEnvelope({
          v: PROTO_VER,
          id: "t-bad",
          type: "req",
          op: "sys.ping",
          ts: badTs,
        }),
      ProtocolError,
    );
  }
  assert.throws(
    () => parseEnvelope('{"v":1,"id":"t-big","type":"req","op":"sys.ping","ts":9007199254740992}'),
    ProtocolError,
  );

  // invalid UTF-8 bytes and UTF-8 BOM are rejected instead of silently replaced
  const invalidUtf8 = Buffer.concat([
    Buffer.from('{"v":1,"id":"u1","type":"req","op":"sys.ping","data":{"x":"', "utf8"),
    Buffer.from([0xff, 0xfe]),
    Buffer.from('"}}', "utf8"),
  ]);
  assert.throws(() => parseEnvelope(invalidUtf8), ProtocolError);
  const bomJson = Buffer.concat([
    Buffer.from([0xef, 0xbb, 0xbf]),
    Buffer.from('{"v":1,"id":"u2","type":"req","op":"sys.ping"}', "utf8"),
  ]);
  assert.throws(() => parseEnvelope(bomJson), ProtocolError);
});

test("frame encoding rejects non-integer, negative, and bit-truncated flags/kind", () => {
  for (const badFlags of [1.5, Number.NaN, Number.POSITIVE_INFINITY, -1, 0x100000001, -0x100000000, true, "1"]) {
    assert.throws(
      () =>
        encodeFrame({
          kind: StreamKind.STDOUT,
          streamId: 1,
          seq: 0,
          flags: badFlags,
        }),
      ProtocolError,
    );
  }
  for (const badKind of [1.5, Number.NaN, Number.POSITIVE_INFINITY, 0, 6, -1, true, "1"]) {
    assert.throws(
      () =>
        encodeFrame({
          kind: badKind,
          streamId: 1,
          seq: 0,
        }),
      ProtocolError,
    );
  }
});

test("FrameDecoder decodes 64 KiB frame byte-by-byte in linear time and detaches caller buffers", () => {
  const payload = crypto.randomBytes(MAX_FRAME_PAYLOAD);
  const wire = encodeFrame({
    kind: StreamKind.FILE_CHUNK,
    streamId: 42,
    seq: 99,
    flags: FLAG_EOF,
    payload,
  });

  const dec = new FrameDecoder();
  const out = [];
  const reusableByte = Buffer.alloc(1);
  for (let i = 0; i < wire.length; i += 1) {
    reusableByte[0] = wire[i];
    const got = dec.feed(reusableByte);
    reusableByte[0] = 0xaa; // mutate caller buffer immediately after feed
    if (got.length > 0) {
      out.push(...got);
    }
  }
  assert.equal(out.length, 1);
  assert.equal(dec.pendingBytes, 0);
  assert.equal(out[0].streamId, 42);
  assert.equal(out[0].seq, 99);
  assert.equal(out[0].flags, FLAG_EOF);
  assert.deepEqual(out[0].payload, payload);

  // Fail-fast on invalid header fed across fragments resets decoder cleanly
  const badHdr = Buffer.alloc(16);
  badHdr[0] = FRAME_MAGIC;
  badHdr[1] = 0x18; // unknown flag bit
  badHdr[2] = StreamKind.STDOUT;
  badHdr.writeUInt32BE(1, 4);
  badHdr.writeUInt32BE(0, 8);
  badHdr.writeUInt32BE(1024, 12);
  assert.deepEqual(dec.feed(badHdr.subarray(0, 10)), []);
  assert.equal(dec.pendingBytes, 10);
  assert.throws(() => dec.feed(badHdr.subarray(10, 16)), ProtocolError);
  assert.equal(dec.pendingBytes, 0);

  // Partial trailing bytes in a multi-frame chunk are detached from caller buffer
  const f1 = encodeFrame({ kind: StreamKind.STDOUT, streamId: 7, seq: 0, payload: Buffer.from("ab") });
  const f2 = encodeFrame({ kind: StreamKind.STDOUT, streamId: 7, seq: 1, payload: Buffer.from("cd") });
  const combined = Buffer.concat([f1, f2]);
  const firstPart = Buffer.from(combined.subarray(0, f1.length + 5));
  const secondPart = Buffer.from(combined.subarray(f1.length + 5));
  const firstFrames = dec.feed(firstPart);
  firstPart.fill(0); // mutate caller buffer immediately after feed
  assert.equal(firstFrames.length, 1);
  assert.equal(Buffer.from(firstFrames[0].payload).toString("utf8"), "ab");
  assert.equal(dec.pendingBytes, 5);
  const secondFrames = dec.feed(secondPart);
  assert.equal(secondFrames.length, 1);
  assert.equal(Buffer.from(secondFrames[0].payload).toString("utf8"), "cd");
  assert.equal(dec.pendingBytes, 0);
});

test("AtomicFileWriter commits atomically, supports rollback, and cleans up .tmp on abort", async () => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-node-atomic-"));
  try {
    const dst = path.join(dir, "out.bin");
    const data = Buffer.from("opslet-node-atomic-test");

    const badWriter = await AtomicFileWriter.create(dst);
    await badWriter.write(data);
    await badWriter.abort();
    const leftAfterBad = await fsp.readdir(dir);
    assert.deepEqual(leftAfterBad, []);

    const okWriter = await AtomicFileWriter.create(dst);
    await okWriter.write(data.subarray(0, 6));
    await okWriter.write(Buffer.from("CORRUPT"));
    await okWriter.truncateAndSeek(6);
    await okWriter.write(data.subarray(6));
    const res = await okWriter.commit();
    assert.equal(res.size, data.length);
    assert.deepEqual(await fsp.readFile(dst), data);
    const files = await fsp.readdir(dir);
    assert.deepEqual(files, ["out.bin"]);
  } finally {
    await fsp.rm(dir, { recursive: true, force: true });
  }
});

test("DirectClient and NodeHandle reload / confirmReload RPC contracts", async () => {
  const { DirectClient, ConsoleHub, NodeHandle } = await import("../dist/index.js");
  const c = new DirectClient("http://127.0.0.1:18380", "tok");
  await assert.rejects(() => c.reload({ confirmTimeoutSec: -1 }), (err) => {
    return err.code === ErrorCode.BAD_REQUEST;
  });
  await assert.rejects(() => c.reload({ confirmTimeoutSec: 3601 }), (err) => {
    return err.code === ErrorCode.BAD_REQUEST;
  });
  await assert.rejects(() => c.reload({ confirmTimeoutSec: 1.5 }), (err) => {
    return err.code === ErrorCode.BAD_REQUEST;
  });

  const dcCalls = [];
  c.rpc = async (op, data, opts) => {
    dcCalls.push({ op, data, opts });
    if (op === "sys.reload") {
      return {
        ok: true,
        reloading: true,
        config_path: "/etc/opslet.conf",
        confirm_timeout_sec: data.confirm_timeout_sec,
        forced: data.force,
        active_tasks: 0,
        active_xfers: 0,
      };
    }
    return { ok: true, confirmed: true, reload_count: 2 };
  };

  const rDefault = await c.reload();
  assert.deepEqual(dcCalls[0], {
    op: "sys.reload",
    data: { force: false, confirm_timeout_sec: 60 },
    opts: {},
  });
  assert.equal(rDefault.reloading, true);
  assert.equal(rDefault.confirm_timeout_sec, 60);

  const rZero = await c.reload({ force: true, confirmTimeoutSec: 0, timeoutMs: 5000 });
  assert.deepEqual(dcCalls[1], {
    op: "sys.reload",
    data: { force: true, confirm_timeout_sec: 0 },
    opts: { timeoutMs: 5000 },
  });
  assert.equal(rZero.forced, true);
  assert.equal(rZero.confirm_timeout_sec, 0);

  const rMax = await c.reload({ confirmTimeoutSec: 3600 });
  assert.equal(rMax.confirm_timeout_sec, 3600);

  const rConf = await c.confirmReload({ timeoutMs: 4000 });
  assert.deepEqual(dcCalls[3], {
    op: "sys.reload.confirm",
    data: {},
    opts: { timeoutMs: 4000 },
  });
  assert.deepEqual(rConf, { ok: true, confirmed: true, reload_count: 2 });

  const hub = new ConsoleHub({ token: "tok" });
  try {
    const nhCalls = [];
    const node = new NodeHandle(hub, { nodeId: "n1" });
    node.rpc = async (op, data, opts) => {
      nhCalls.push({ op, data, opts });
      if (op === "sys.reload") {
        return {
          ok: true,
          reloading: true,
          config_path: "",
          confirm_timeout_sec: data.confirm_timeout_sec,
          forced: data.force,
          active_tasks: 1,
          active_xfers: 0,
        };
      }
      return { ok: true, confirmed: true, reload_count: 1 };
    };
    await assert.rejects(() => node.reload({ confirmTimeoutSec: 3601 }), (err) => {
      return err.code === ErrorCode.BAD_REQUEST;
    });
    const nhRes = await node.reload({ force: true, confirmTimeoutSec: 30 });
    assert.equal(nhRes.config_path, "");
    assert.equal(nhRes.active_tasks, 1);
    assert.deepEqual(nhCalls[0], {
      op: "sys.reload",
      data: { force: true, confirm_timeout_sec: 30 },
      opts: {},
    });
    const nhConf = await node.confirmReload();
    assert.deepEqual(nhConf, { ok: true, confirmed: true, reload_count: 1 });
    assert.deepEqual(nhCalls[1], {
      op: "sys.reload.confirm",
      data: {},
      opts: {},
    });
  } finally {
    await hub.close();
  }
});

test("DirectClient and NodeHandle restart RPC contracts", async () => {
  const { DirectClient, ConsoleHub, NodeHandle } = await import("../dist/index.js");
  const c = new DirectClient("http://127.0.0.1:18380", "tok");
  const dcCalls = [];
  c.rpc = async (op, data, opts) => {
    dcCalls.push({ op, data, opts });
    return {
      ok: true,
      restarting: true,
      mode: "execv",
      executable: "/usr/local/bin/opslet",
      forced: Boolean(data.force),
      active_tasks: 0,
      active_xfers: 0,
    };
  };

  const r1 = await c.restart();
  assert.equal(r1.ok, true);
  assert.equal(r1.restarting, true);
  assert.equal(r1.mode, "execv");
  assert.equal(r1.executable, "/usr/local/bin/opslet");
  assert.equal(r1.forced, false);
  assert.deepEqual(dcCalls[0], { op: "sys.restart", data: { force: false }, opts: {} });

  const r2 = await c.restart({ force: true, timeoutMs: 25000 });
  assert.equal(r2.forced, true);
  assert.deepEqual(dcCalls[1], {
    op: "sys.restart",
    data: { force: true },
    opts: { timeoutMs: 25000 },
  });

  const hub = new ConsoleHub({ token: "tok" });
  try {
    const nhCalls = [];
    const node = new NodeHandle(hub, { nodeId: "n1" });
    node.rpc = async (op, data, opts) => {
      nhCalls.push({ op, data, opts });
      return {
        ok: true,
        restarting: true,
        mode: "win_service",
        executable: "C:\\Program Files\\opslet\\opslet.exe",
        forced: Boolean(data.force),
        active_tasks: 1,
        active_xfers: 0,
      };
    };
    const nhRes = await node.restart({ force: true, timeoutMs: 20000 });
    assert.equal(nhRes.mode, "win_service");
    assert.equal(nhRes.active_tasks, 1);
    assert.deepEqual(nhCalls[0], {
      op: "sys.restart",
      data: { force: true },
      opts: { timeoutMs: 20000 },
    });
  } finally {
    await hub.close();
  }
});
