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
