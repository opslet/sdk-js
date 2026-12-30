// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import crypto from "node:crypto";

export const PROTO_VER = 1;
export const FRAME_MAGIC = 0x4f;
export const FRAME_HDR_SIZE = 16;
export const MAX_FRAME_PAYLOAD = 65536;

export const MAX_ID_LEN = 63;
export const MAX_OP_LEN = 31;

export const FLAG_EOF = 0x01;
export const FLAG_ACK = 0x02;
export const FLAG_ERR = 0x04;
export const FLAG_MASK = FLAG_EOF | FLAG_ACK | FLAG_ERR;

export enum StreamKind {
  STDOUT = 0x01,
  STDERR = 0x02,
  STDIN = 0x03,
  FILE_CHUNK = 0x04,
  FILE_ACK = 0x05,
}

export enum ErrorCode {
  OK = 0,
  BAD_REQUEST = 4000,
  UNAUTHORIZED = 4001,
  FORBIDDEN = 4003,
  NOT_FOUND = 4004,
  TIMEOUT = 4008,
  CONFLICT = 4009,
  BUSY = 4029,
  CHECKSUM_MISMATCH = 4220,
  INTERNAL_ERROR = 5000,
  NOT_SUPPORTED = 5001,
}

const ERROR_NAMES: Record<number, string> = {
  [ErrorCode.OK]: "OK",
  [ErrorCode.BAD_REQUEST]: "BAD_REQUEST",
  [ErrorCode.UNAUTHORIZED]: "UNAUTHORIZED",
  [ErrorCode.FORBIDDEN]: "FORBIDDEN",
  [ErrorCode.NOT_FOUND]: "NOT_FOUND",
  [ErrorCode.TIMEOUT]: "TIMEOUT",
  [ErrorCode.CONFLICT]: "CONFLICT",
  [ErrorCode.BUSY]: "BUSY",
  [ErrorCode.CHECKSUM_MISMATCH]: "CHECKSUM_MISMATCH",
  [ErrorCode.INTERNAL_ERROR]: "INTERNAL_ERROR",
  [ErrorCode.NOT_SUPPORTED]: "NOT_SUPPORTED",
};

export function errorName(code: number): string {
  return ERROR_NAMES[code] ?? "UNKNOWN";
}

export class OpsletError extends Error {
  public readonly code: number;
  public readonly msg: string;
  public readonly op?: string;
  public readonly errorName: string;

  constructor(code: number, msg: string, op?: string) {
    const ename = errorName(code);
    const detail = op ? `${op}: [${code} ${ename}] ${msg}` : `[${code} ${ename}] ${msg}`;
    super(detail);
    this.name = "OpsletError";
    this.code = code;
    this.msg = msg;
    this.op = op;
    this.errorName = ename;
  }
}

export class ProtocolError extends OpsletError {
  constructor(msg: string, code: number = ErrorCode.BAD_REQUEST) {
    super(code, msg);
    this.name = "ProtocolError";
  }
}

let msgSeq = 0;

export function newMsgId(prefix = "js"): string {
  msgSeq += 1;
  const rand = crypto.randomBytes(4).toString("hex");
  return `${prefix}-${rand}-${msgSeq}`;
}

export function isValidId(id: string): boolean {
  if (typeof id !== "string" || id.length < 1 || id.length > MAX_ID_LEN) {
    return false;
  }
  for (let i = 0; i < id.length; i += 1) {
    const c = id.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) {
      return false;
    }
  }
  return true;
}

export function isValidOp(op: string): boolean {
  if (typeof op !== "string" || op.length < 3 || op.length > MAX_OP_LEN) {
    return false;
  }
  let hasDot = false;
  let prevDot = true;
  for (let i = 0; i < op.length; i += 1) {
    const c = op.charCodeAt(i);
    if (c === 0x2e) {
      if (prevDot || i + 1 === op.length) {
        return false;
      }
      hasDot = true;
      prevDot = true;
    } else if (
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x5f ||
      c === 0x2d
    ) {
      prevDot = false;
    } else {
      return false;
    }
  }
  return hasDot;
}

export function isBinaryFrame(buf: Uint8Array): boolean {
  return buf.length > 0 && buf[0] === FRAME_MAGIC;
}

export function isJsonEnvelope(buf: Uint8Array | string): boolean {
  if (typeof buf === "string") {
    for (let i = 0; i < buf.length; i += 1) {
      const c = buf.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        continue;
      }
      return c === 0x7b;
    }
    return false;
  }
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
      continue;
    }
    return b === 0x7b;
  }
  return false;
}

export interface Frame {
  ver: number;
  flags: number;
  kind: StreamKind;
  streamId: number;
  seq: number;
  payload: Uint8Array;
}

export interface FrameInput {
  ver?: number;
  flags?: number;
  kind: StreamKind;
  streamId: number;
  seq: number;
  payload?: Uint8Array;
}

function validateFrameFields(
  ver: number,
  flags: number,
  kind: number,
  streamId: number,
  seq: number,
  len: number,
): void {
  if (ver !== PROTO_VER) {
    throw new ProtocolError(`unsupported frame version: ${ver}`);
  }
  if (!Number.isInteger(flags) || flags < 0 || flags > FLAG_MASK || (flags & ~FLAG_MASK) !== 0) {
    const repr =
      typeof flags === "number" && Number.isInteger(flags)
        ? `0x${flags.toString(16)}`
        : String(flags);
    throw new ProtocolError(`unknown frame flags: ${repr}`);
  }
  if (!Number.isInteger(kind) || kind < StreamKind.STDOUT || kind > StreamKind.FILE_ACK) {
    const repr =
      typeof kind === "number" && Number.isInteger(kind)
        ? `0x${kind.toString(16)}`
        : String(kind);
    throw new ProtocolError(`invalid stream frame kind: ${repr}`);
  }
  if (!Number.isInteger(streamId) || streamId <= 0 || streamId > 0xffffffff) {
    throw new ProtocolError(`invalid stream_id: ${streamId}`);
  }
  if (!Number.isInteger(seq) || seq < 0 || seq > 0xffffffff) {
    throw new ProtocolError(`invalid seq: ${seq}`);
  }
  if (!Number.isInteger(len) || len < 0 || len > MAX_FRAME_PAYLOAD) {
    throw new ProtocolError(`frame payload length out of range: ${len}`);
  }
  if (kind === StreamKind.FILE_ACK && len !== 0) {
    throw new ProtocolError(`FILE_ACK frame must have len == 0, got ${len}`);
  }
}

export function encodeFrameHeader(frame: FrameInput): Buffer {
  const ver = frame.ver ?? PROTO_VER;
  const flags = frame.flags ?? 0;
  const payloadLen = frame.payload ? frame.payload.byteLength : 0;
  validateFrameFields(ver, flags, frame.kind, frame.streamId, frame.seq, payloadLen);

  const out = Buffer.allocUnsafe(FRAME_HDR_SIZE);
  out[0] = FRAME_MAGIC;
  out[1] = ((ver & 0x0f) << 4) | (flags & 0x0f);
  out[2] = frame.kind & 0xff;
  out[3] = 0x00;
  out.writeUInt32BE(frame.streamId >>> 0, 4);
  out.writeUInt32BE(frame.seq >>> 0, 8);
  out.writeUInt32BE(payloadLen >>> 0, 12);
  return out;
}

export function encodeFrame(frame: FrameInput): Buffer {
  const hdr = encodeFrameHeader(frame);
  if (!frame.payload || frame.payload.byteLength === 0) {
    return hdr;
  }
  const body = Buffer.isBuffer(frame.payload)
    ? frame.payload
    : Buffer.from(frame.payload.buffer, frame.payload.byteOffset, frame.payload.byteLength);
  return Buffer.concat([hdr, body]);
}

export function decodeFrameOne(input: Uint8Array): Frame {
  if (input.byteLength < FRAME_HDR_SIZE) {
    throw new ProtocolError(`truncated frame header: ${input.byteLength} bytes`);
  }
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const magic = view.getUint8(0);
  if (magic !== FRAME_MAGIC) {
    throw new ProtocolError(`invalid frame magic: 0x${magic.toString(16)}`);
  }
  const verFlags = view.getUint8(1);
  const ver = (verFlags >> 4) & 0x0f;
  const flags = verFlags & 0x0f;
  const kind = view.getUint8(2);
  const streamId = view.getUint32(4, false);
  const seq = view.getUint32(8, false);
  const len = view.getUint32(12, false);
  validateFrameFields(ver, flags, kind, streamId, seq, len);

  const bodyLen = input.byteLength - FRAME_HDR_SIZE;
  if (bodyLen < len) {
    throw new ProtocolError(`truncated frame payload: expected ${len} bytes, got ${bodyLen}`);
  }
  if (bodyLen > len) {
    throw new ProtocolError(`unexpected trailing bytes after frame: ${bodyLen - len} bytes`);
  }
  const payload =
    len > 0
      ? Buffer.from(input.subarray(FRAME_HDR_SIZE, FRAME_HDR_SIZE + len))
      : Buffer.alloc(0);
  return {
    ver,
    flags,
    kind: kind as StreamKind,
    streamId,
    seq,
    payload,
  };
}

interface ParsedFrameHeader {
  ver: number;
  flags: number;
  kind: StreamKind;
  streamId: number;
  seq: number;
  len: number;
}

const EMPTY_BUF = Buffer.alloc(0);

export class FrameDecoder {
  private chunks: Buffer[] = [];
  private headIdx = 0;
  private headOffset = 0;
  private bufferedBytes = 0;
  private pendingHdr: ParsedFrameHeader | null = null;
  private readonly hdrBuf: Buffer = Buffer.allocUnsafe(FRAME_HDR_SIZE);

  get pendingBytes(): number {
    return this.bufferedBytes;
  }

  reset(): void {
    this.chunks = [];
    this.headIdx = 0;
    this.headOffset = 0;
    this.bufferedBytes = 0;
    this.pendingHdr = null;
  }

  private peekHeader(dest: Buffer): void {
    let remaining = FRAME_HDR_SIZE;
    let destOffset = 0;
    let idx = this.headIdx;
    let off = this.headOffset;
    while (remaining > 0) {
      const cur = this.chunks[idx];
      const avail = cur.length - off;
      const take = remaining < avail ? remaining : avail;
      cur.copy(dest, destOffset, off, off + take);
      destOffset += take;
      remaining -= take;
      idx += 1;
      off = 0;
    }
  }

  private consumeBytes(count: number, dest: Buffer | null): void {
    let remaining = count;
    let destOffset = 0;
    while (remaining > 0) {
      const cur = this.chunks[this.headIdx];
      const avail = cur.length - this.headOffset;
      const take = remaining < avail ? remaining : avail;
      if (dest !== null) {
        cur.copy(dest, destOffset, this.headOffset, this.headOffset + take);
        destOffset += take;
      }
      this.headOffset += take;
      this.bufferedBytes -= take;
      remaining -= take;
      if (this.headOffset === cur.length) {
        this.chunks[this.headIdx] = EMPTY_BUF;
        this.headIdx += 1;
        this.headOffset = 0;
      }
    }
    if (this.bufferedBytes === 0) {
      this.chunks = [];
      this.headIdx = 0;
      this.headOffset = 0;
    } else if (this.headIdx >= 1024 && this.headIdx * 2 >= this.chunks.length) {
      this.chunks = this.chunks.slice(this.headIdx);
      this.headIdx = 0;
    }
  }

  feed(chunk: Uint8Array): Frame[] {
    let pushedView: Buffer | null = null;
    if (chunk.byteLength > 0) {
      pushedView = Buffer.isBuffer(chunk)
        ? chunk
        : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      this.chunks.push(pushedView);
      this.bufferedBytes += pushedView.length;
    }

    const frames: Frame[] = [];

    while (this.bufferedBytes >= FRAME_HDR_SIZE) {
      if (this.pendingHdr === null) {
        this.peekHeader(this.hdrBuf);
        const magic = this.hdrBuf[0];
        if (magic !== FRAME_MAGIC) {
          this.reset();
          throw new ProtocolError(`invalid frame magic: 0x${magic.toString(16)}`);
        }
        const verFlags = this.hdrBuf[1];
        const ver = (verFlags >> 4) & 0x0f;
        const flags = verFlags & 0x0f;
        const kind = this.hdrBuf[2];
        const streamId = this.hdrBuf.readUInt32BE(4);
        const seq = this.hdrBuf.readUInt32BE(8);
        const len = this.hdrBuf.readUInt32BE(12);

        try {
          validateFrameFields(ver, flags, kind, streamId, seq, len);
        } catch (err) {
          this.reset();
          throw err;
        }
        this.pendingHdr = {
          ver,
          flags,
          kind: kind as StreamKind,
          streamId,
          seq,
          len,
        };
      }

      const hdr = this.pendingHdr;
      if (this.bufferedBytes < FRAME_HDR_SIZE + hdr.len) {
        break;
      }

      this.consumeBytes(FRAME_HDR_SIZE, null);
      const payload = hdr.len > 0 ? Buffer.allocUnsafe(hdr.len) : Buffer.alloc(0);
      if (hdr.len > 0) {
        this.consumeBytes(hdr.len, payload);
      }
      this.pendingHdr = null;
      frames.push({
        ver: hdr.ver,
        flags: hdr.flags,
        kind: hdr.kind,
        streamId: hdr.streamId,
        seq: hdr.seq,
        payload,
      });
    }

    if (pushedView !== null && this.bufferedBytes > 0) {
      const lastIdx = this.chunks.length - 1;
      if (this.chunks[lastIdx] === pushedView) {
        if (lastIdx === this.headIdx && this.headOffset > 0) {
          this.chunks[lastIdx] = Buffer.from(pushedView.subarray(this.headOffset));
          this.headOffset = 0;
        } else {
          this.chunks[lastIdx] = Buffer.from(pushedView);
        }
      }
    }

    return frames;
  }
}

export type EnvelopeType = "req" | "resp" | "event";

export interface EnvelopeError {
  code: number;
  msg: string;
}

export interface Envelope {
  v: number;
  id: string;
  type: EnvelopeType;
  op: string;
  ts?: number;
  data?: Record<string, unknown>;
  err?: EnvelopeError | null;
}

export function validateEnvelope(env: unknown): Envelope {
  if (!env || typeof env !== "object" || Array.isArray(env)) {
    throw new ProtocolError("envelope must be a JSON object");
  }
  const obj = env as Record<string, unknown>;
  if (typeof obj.v !== "number" || !Number.isInteger(obj.v) || obj.v !== PROTO_VER) {
    throw new ProtocolError(`unsupported envelope version: ${String(obj.v)}`);
  }
  if (typeof obj.id !== "string" || !isValidId(obj.id)) {
    throw new ProtocolError(`invalid envelope id: ${String(obj.id)}`);
  }
  if (obj.type !== "req" && obj.type !== "resp" && obj.type !== "event") {
    throw new ProtocolError(`invalid envelope type: ${String(obj.type)}`);
  }
  if (typeof obj.op !== "string" || !isValidOp(obj.op)) {
    throw new ProtocolError(`invalid envelope op: ${String(obj.op)}`);
  }
  if (
    obj.ts !== undefined &&
    obj.ts !== null &&
    (typeof obj.ts !== "number" || !Number.isSafeInteger(obj.ts))
  ) {
    throw new ProtocolError("envelope.ts must be a safe integer");
  }
  if (
    obj.data !== undefined &&
    obj.data !== null &&
    (typeof obj.data !== "object" || Array.isArray(obj.data))
  ) {
    throw new ProtocolError("envelope.data must be a JSON object");
  }
  if (obj.err !== undefined && obj.err !== null) {
    if (obj.type !== "resp") {
      throw new ProtocolError("envelope.err is only allowed on type 'resp'");
    }
    if (obj.data !== undefined && obj.data !== null) {
      throw new ProtocolError("envelope cannot contain both 'data' and 'err'");
    }
    if (typeof obj.err !== "object" || Array.isArray(obj.err)) {
      throw new ProtocolError("envelope.err must be a JSON object");
    }
    const errObj = obj.err as Record<string, unknown>;
    if (
      typeof errObj.code !== "number" ||
      !Number.isInteger(errObj.code) ||
      errObj.code <= 0 ||
      errObj.code > 0x7fffffff
    ) {
      throw new ProtocolError("envelope.err.code must be a positive integer");
    }
    if (typeof errObj.msg !== "string") {
      throw new ProtocolError("envelope.err.msg must be a string");
    }
  }
  return {
    v: obj.v,
    id: obj.id,
    type: obj.type,
    op: obj.op,
    ts: (obj.ts ?? undefined) as number | undefined,
    data: (obj.data ?? undefined) as Record<string, unknown> | undefined,
    err: (obj.err ?? undefined) as EnvelopeError | undefined,
  };
}

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function parseEnvelope(raw: string | Uint8Array): Envelope {
  let text: string;
  try {
    text = typeof raw === "string" ? raw : UTF8_DECODER.decode(raw);
  } catch (err) {
    throw new ProtocolError(`invalid UTF-8 in JSON envelope: ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new ProtocolError(`malformed JSON envelope: ${(err as Error).message}`);
  }
  return validateEnvelope(parsed);
}

export function serializeEnvelope(env: Envelope): string {
  const checked = validateEnvelope(env);
  const out: Record<string, unknown> = {
    v: checked.v,
    id: checked.id,
    type: checked.type,
    op: checked.op,
  };
  if (checked.ts !== undefined) {
    out.ts = checked.ts;
  }
  if (checked.data !== undefined) {
    out.data = checked.data;
  }
  if (checked.err !== undefined && checked.err !== null) {
    out.err = checked.err;
  }
  return JSON.stringify(out);
}

export function makeReqEnvelope(
  op: string,
  data: Record<string, unknown> = {},
  id?: string,
): Envelope {
  return validateEnvelope({
    v: PROTO_VER,
    id: id ?? newMsgId(),
    type: "req",
    op,
    ts: Date.now(),
    data,
  });
}

export function makeRespOkEnvelope(
  id: string,
  op: string,
  data: Record<string, unknown> = {},
): Envelope {
  return validateEnvelope({
    v: PROTO_VER,
    id,
    type: "resp",
    op,
    ts: Date.now(),
    data,
  });
}

export function makeRespErrEnvelope(
  id: string,
  op: string,
  code: number,
  msg: string,
): Envelope {
  return validateEnvelope({
    v: PROTO_VER,
    id,
    type: "resp",
    op,
    ts: Date.now(),
    err: { code, msg },
  });
}

export function makeEventEnvelope(
  op: string,
  data: Record<string, unknown> = {},
  id?: string,
): Envelope {
  return validateEnvelope({
    v: PROTO_VER,
    id: id ?? newMsgId("ev"),
    type: "event",
    op,
    ts: Date.now(),
    data,
  });
}
