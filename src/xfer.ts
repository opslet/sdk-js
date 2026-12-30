// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";

import type { StreamMux } from "./mux.js";
import {
  ErrorCode,
  FLAG_ACK,
  FLAG_EOF,
  FLAG_ERR,
  type Frame,
  type FrameInput,
  OpsletError,
  StreamKind,
} from "./protocol.js";
import { ctEqual, monoMs } from "./sec.js";

export type FileSource =
  | string
  | Uint8Array
  | Buffer
  | Readable
  | AsyncIterable<Uint8Array | Buffer | string>;
export type FileTarget = string | Writable;
export type ProgressCallback = (transferred: number, total?: number) => void | Promise<void>;
export type SendFrameFn = (frame: FrameInput) => Promise<void>;
export type SendEventFn = (op: string, data: Record<string, unknown>) => Promise<void>;

export const DEFAULT_STREAM_CHUNK_SIZE = 65536;
export const DEFAULT_STREAM_SEGMENT_SIZE = 4 * 1024 * 1024;
export const DEFAULT_STREAM_WINDOW = 16;
export const STREAM_ACK_DELAY_MS = 200;

export const TRANSIENT_NET_ERROR_CODES = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "ETIMEDOUT",
  "EPIPE",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "ENETDOWN",
  "EHOSTDOWN",
  "ENETRESET",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EAI_FAIL",
  "ESHUTDOWN",
  "ERR_SOCKET_CLOSED",
  "ERR_SOCKET_CONNECTION_TIMEOUT",
  "ERR_STREAM_PREMATURE_CLOSE",
  "ERR_STREAM_DESTROYED",
  "ERR_STREAM_WRITE_AFTER_END",
  "ERR_HTTP_SOCKET_ASSIGNED",
  "ERR_SSL_UNEXPECTED_EOF_WHILE_READING",
]);

const nonRecoverableTransfers = new WeakSet<object>();

export interface FileTransferResult {
  size: number;
  sha256?: string;
  xferId?: string;
  resumeId?: string;
}

export function validateSha256Hex(value: string): string {
  const s = value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, "invalid sha256: expected 64 hex chars");
  }
  return s;
}

const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;

export function normalizeChunkSize(
  rawChunkSize?: number,
  fallback = DEFAULT_STREAM_CHUNK_SIZE,
): number {
  const value = rawChunkSize ?? fallback;
  return Number.isFinite(value) ? Math.max(4096, Math.min(65536, Math.trunc(value))) : fallback;
}

function validateSegmentSize(
  raw: number | undefined,
  fallback = DEFAULT_STREAM_SEGMENT_SIZE,
): number {
  if (raw === undefined) {
    return fallback;
  }
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) {
    throw new OpsletError(
      ErrorCode.BAD_REQUEST,
      "invalid segmentSize: expected finite positive integer",
    );
  }
  return Math.max(65536, raw);
}

function validateAckInterval(raw: number | undefined, fallback = 1): number {
  if (raw === undefined) {
    return fallback;
  }
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) {
    throw new OpsletError(
      ErrorCode.BAD_REQUEST,
      "invalid ackInterval: expected finite positive integer",
    );
  }
  return raw;
}

function validateStartOffset(raw: number | undefined): number {
  if (raw === undefined) {
    return 0;
  }
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw new OpsletError(
      ErrorCode.BAD_REQUEST,
      "invalid startOffset: expected non-negative integer",
    );
  }
  return raw;
}

function validateXferId(raw: unknown, op: string): string {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, `invalid xfer_id in ${op} reply`, op);
  }
  return raw;
}

function validateStreamId(raw: unknown, mux: StreamMux, op: string): number {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw <= 0 ||
    raw > 0xffffffff
  ) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, `invalid stream_id in ${op} reply`, op);
  }
  if (mux.hasStreamConsumer(raw)) {
    throw new OpsletError(ErrorCode.CONFLICT, `duplicate stream_id: ${raw}`, op);
  }
  return raw;
}

function parsePositiveIntField(
  raw: unknown,
  name: string,
  fallback: number,
  op: string,
): number {
  if (raw === undefined) {
    return fallback;
  }
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, `invalid ${name} in ${op} reply`, op);
  }
  return raw;
}

function parseNonNegativeIntField(
  raw: unknown,
  name: string,
  fallback: number,
  op: string,
): number {
  if (raw === undefined) {
    return fallback;
  }
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, `invalid ${name} in ${op} reply`, op);
  }
  return raw;
}

function parseOptionalNonNegativeIntField(
  raw: unknown,
  name: string,
  op: string,
): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, `invalid ${name} in ${op} reply`, op);
  }
  return raw;
}

export async function statLocalSource(
  localSrc: FileSource,
): Promise<{ totalSize?: number; mtimeMs: number }> {
  if (typeof localSrc === "string") {
    const st = await fsp.stat(localSrc);
    if (!st.isFile()) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "local source path is not a regular file",
        "file.put",
      );
    }
    return { totalSize: st.size, mtimeMs: Math.trunc(st.mtimeMs) };
  }
  if (localSrc instanceof Uint8Array) {
    return { totalSize: localSrc.byteLength, mtimeMs: 0 };
  }
  return { totalSize: undefined, mtimeMs: 0 };
}

export async function stageStreamToTemp(
  source: Readable | AsyncIterable<Uint8Array | Buffer | string>,
  prefix = ".opslet-stage-",
): Promise<{ tmpPath: string; size: number; mtimeMs: number }> {
  const tmpPath = path.join(os.tmpdir(), `${prefix}${crypto.randomBytes(6).toString("hex")}.tmp`);
  let size = 0;
  const fh = await fsp.open(tmpPath, "wx", 0o600);
  let fhClosed = false;
  try {
    for await (const chunk of source) {
      const buf = Buffer.isBuffer(chunk)
        ? chunk
        : chunk instanceof Uint8Array
          ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)
          : Buffer.from(chunk);
      if (buf.length === 0) continue;
      let off = 0;
      while (off < buf.length) {
        const { bytesWritten } = await fh.write(buf, off, buf.length - off);
        if (bytesWritten <= 0) {
          throw new OpsletError(
            ErrorCode.INTERNAL_ERROR,
            "short write to staging temp file",
            "file.put",
          );
        }
        off += bytesWritten;
      }
      size += buf.length;
    }
    const st = await fh.stat();
    await fh.close();
    fhClosed = true;
    return { tmpPath, size, mtimeMs: Math.trunc(st.mtimeMs) };
  } catch (err) {
    if (!fhClosed) {
      await fh.close().catch(() => {});
    }
    await fsp.unlink(tmpPath).catch(() => {});
    throw err;
  }
}

export async function hashFileStreaming(
  filePath: string,
): Promise<{ size: number; sha256: string }> {
  const hash = crypto.createHash("sha256");
  let size = 0;
  await new Promise<void>((resolve, reject) => {
    const rs = fs.createReadStream(filePath, { highWaterMark: 65536 });
    rs.on("data", (chunk: string | Buffer) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      hash.update(buf);
      size += buf.length;
    });
    rs.on("error", reject);
    rs.on("end", resolve);
  });
  return { size, sha256: hash.digest("hex") };
}

function makeTmpPath(finalPath: string): string {
  const dir = path.dirname(finalPath);
  const base = path.basename(finalPath);
  const tag = crypto.randomBytes(5).toString("hex");
  return path.join(dir, `.${base}.opslet.${tag}.tmp`);
}

export class AtomicFileWriter {
  private readonly finalPath?: string;
  private tmpPath?: string;
  private fh?: fsp.FileHandle;
  private readonly writable?: Writable;
  private closed = false;
  private committed = false;
  private writePos = 0;
  public bytesWritten = 0;

  private constructor(
    opts: { finalPath?: string; tmpPath?: string; fh?: fsp.FileHandle; writable?: Writable },
  ) {
    this.finalPath = opts.finalPath;
    this.tmpPath = opts.tmpPath;
    this.fh = opts.fh;
    this.writable = opts.writable;
  }

  get isSeekable(): boolean {
    return Boolean(this.finalPath);
  }

  get isClosed(): boolean {
    return this.closed;
  }

  static async create(target: FileTarget): Promise<AtomicFileWriter> {
    if (typeof target === "string") {
      const dir = path.dirname(target);
      await fsp.mkdir(dir, { recursive: true });
      const tmpPath = makeTmpPath(target);
      const fh = await fsp.open(tmpPath, "wx+", 0o600);
      return new AtomicFileWriter({ finalPath: target, tmpPath, fh });
    }
    return new AtomicFileWriter({ writable: target });
  }

  static deferred(target: FileTarget): AtomicFileWriter {
    if (typeof target === "string") {
      return new AtomicFileWriter({ finalPath: target });
    }
    return new AtomicFileWriter({ writable: target });
  }

  private async ensureOpen(): Promise<void> {
    if (!this.finalPath || this.fh) {
      return;
    }
    const dir = path.dirname(this.finalPath);
    await fsp.mkdir(dir, { recursive: true });
    const tmpPath = makeTmpPath(this.finalPath);
    const fh = await fsp.open(tmpPath, "wx+", 0o600);
    this.tmpPath = tmpPath;
    this.fh = fh;
  }

  async truncateAndSeek(offset: number): Promise<void> {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "file writer already closed");
    }
    if (!this.finalPath) {
      throw new OpsletError(ErrorCode.NOT_SUPPORTED, "writable stream target is not seekable");
    }
    if (!this.fh) {
      if (offset === 0) {
        this.writePos = 0;
        this.bytesWritten = 0;
        return;
      }
      await this.ensureOpen();
    }
    await this.fh!.truncate(offset);
    this.writePos = offset;
    this.bytesWritten = offset;
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "file writer already closed");
    }
    if (data.byteLength === 0) {
      return;
    }
    const buf = Buffer.isBuffer(data)
      ? data
      : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    if (this.finalPath && !this.fh) {
      await this.ensureOpen();
    }
    if (this.fh) {
      let off = 0;
      while (off < buf.length) {
        const { bytesWritten } = await this.fh.write(buf, off, buf.length - off, this.writePos);
        if (bytesWritten <= 0) {
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "short write to temp file");
        }
        off += bytesWritten;
        this.writePos += bytesWritten;
      }
    } else if (this.writable) {
      const target = this.writable;
      if (target.destroyed || target.writableEnded) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "writable target stream is closed");
      }
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        let writeDone = false;
        let writeReturned = false;
        let ok = false;
        const onDrain = () => {
          cleanup();
          resolve();
        };
        const onError = (err: Error) => {
          cleanup();
          reject(err);
        };
        const onClose = () => {
          cleanup();
          reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "writable target closed prematurely"));
        };
        const cleanup = () => {
          if (settled) return;
          settled = true;
          target.off("drain", onDrain);
          target.off("error", onError);
          target.off("close", onClose);
        };
        target.once("error", onError);
        target.once("close", onClose);
        try {
          ok = target.write(buf, (err) => {
            if (err) {
              onError(err);
            } else {
              writeDone = true;
              if (writeReturned && ok) {
                cleanup();
                resolve();
              }
            }
          });
        } catch (err) {
          onError(err as Error);
          return;
        }
        writeReturned = true;
        if (!settled) {
          if (ok) {
            if (writeDone) {
              cleanup();
              resolve();
            }
          } else {
            target.once("drain", onDrain);
          }
        }
      });
    }
    this.bytesWritten += buf.length;
  }

  async commit(): Promise<FileTransferResult> {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "file writer already closed");
    }
    try {
      if (this.finalPath && !this.fh) {
        await this.ensureOpen();
      }
      if (this.fh) {
        await this.fh.close();
        this.fh = undefined;
      }
      this.closed = true;
      if (this.tmpPath && this.finalPath) {
        await fsp.rename(this.tmpPath, this.finalPath);
        this.committed = true;
      }
      return { size: this.bytesWritten };
    } catch (err) {
      await this.abort();
      throw err;
    }
  }

  private async removeTmp(): Promise<void> {
    if (this.tmpPath && !this.committed) {
      const p = this.tmpPath;
      this.tmpPath = undefined;
      try {
        await fsp.unlink(p);
      } catch {
        // ignore missing temp file
      }
    }
  }

  async abort(): Promise<void> {
    if (this.fh) {
      try {
        await this.fh.close();
      } catch {
        // ignore
      }
      this.fh = undefined;
    }
    this.closed = true;
    await this.removeTmp();
  }
}

export class SlidingWindowSender {
  public readonly streamId: number;
  public readonly xferId: string;
  public readonly chunkSize: number;
  public readonly segmentSize: number;
  public readonly window: number;
  public readonly startOffset: number;
  public confirmedOffset: number;
  private readonly ackTimeoutMs: number;
  private readonly sendEvent?: SendEventFn;

  private nextSeq = 0;
  private lastAckedSeq = -1;
  private lastAckedSegIdx: number;
  private ackWaiters: Array<() => void> = [];
  private error?: OpsletError;
  private doneResolved = false;
  public remoteDone = false;
  public remoteAborted = false;
  private doneResolve!: (data: Record<string, unknown>) => void;
  private doneReject!: (err: Error) => void;
  private readonly donePromise: Promise<Record<string, unknown>>;

  constructor(
    streamId: number,
    xferId: string,
    chunkSize: number,
    window: number,
    ackTimeoutMs = 30000,
    opts?: {
      segmentSize?: number;
      startOffset?: number;
      sendEvent?: SendEventFn;
    },
  ) {
    this.streamId = streamId;
    this.xferId = xferId;
    this.chunkSize = normalizeChunkSize(chunkSize, DEFAULT_STREAM_CHUNK_SIZE);
    this.segmentSize = validateSegmentSize(opts?.segmentSize, DEFAULT_STREAM_SEGMENT_SIZE);
    this.window = Number.isFinite(window) ? Math.max(1, Math.trunc(window)) : DEFAULT_STREAM_WINDOW;
    this.startOffset = validateStartOffset(opts?.startOffset);
    this.confirmedOffset = this.startOffset;
    this.lastAckedSegIdx = Math.floor(this.startOffset / this.segmentSize) - 1;
    this.ackTimeoutMs = ackTimeoutMs;
    this.sendEvent = opts?.sendEvent;
    this.donePromise = new Promise<Record<string, unknown>>((resolve, reject) => {
      this.doneResolve = resolve;
      this.doneReject = reject;
    });
    this.donePromise.catch(() => {});
  }

  private wakeAckWaiters(): void {
    const list = this.ackWaiters;
    this.ackWaiters = [];
    for (const fn of list) {
      fn();
    }
  }

  private fail(err: OpsletError): void {
    if (!this.error) {
      this.error = err;
    }
    if (!this.doneResolved) {
      this.doneResolved = true;
      this.doneReject(err);
    }
    this.wakeAckWaiters();
  }

  onAck(frame: Frame): void {
    if ((frame.flags & FLAG_ERR) !== 0) {
      this.fail(new OpsletError(ErrorCode.INTERNAL_ERROR, "remote peer rejected file chunk"));
      return;
    }
    if (frame.seq > this.lastAckedSeq) {
      this.lastAckedSeq = frame.seq;
    }
    this.wakeAckWaiters();
  }

  onSegAck(data: Record<string, unknown>): void {
    if (typeof data.seg_idx === "number" && data.seg_idx > this.lastAckedSegIdx) {
      this.lastAckedSegIdx = data.seg_idx;
    }
    if (typeof data.confirmed_offset === "number" && data.confirmed_offset > this.confirmedOffset) {
      this.confirmedOffset = data.confirmed_offset;
    }
    this.wakeAckWaiters();
  }

  onDone(data: Record<string, unknown>): void {
    this.remoteDone = true;
    if (!this.doneResolved) {
      this.doneResolved = true;
      this.doneResolve(data);
    }
    this.wakeAckWaiters();
  }

  onAbort(data: Record<string, unknown>): void {
    this.remoteAborted = true;
    const code = typeof data.code === "number" ? data.code : ErrorCode.INTERNAL_ERROR;
    const reason = typeof data.reason === "string" ? data.reason : "transfer aborted";
    this.fail(new OpsletError(code, reason, "file.abort"));
  }

  onDisconnect(reason = "connection closed during file transfer"): void {
    this.fail(new OpsletError(ErrorCode.INTERNAL_ERROR, reason));
  }

  private async waitWindow(curSegIdx: number): Promise<void> {
    let deadline = monoMs() + this.ackTimeoutMs;
    let prevAckedSeq = this.lastAckedSeq;
    let prevAckedSeg = this.lastAckedSegIdx;
    while (
      this.nextSeq - this.lastAckedSeq > this.window ||
      (this.sendEvent && curSegIdx - this.lastAckedSegIdx > 2)
    ) {
      if (this.error) {
        throw this.error;
      }
      if (this.doneResolved) {
        break;
      }
      if (this.lastAckedSeq > prevAckedSeq || this.lastAckedSegIdx > prevAckedSeg) {
        prevAckedSeq = this.lastAckedSeq;
        prevAckedSeg = this.lastAckedSegIdx;
        deadline = monoMs() + this.ackTimeoutMs;
      }
      const remainingMs = deadline - monoMs();
      if (remainingMs <= 0) {
        const err = new OpsletError(ErrorCode.TIMEOUT, "timed out waiting for FILE_ACK");
        this.fail(err);
        throw err;
      }
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          const err = new OpsletError(ErrorCode.TIMEOUT, "timed out waiting for FILE_ACK");
          this.fail(err);
          reject(err);
        }, remainingMs);
        this.ackWaiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    if (this.error) {
      throw this.error;
    }
  }

  async send(
    source: FileSource,
    sendFrame: SendFrameFn,
    totalSize?: number,
    onProgress?: ProgressCallback,
    sourceMeta?: { size?: number; mtimeMs?: number },
  ): Promise<FileTransferResult> {
    nonRecoverableTransfers.delete(this);
    const runLocalIo = async <T>(fn: () => Promise<T>): Promise<T> => {
      try {
        return await fn();
      } catch (err) {
        nonRecoverableTransfers.add(this);
        throw err;
      }
    };
    let sentBytes = this.startOffset;
    let segIdx = Math.floor(this.startOffset / this.segmentSize);
    let segStart = this.startOffset;
    let segBytes = 0;
    let segHash = crypto.createHash("sha256");

    const emitChunk = async (chunk: Uint8Array, isEof: boolean): Promise<void> => {
      await this.waitWindow(segIdx);
      const seq = this.nextSeq;
      this.nextSeq += 1;
      if (chunk.byteLength > 0) {
        segHash.update(chunk);
        sentBytes += chunk.byteLength;
        segBytes += chunk.byteLength;
      }
      await sendFrame({
        kind: StreamKind.FILE_CHUNK,
        streamId: this.streamId,
        seq,
        flags: isEof ? FLAG_EOF : 0,
        payload: chunk,
      });
      if (this.sendEvent && (segBytes >= this.segmentSize || isEof)) {
        const shaHex = segHash.digest("hex");
        await this.sendEvent("file.seg.hash", {
          xfer_id: this.xferId,
          stream_id: this.streamId,
          seg_idx: segIdx,
          offset: segStart,
          len: segBytes,
          sha256: shaHex,
          eof: isEof,
        });
        if (!isEof) {
          segIdx += 1;
          segStart = sentBytes;
          segBytes = 0;
          segHash = crypto.createHash("sha256");
        }
      }
      if (onProgress && (chunk.byteLength > 0 || isEof)) {
        await runLocalIo(async () => {
          await onProgress(sentBytes, totalSize);
        });
      }
    };

    if (source instanceof Uint8Array) {
      const len = source.byteLength;
      totalSize = totalSize ?? len;
      if (this.startOffset > len) {
        throw new OpsletError(
          ErrorCode.BAD_REQUEST,
          `resume offset ${this.startOffset} exceeds source size ${len}`,
          "file.put",
        );
      }
      if (len === 0 || this.startOffset >= len) {
        await emitChunk(Buffer.alloc(0), true);
      } else {
        let pos = this.startOffset;
        while (pos < len) {
          const segRem = this.segmentSize - segBytes;
          const step = Math.min(this.chunkSize, segRem, len - pos);
          const end = pos + step;
          await emitChunk(source.subarray(pos, end), end >= len);
          pos = end;
        }
      }
    } else if (typeof source === "string") {
      const fh = await runLocalIo(() => fsp.open(source, "r"));
      try {
        const st0 = await runLocalIo(() => fh.stat());
        const fileLen = sourceMeta?.size ?? totalSize ?? st0.size;
        totalSize = fileLen;
        if (this.startOffset > fileLen) {
          throw new OpsletError(
            ErrorCode.BAD_REQUEST,
            `resume offset ${this.startOffset} exceeds source size ${fileLen}`,
            "file.put",
          );
        }
        if (fileLen === 0 || this.startOffset >= fileLen) {
          if (
            st0.size !== fileLen ||
            (sourceMeta?.mtimeMs && Math.trunc(st0.mtimeMs) !== sourceMeta.mtimeMs)
          ) {
            throw new OpsletError(
              ErrorCode.CONFLICT,
              "local source file modified during upload",
              "file.put",
            );
          }
          await emitChunk(Buffer.alloc(0), true);
        } else {
          const ioBuf = Buffer.allocUnsafe(this.chunkSize);
          let filePos = this.startOffset;
          while (filePos < fileLen) {
            const segRem = this.segmentSize - segBytes;
            const want = Math.min(this.chunkSize, segRem, fileLen - filePos);
            const { bytesRead } = await runLocalIo(() => fh.read(ioBuf, 0, want, filePos));
            if (bytesRead <= 0) {
              throw new OpsletError(
                ErrorCode.CONFLICT,
                "local source file truncated during upload",
                "file.put",
              );
            }
            filePos += bytesRead;
            const isEof = filePos >= fileLen;
            if (isEof) {
              const stEnd = await runLocalIo(() => fh.stat());
              if (
                stEnd.size !== fileLen ||
                (sourceMeta?.mtimeMs && Math.trunc(stEnd.mtimeMs) !== sourceMeta.mtimeMs)
              ) {
                throw new OpsletError(
                  ErrorCode.CONFLICT,
                  "local source file modified during upload",
                  "file.put",
                );
              }
            }
            await emitChunk(Buffer.from(ioBuf.subarray(0, bytesRead)), isEof);
          }
        }
      } finally {
        await fh.close();
      }
    } else {
      if (this.startOffset > 0) {
        throw new OpsletError(
          ErrorCode.BAD_REQUEST,
          `cannot resume non-seekable upload source at offset ${this.startOffset}`,
          "file.put",
        );
      }
      let pending = Buffer.alloc(0);
      let emittedAny = false;
      for await (const rawChunk of source) {
        const buf = Buffer.isBuffer(rawChunk)
          ? rawChunk
          : rawChunk instanceof Uint8Array
            ? Buffer.from(rawChunk.buffer, rawChunk.byteOffset, rawChunk.byteLength)
            : Buffer.from(rawChunk);
        if (buf.length === 0) continue;
        pending = pending.length === 0 ? buf : Buffer.concat([pending, buf]);
        while (pending.length > 0) {
          const segRem = this.segmentSize - segBytes;
          const step = Math.min(this.chunkSize, segRem);
          if (pending.length <= step) {
            break;
          }
          const slice = pending.subarray(0, step);
          pending = pending.subarray(step);
          emittedAny = true;
          await emitChunk(slice, false);
        }
      }
      if (pending.length > 0 || !emittedAny) {
        while (pending.length > 0) {
          const segRem = this.segmentSize - segBytes;
          const step = Math.min(this.chunkSize, segRem);
          if (pending.length <= step) {
            await emitChunk(pending, true);
            pending = Buffer.alloc(0);
          } else {
            const slice = pending.subarray(0, step);
            pending = pending.subarray(step);
            await emitChunk(slice, false);
          }
        }
        if (!emittedAny && segBytes === 0 && sentBytes === this.startOffset) {
          await emitChunk(Buffer.alloc(0), true);
        }
      }
    }

    const doneData = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new OpsletError(ErrorCode.TIMEOUT, "timed out waiting for file.done"));
      }, this.ackTimeoutMs);
      this.donePromise.then(
        (d) => {
          clearTimeout(timer);
          resolve(d);
        },
        (e) => {
          clearTimeout(timer);
          reject(e);
        },
      );
    });

    const remoteSize = doneData.size;
    if (
      typeof remoteSize !== "number" ||
      !Number.isSafeInteger(remoteSize) ||
      remoteSize < 0
    ) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "invalid or missing size in file.done event",
      );
    }
    if (remoteSize !== sentBytes) {
      throw new OpsletError(
        ErrorCode.CHECKSUM_MISMATCH,
        `remote size mismatch: expected ${sentBytes}, got ${remoteSize}`,
      );
    }

    return { size: sentBytes, xferId: this.xferId };
  }
}

interface PendingSegHash {
  segIdx: number;
  offset: number;
  len: number;
  sha256: string;
  eof: boolean;
}

export class StreamFileReceiver {
  public readonly streamId: number;
  public readonly xferId: string;
  public readonly expectedSize?: number;
  public readonly expectedMtimeMs?: number;
  public readonly segmentSize: number;
  public readonly ackInterval: number;
  public confirmedOffset: number;
  private readonly sendAck?: SendFrameFn;
  private readonly sendEvent?: SendEventFn;
  private readonly onProgress?: ProgressCallback;
  private readonly idleTimeoutMs: number;
  private readonly autoAbortWriter: boolean;
  private readonly writer: AtomicFileWriter;

  private expectedSeq = 0;
  private segIdx: number;
  private rxSegIdx: number;
  private segStartOffset: number;
  private segBytesReceived = 0;
  private segHash = crypto.createHash("sha256");
  private readonly completedSegs = new Map<number, PendingSegHash>();
  private readonly pendingSegHashes = new Map<number, PendingSegHash>();
  private finalSegVerified = false;

  private unackedChunks = 0;
  private lastRxSeq = -1;
  private ackTimer?: ReturnType<typeof setTimeout>;

  private eofReceived = false;
  private doneData?: Record<string, unknown>;
  private finished = false;
  public remoteDone = false;
  public remoteAborted = false;
  private finishResolve!: (res: FileTransferResult) => void;
  private finishReject!: (err: unknown) => void;
  private readonly finishPromise: Promise<FileTransferResult>;
  private idleTimer?: ReturnType<typeof setTimeout>;
  private abortingErr?: OpsletError;
  private writeChain: Promise<void> = Promise.resolve();

  private constructor(
    writer: AtomicFileWriter,
    opts: {
      streamId: number;
      xferId: string;
      expectedSize?: number;
      expectedMtimeMs?: number;
      startOffset?: number;
      segmentSize?: number;
      ackInterval?: number;
      sendAck?: SendFrameFn;
      sendEvent?: SendEventFn;
      onProgress?: ProgressCallback;
      idleTimeoutMs?: number;
      autoAbortWriter?: boolean;
    },
  ) {
    this.writer = writer;
    this.streamId = opts.streamId;
    this.xferId = opts.xferId;
    this.expectedSize = opts.expectedSize;
    this.expectedMtimeMs = opts.expectedMtimeMs;
    this.segmentSize = validateSegmentSize(opts.segmentSize, DEFAULT_STREAM_SEGMENT_SIZE);
    this.ackInterval = validateAckInterval(opts.ackInterval, 1);
    const startOff = validateStartOffset(opts.startOffset);
    this.confirmedOffset = startOff;
    const initSeg = Math.floor(startOff / this.segmentSize);
    this.segIdx = initSeg;
    this.rxSegIdx = initSeg;
    this.segStartOffset = startOff;
    this.sendAck = opts.sendAck;
    this.sendEvent = opts.sendEvent;
    this.onProgress = opts.onProgress;
    this.idleTimeoutMs = opts.idleTimeoutMs ?? 30000;
    this.autoAbortWriter = opts.autoAbortWriter ?? true;

    this.finishPromise = new Promise<FileTransferResult>((resolve, reject) => {
      this.finishResolve = resolve;
      this.finishReject = reject;
    });
    this.finishPromise.catch(() => {});
    this.resetIdleTimer();
  }

  static fromWriter(
    writer: AtomicFileWriter,
    opts: {
      streamId: number;
      xferId: string;
      expectedSize?: number;
      expectedMtimeMs?: number;
      startOffset?: number;
      segmentSize?: number;
      ackInterval?: number;
      sendAck?: SendFrameFn;
      sendEvent?: SendEventFn;
      onProgress?: ProgressCallback;
      idleTimeoutMs?: number;
      autoAbortWriter?: boolean;
    },
  ): StreamFileReceiver {
    return new StreamFileReceiver(writer, opts);
  }

  static async create(
    target: FileTarget,
    opts: {
      streamId: number;
      xferId: string;
      expectedSize?: number;
      expectedMtimeMs?: number;
      startOffset?: number;
      segmentSize?: number;
      ackInterval?: number;
      sendAck?: SendFrameFn;
      sendEvent?: SendEventFn;
      onProgress?: ProgressCallback;
      idleTimeoutMs?: number;
      autoAbortWriter?: boolean;
    },
  ): Promise<StreamFileReceiver> {
    const writer = await AtomicFileWriter.create(target);
    return new StreamFileReceiver(writer, opts);
  }

  private resetIdleTimer(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
    }
    if (this.finished || this.abortingErr) {
      return;
    }
    this.idleTimer = setTimeout(() => {
      void this.failExternal(new OpsletError(ErrorCode.TIMEOUT, "file transfer idle timeout"));
    }, this.idleTimeoutMs);
  }

  private clearTimers(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
    if (this.ackTimer) {
      clearTimeout(this.ackTimer);
      this.ackTimer = undefined;
    }
  }

  private async flushAck(isEof: boolean): Promise<void> {
    if (this.ackTimer) {
      clearTimeout(this.ackTimer);
      this.ackTimer = undefined;
    }
    if (!this.sendAck || this.lastRxSeq < 0 || (!isEof && this.unackedChunks === 0)) {
      return;
    }
    const seq = this.lastRxSeq;
    this.unackedChunks = 0;
    await this.sendAck({
      kind: StreamKind.FILE_ACK,
      streamId: this.streamId,
      seq,
      flags: FLAG_ACK | (isEof ? FLAG_EOF : 0),
    });
  }

  private async failLocked(err: unknown): Promise<void> {
    if (this.finished) {
      return;
    }
    this.finished = true;
    this.clearTimers();
    if (this.autoAbortWriter) {
      await this.writer.abort();
    }
    this.finishReject(err);
  }

  private failExternal(err: OpsletError): Promise<void> {
    if (this.finished || this.abortingErr) {
      return this.writeChain;
    }
    this.abortingErr = err;
    this.clearTimers();
    this.writeChain = this.writeChain
      .catch(() => {})
      .then(async () => {
        await this.failLocked(err);
      });
    return this.writeChain;
  }

  private async tryVerifySegment(): Promise<void> {
    while (!this.finished && !this.abortingErr) {
      const cs = this.completedSegs.get(this.segIdx);
      const pend = this.pendingSegHashes.get(this.segIdx);
      if (!cs || !pend) {
        break;
      }
      if (
        pend.offset !== cs.offset ||
        pend.len !== cs.len ||
        pend.eof !== cs.eof ||
        !ctEqual(cs.sha256, pend.sha256.toLowerCase())
      ) {
        await this.failLocked(
          new OpsletError(ErrorCode.CHECKSUM_MISMATCH, `segment ${this.segIdx} SHA-256 mismatch`),
        );
        return;
      }

      this.completedSegs.delete(this.segIdx);
      this.pendingSegHashes.delete(this.segIdx);
      this.confirmedOffset = cs.offset + cs.len;

      if (cs.eof && this.expectedSize !== undefined && this.confirmedOffset !== this.expectedSize) {
        await this.failLocked(
          new OpsletError(
            ErrorCode.CHECKSUM_MISMATCH,
            `size mismatch: expected ${this.expectedSize}, got ${this.confirmedOffset}`,
          ),
        );
        return;
      }

      if (this.sendEvent) {
        try {
          await this.sendEvent("file.seg.ack", {
            xfer_id: this.xferId,
            stream_id: this.streamId,
            seg_idx: this.segIdx,
            confirmed_offset: this.confirmedOffset,
          });
        } catch {
          // best effort
        }
      }

      this.segIdx += 1;
      if (cs.eof) {
        this.finalSegVerified = true;
        try {
          await this.flushAck(true);
        } catch (err) {
          await this.failLocked(
            new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              `failed to send EOF FILE_ACK: ${(err as Error).message}`,
            ),
          );
          return;
        }
        break;
      }
    }

    await this.tryComplete();
  }

  private async tryComplete(): Promise<void> {
    if (
      this.finished ||
      this.abortingErr ||
      !this.eofReceived ||
      !this.doneData ||
      !this.finalSegVerified ||
      this.completedSegs.size > 0 ||
      this.confirmedOffset !== this.writer.bytesWritten
    ) {
      return;
    }
    if (this.expectedSize !== undefined && this.writer.bytesWritten !== this.expectedSize) {
      await this.failLocked(
        new OpsletError(
          ErrorCode.CHECKSUM_MISMATCH,
          `size mismatch: expected ${this.expectedSize}, got ${this.writer.bytesWritten}`,
        ),
      );
      return;
    }
    if (
      this.expectedMtimeMs !== undefined &&
      this.expectedMtimeMs > 0 &&
      typeof this.doneData.mtime_ms === "number" &&
      this.doneData.mtime_ms > 0 &&
      this.doneData.mtime_ms !== this.expectedMtimeMs
    ) {
      await this.failLocked(
        new OpsletError(ErrorCode.CONFLICT, "remote source file modified during download"),
      );
      return;
    }
    try {
      this.clearTimers();
      const res = await this.writer.commit();
      res.xferId = this.xferId;
      this.finished = true;
      this.finishResolve(res);
    } catch (err) {
      nonRecoverableTransfers.add(this);
      await this.failLocked(err);
    }
  }

  onChunk(frame: Frame): Promise<void> {
    this.writeChain = this.writeChain
      .catch(() => {})
      .then(async () => {
        if (this.finished || this.abortingErr) {
          return;
        }
        this.resetIdleTimer();

        if (frame.kind !== StreamKind.FILE_CHUNK) {
          if (this.sendAck) {
            try {
              await this.sendAck({
                kind: StreamKind.FILE_ACK,
                streamId: this.streamId,
                seq: frame.seq,
                flags: FLAG_ERR,
              });
            } catch {
              // ignore
            }
          }
          await this.failLocked(
            new OpsletError(
              ErrorCode.BAD_REQUEST,
              `unexpected frame kind: expected FILE_CHUNK, got ${frame.kind}`,
            ),
          );
          return;
        }

        if ((frame.flags & FLAG_ERR) !== 0) {
          const msg =
            frame.payload.byteLength > 0
              ? Buffer.from(frame.payload).toString("utf8")
              : "stream error";
          await this.failLocked(new OpsletError(ErrorCode.INTERNAL_ERROR, msg));
          return;
        }

        if (this.eofReceived) {
          if (this.sendAck) {
            try {
              await this.sendAck({
                kind: StreamKind.FILE_ACK,
                streamId: this.streamId,
                seq: frame.seq,
                flags: FLAG_ERR,
              });
            } catch {
              // ignore
            }
          }
          await this.failLocked(
            new OpsletError(ErrorCode.BAD_REQUEST, "chunk received after EOF"),
          );
          return;
        }

        if (frame.seq !== this.expectedSeq) {
          if (this.sendAck) {
            try {
              await this.sendAck({
                kind: StreamKind.FILE_ACK,
                streamId: this.streamId,
                seq: frame.seq,
                flags: FLAG_ERR,
              });
            } catch {
              // ignore
            }
          }
          await this.failLocked(
            new OpsletError(
              ErrorCode.BAD_REQUEST,
              `out-of-order chunk seq: expected ${this.expectedSeq}, got ${frame.seq}`,
            ),
          );
          return;
        }

        if (this.segBytesReceived + frame.payload.byteLength > this.segmentSize) {
          await this.failLocked(
            new OpsletError(ErrorCode.BAD_REQUEST, "chunk crosses segment boundary"),
          );
          return;
        }

        if (
          this.expectedSize !== undefined &&
          this.writer.bytesWritten + frame.payload.byteLength > this.expectedSize
        ) {
          await this.failLocked(
            new OpsletError(
              ErrorCode.CHECKSUM_MISMATCH,
              `file stream exceeded expected size (${this.expectedSize} bytes)`,
            ),
          );
          return;
        }

        try {
          if (frame.payload.byteLength > 0) {
            await this.writer.write(frame.payload);
            this.segHash.update(frame.payload);
            this.segBytesReceived += frame.payload.byteLength;
          }
        } catch (err) {
          nonRecoverableTransfers.add(this);
          await this.failLocked(err);
          return;
        }

        if (this.finished || this.abortingErr) {
          return;
        }

        this.expectedSeq += 1;
        if (this.onProgress) {
          try {
            await this.onProgress(this.writer.bytesWritten, this.expectedSize);
          } catch (err) {
            nonRecoverableTransfers.add(this);
            await this.failLocked(err);
            return;
          }
        }

        if (this.finished || this.abortingErr) {
          return;
        }

        const isEof = (frame.flags & FLAG_EOF) !== 0;
        let segCompleted = false;
        if (isEof || this.segBytesReceived >= this.segmentSize) {
          if (this.completedSegs.size >= 8) {
            await this.failLocked(
              new OpsletError(ErrorCode.BAD_REQUEST, "too many unverified segments"),
            );
            return;
          }
          const actualSha = this.segHash.digest("hex");
          this.completedSegs.set(this.rxSegIdx, {
            segIdx: this.rxSegIdx,
            offset: this.segStartOffset,
            len: this.segBytesReceived,
            sha256: actualSha,
            eof: isEof,
          });
          this.rxSegIdx += 1;
          this.segStartOffset = this.writer.bytesWritten;
          this.segBytesReceived = 0;
          this.segHash = crypto.createHash("sha256");
          segCompleted = true;
        }

        this.lastRxSeq = frame.seq;
        this.unackedChunks += 1;
        if (this.sendAck) {
          try {
            if (isEof || segCompleted || this.unackedChunks >= this.ackInterval) {
              await this.flushAck(false);
            } else if (!this.ackTimer) {
              this.ackTimer = setTimeout(() => {
                this.ackTimer = undefined;
                this.writeChain = this.writeChain
                  .catch(() => {})
                  .then(async () => {
                    if (!this.finished && !this.abortingErr) {
                      try {
                        await this.flushAck(false);
                      } catch (err) {
                        await this.failLocked(
                          new OpsletError(
                            ErrorCode.INTERNAL_ERROR,
                            `failed to flush FILE_ACK: ${(err as Error).message}`,
                          ),
                        );
                      }
                    }
                  })
                  .catch(() => {});
              }, STREAM_ACK_DELAY_MS);
            }
          } catch (err) {
            await this.failLocked(
              new OpsletError(
                ErrorCode.INTERNAL_ERROR,
                `failed to send FILE_ACK: ${(err as Error).message}`,
              ),
            );
            return;
          }
        }

        if (isEof) {
          this.eofReceived = true;
        }
        if (segCompleted) {
          await this.tryVerifySegment();
        }
      });
    return this.writeChain;
  }

  onSegHash(data: Record<string, unknown>): void {
    this.writeChain = this.writeChain
      .catch(() => {})
      .then(async () => {
        if (this.finished || this.abortingErr) {
          return;
        }
        this.resetIdleTimer();
        const rawSegIdx = data.seg_idx;
        const rawOffset = data.offset;
        const rawLen = data.len;
        const rawSha = data.sha256;
        const rawEof = data.eof;
        if (
          typeof rawSegIdx !== "number" ||
          !Number.isSafeInteger(rawSegIdx) ||
          rawSegIdx < 0 ||
          typeof rawOffset !== "number" ||
          !Number.isSafeInteger(rawOffset) ||
          rawOffset < 0 ||
          typeof rawLen !== "number" ||
          !Number.isSafeInteger(rawLen) ||
          rawLen < 0 ||
          typeof rawSha !== "string" ||
          !SHA256_HEX_RE.test(rawSha) ||
          (rawEof !== undefined && typeof rawEof !== "boolean")
        ) {
          await this.failLocked(
            new OpsletError(ErrorCode.BAD_REQUEST, "malformed file.seg.hash event"),
          );
          return;
        }
        const segIdx = rawSegIdx;
        const offset = rawOffset;
        const len = rawLen;
        const sha256 = rawSha;
        const eof = rawEof ?? false;
        if (
          len > this.segmentSize ||
          (this.expectedSize !== undefined &&
            (offset > this.expectedSize || len > this.expectedSize - offset))
        ) {
          await this.failLocked(
            new OpsletError(ErrorCode.BAD_REQUEST, "malformed file.seg.hash event"),
          );
          return;
        }
        if (segIdx < this.segIdx) {
          return;
        }
        if (!this.pendingSegHashes.has(segIdx) && this.pendingSegHashes.size >= 8) {
          await this.failLocked(
            new OpsletError(ErrorCode.BAD_REQUEST, "too many pending segment hashes"),
          );
          return;
        }
        this.pendingSegHashes.set(segIdx, { segIdx, offset, len, sha256, eof });
        await this.tryVerifySegment();
      })
      .catch(() => {});
  }

  onDone(data: Record<string, unknown>): void {
    this.remoteDone = true;
    this.writeChain = this.writeChain
      .catch(() => {})
      .then(async () => {
        if (this.finished || this.abortingErr) {
          return;
        }
        this.resetIdleTimer();
        this.doneData = data;
        await this.tryComplete();
      })
      .catch(() => {});
  }

  onAbort(data: Record<string, unknown>): void {
    this.remoteAborted = true;
    const code = typeof data.code === "number" ? data.code : ErrorCode.INTERNAL_ERROR;
    const reason = typeof data.reason === "string" ? data.reason : "transfer aborted";
    void this.failExternal(new OpsletError(code, reason, "file.abort"));
  }

  onDisconnect(reason = "connection closed during file transfer"): void {
    void this.failExternal(new OpsletError(ErrorCode.INTERNAL_ERROR, reason));
  }

  abort(reason = "transfer cancelled"): Promise<void> {
    return this.failExternal(new OpsletError(ErrorCode.INTERNAL_ERROR, reason));
  }

  async wait(): Promise<FileTransferResult> {
    return this.finishPromise;
  }
}

export type StreamXferRpcFn = (
  op: string,
  data: Record<string, unknown>,
  opts?: { timeoutMs?: number; onReply?: (data: Record<string, unknown>) => void },
) => Promise<Record<string, unknown>>;

export interface StreamPutContext {
  mux: StreamMux;
  rpc: StreamXferRpcFn;
  sendFrame: SendFrameFn;
  sendEvent: SendEventFn;
  sendFileAbort: (xferId: string, streamId: number, reason: string, resumeId?: string) => Promise<void>;
  ensureConnected?: () => Promise<void>;
  shouldRetry?: () => boolean;
}

function isTransientStreamTransportError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  const code = (err as NodeJS.ErrnoException).code;
  if (typeof code === "string") {
    return TRANSIENT_NET_ERROR_CODES.has(code);
  }
  const msg = err.message.toLowerCase();
  return (
    msg.includes("websocket is not open") ||
    msg.includes("opening handshake has timed out") ||
    msg.includes("ws handshake failed") ||
    msg.includes("socket hang up") ||
    msg.includes("connection closed")
  );
}

function isRecoverableStreamError(err: unknown): boolean {
  if (err instanceof OpsletError) {
    if (
      err.code === ErrorCode.TIMEOUT ||
      err.code === ErrorCode.CHECKSUM_MISMATCH ||
      err.code === ErrorCode.INTERNAL_ERROR
    ) {
      return true;
    }
    if (err.code === ErrorCode.BAD_REQUEST) {
      if (err.op === "file.put.init" || err.op === "file.get.init") {
        return false;
      }
      const lower = err.msg.toLowerCase();
      return (
        lower.includes("out-of-order") ||
        lower.includes("crosses segment boundary") ||
        lower.includes("too many unverified") ||
        lower.includes("too many pending segment")
      );
    }
    return false;
  }
  return isTransientStreamTransportError(err);
}

const STREAM_MAX_CONSECUTIVE_FAILS = 10;

export async function putFileViaStream(
  localSrc: FileSource,
  remotePath: string,
  opts: {
    mode?: number;
    overwrite: boolean;
    chunkSize: number;
    segmentSize?: number;
    window?: number;
    resumeId?: string;
    ackTimeoutMs: number;
    onProgress?: ProgressCallback;
  },
  ctx: StreamPutContext,
): Promise<FileTransferResult> {
  const { totalSize, mtimeMs } = await statLocalSource(localSrc);
  const reqSegmentSize = validateSegmentSize(opts.segmentSize, DEFAULT_STREAM_SEGMENT_SIZE);
  const seekable = typeof localSrc === "string" || localSrc instanceof Uint8Array;
  const maxConsecFails = seekable ? STREAM_MAX_CONSECUTIVE_FAILS : 1;
  let resumeId = opts.resumeId;
  let negotiatedSegmentSize: number | undefined;
  let consecutiveFailures = 0;
  let bestConfirmed = 0;
  let lastErr: unknown;

  while (true) {
    const effMaxFails = seekable ? (bestConfirmed > 0 ? maxConsecFails : Math.min(3, maxConsecFails)) : 1;
    if (consecutiveFailures > 0) {
      const baseDelay = Math.min(30000, 1000 * (1 << Math.min(5, consecutiveFailures - 1)));
      const delayMs = Math.max(50, Math.min(baseDelay, opts.ackTimeoutMs));
      await new Promise((r) => setTimeout(r, delayMs));
      if (ctx.shouldRetry && !ctx.shouldRetry()) {
        const closedErr = new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "file.put");
        if (resumeId) {
          await Promise.resolve()
            .then(() => ctx.sendFileAbort("", 0, closedErr.message, resumeId))
            .catch(() => {});
        }
        throw closedErr;
      }
      if (ctx.ensureConnected) {
        try {
          await ctx.ensureConnected();
        } catch (connErr) {
          lastErr = connErr;
          consecutiveFailures += 1;
          if (
            (ctx.shouldRetry && !ctx.shouldRetry()) ||
            !isRecoverableStreamError(connErr) ||
            consecutiveFailures >= effMaxFails
          ) {
            if (resumeId) {
              const reason =
                (connErr instanceof Error ? connErr.message : String(connErr)) ||
                "transfer aborted: connection lost";
              await Promise.resolve()
                .then(() => ctx.sendFileAbort("", 0, reason, resumeId))
                .catch(() => {});
            }
            throw connErr;
          }
          continue;
        }
      }
    }

    const initReq: Record<string, unknown> = {
      path: remotePath,
      chunk_size: opts.chunkSize,
      segment_size: negotiatedSegmentSize ?? reqSegmentSize,
      window: opts.window ?? DEFAULT_STREAM_WINDOW,
      overwrite: opts.overwrite,
    };
    if (totalSize !== undefined) initReq.size = totalSize;
    if (mtimeMs > 0) initReq.mtime_ms = mtimeMs;
    if (opts.mode !== undefined) initReq.mode = opts.mode;
    if (resumeId) initReq.resume_id = resumeId;

    let sender: SlidingWindowSender | undefined;
    try {
      await ctx.rpc("file.put.init", initReq, {
        timeoutMs: opts.ackTimeoutMs,
        onReply: (data) => {
          const xferId = validateXferId(data.xfer_id, "file.put.init");
          const sid = validateStreamId(data.stream_id, ctx.mux, "file.put.init");
          const respChunkSize = parsePositiveIntField(
            data.chunk_size,
            "chunk_size",
            opts.chunkSize,
            "file.put.init",
          );
          const respWindow = parsePositiveIntField(
            data.window,
            "window",
            opts.window ?? DEFAULT_STREAM_WINDOW,
            "file.put.init",
          );
          const rawSegSize = parsePositiveIntField(
            data.segment_size,
            "segment_size",
            negotiatedSegmentSize ?? reqSegmentSize,
            "file.put.init",
          );
          const effectiveSegmentSize = Math.max(65536, rawSegSize);
          if (
            negotiatedSegmentSize !== undefined &&
            effectiveSegmentSize !== negotiatedSegmentSize
          ) {
            throw new OpsletError(
              ErrorCode.CONFLICT,
              `segment_size changed during resume: expected ${negotiatedSegmentSize}, got ${effectiveSegmentSize}`,
              "file.put.init",
            );
          }
          const startOff = parseNonNegativeIntField(data.offset, "offset", 0, "file.put.init");
          if (!seekable && startOff > 0) {
            throw new OpsletError(
              ErrorCode.BAD_REQUEST,
              `cannot resume non-seekable upload source at offset ${startOff}`,
              "file.put.init",
            );
          }
          if (totalSize !== undefined && startOff > totalSize) {
            throw new OpsletError(
              ErrorCode.BAD_REQUEST,
              `resume offset ${startOff} exceeds source size ${totalSize}`,
              "file.put.init",
            );
          }
          if (
            startOff > 0 &&
            (totalSize === undefined || startOff < totalSize) &&
            startOff % effectiveSegmentSize !== 0
          ) {
            throw new OpsletError(
              ErrorCode.BAD_REQUEST,
              `resume offset ${startOff} is not aligned to segment_size ${effectiveSegmentSize}`,
              "file.put.init",
            );
          }
          if (typeof data.resume_id === "string" && data.resume_id.length > 0) {
            resumeId = data.resume_id;
          }
          negotiatedSegmentSize = effectiveSegmentSize;
          sender = new SlidingWindowSender(
            sid,
            xferId,
            respChunkSize,
            respWindow,
            opts.ackTimeoutMs,
            {
              segmentSize: effectiveSegmentSize,
              startOffset: startOff,
              sendEvent: ctx.sendEvent,
            },
          );
          ctx.mux.registerSender(sid, sender);
        },
      });
      const snd = sender!;
      await ctx.mux.flushEarly(snd.streamId);
      const res = await snd.send(localSrc, ctx.sendFrame, totalSize, opts.onProgress, {
        size: totalSize,
        mtimeMs,
      });
      if (resumeId) res.resumeId = resumeId;
      return res;
    } catch (err) {
      lastErr = err;
      if (sender && sender.confirmedOffset > bestConfirmed) {
        bestConfirmed = sender.confirmedOffset;
        consecutiveFailures = 0;
      }
      consecutiveFailures += 1;
      const curMaxFails = seekable ? (bestConfirmed > 0 ? maxConsecFails : Math.min(3, maxConsecFails)) : 1;
      const canRetry =
        seekable &&
        Boolean(resumeId) &&
        (!ctx.shouldRetry || ctx.shouldRetry()) &&
        !(sender && nonRecoverableTransfers.has(sender)) &&
        consecutiveFailures < curMaxFails &&
        isRecoverableStreamError(err) &&
        !(err instanceof OpsletError && err.code === ErrorCode.CONFLICT);
      if (!canRetry && ((sender && !sender.remoteAborted && !sender.remoteDone) || resumeId)) {
        await ctx.sendFileAbort(
          sender?.xferId ?? "",
          sender?.streamId ?? 0,
          err instanceof Error ? err.message : String(err),
          resumeId,
        );
      }
      if (!canRetry) {
        throw err;
      }
    } finally {
      if (sender) {
        ctx.mux.unregisterSender(sender.streamId, sender);
      }
    }
  }

  throw lastErr;
}

export interface StreamGetContext {
  mux: StreamMux;
  rpc: StreamXferRpcFn;
  sendAck?: SendFrameFn;
  sendEvent?: SendEventFn;
  sendFileAbort: (xferId: string, streamId: number, reason: string, resumeId?: string) => Promise<void>;
  ensureConnected?: () => Promise<void>;
  shouldRetry?: () => boolean;
}

export async function getFileViaStream(
  remotePath: string,
  localDst: FileTarget,
  opts: {
    chunkSize: number;
    segmentSize?: number;
    window?: number;
    idleTimeoutMs: number;
    onProgress?: ProgressCallback;
  },
  ctx: StreamGetContext,
): Promise<FileTransferResult> {
  const reqSegmentSize = validateSegmentSize(opts.segmentSize, DEFAULT_STREAM_SEGMENT_SIZE);
  const writer = AtomicFileWriter.deferred(localDst);
  const maxConsecFails = writer.isSeekable ? STREAM_MAX_CONSECUTIVE_FAILS : 1;
  let confirmedOffset = 0;
  let expectedSize: number | undefined;
  let expectedMtimeMs: number | undefined;
  let negotiatedSegmentSize: number | undefined;
  let consecutiveFailures = 0;
  let lastErr: unknown;

  try {
    while (true) {
      const attemptStartOffset = confirmedOffset;
      const effMaxFails = writer.isSeekable ? (confirmedOffset > 0 ? maxConsecFails : Math.min(3, maxConsecFails)) : 1;
      if (consecutiveFailures > 0) {
        const baseDelay = Math.min(30000, 1000 * (1 << Math.min(5, consecutiveFailures - 1)));
        const delayMs = Math.max(50, Math.min(baseDelay, opts.idleTimeoutMs));
        await new Promise((r) => setTimeout(r, delayMs));
        if (ctx.shouldRetry && !ctx.shouldRetry()) {
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "file.get");
        }
        if (ctx.ensureConnected) {
          try {
            await ctx.ensureConnected();
          } catch (connErr) {
            lastErr = connErr;
            consecutiveFailures += 1;
            if (
              (ctx.shouldRetry && !ctx.shouldRetry()) ||
              !isRecoverableStreamError(connErr) ||
              consecutiveFailures >= effMaxFails
            ) {
              throw connErr;
            }
            continue;
          }
        }
        await writer.truncateAndSeek(confirmedOffset);
        if (ctx.shouldRetry && !ctx.shouldRetry()) {
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "file.get");
        }
      }
      if (confirmedOffset === 0) {
        expectedSize = undefined;
        expectedMtimeMs = undefined;
        negotiatedSegmentSize = undefined;
      }

      const initReq: Record<string, unknown> = {
        path: remotePath,
        offset: confirmedOffset,
        chunk_size: opts.chunkSize,
        segment_size: negotiatedSegmentSize ?? reqSegmentSize,
        window: opts.window ?? DEFAULT_STREAM_WINDOW,
      };
      if (confirmedOffset > 0 && expectedSize !== undefined) {
        initReq.expected_size = expectedSize;
      }
      if (confirmedOffset > 0 && expectedMtimeMs !== undefined) {
        initReq.expected_mtime_ms = expectedMtimeMs;
      }

      let receiver: StreamFileReceiver | undefined;
      try {
        await ctx.rpc("file.get.init", initReq, {
          timeoutMs: opts.idleTimeoutMs,
          onReply: (data) => {
            const xferId = validateXferId(data.xfer_id, "file.get.init");
            const sid = validateStreamId(data.stream_id, ctx.mux, "file.get.init");
            const respOffset = parseNonNegativeIntField(
              data.offset,
              "offset",
              confirmedOffset,
              "file.get.init",
            );
            if (respOffset !== confirmedOffset) {
              throw new OpsletError(
                ErrorCode.BAD_REQUEST,
                `resume offset mismatch: expected ${confirmedOffset}, got ${respOffset}`,
                "file.get.init",
              );
            }
            const rawSegSize = parsePositiveIntField(
              data.segment_size,
              "segment_size",
              negotiatedSegmentSize ?? reqSegmentSize,
              "file.get.init",
            );
            const effectiveSegmentSize = Math.max(65536, rawSegSize);
            if (
              confirmedOffset > 0 &&
              negotiatedSegmentSize !== undefined &&
              effectiveSegmentSize !== negotiatedSegmentSize
            ) {
              throw new OpsletError(
                ErrorCode.CONFLICT,
                `segment_size changed before resume: expected ${negotiatedSegmentSize}, got ${effectiveSegmentSize}`,
                "file.get.init",
              );
            }
            const ackInterval = parsePositiveIntField(
              data.ack_interval,
              "ack_interval",
              1,
              "file.get.init",
            );
            const respSize = parseOptionalNonNegativeIntField(data.size, "size", "file.get.init");
            let nextExpectedSize = expectedSize;
            if (respSize !== undefined) {
              if (confirmedOffset > 0 && expectedSize !== undefined && respSize !== expectedSize) {
                throw new OpsletError(
                  ErrorCode.CONFLICT,
                  "remote file size changed before resume",
                  "file.get.init",
                );
              }
              if (respOffset > respSize) {
                throw new OpsletError(
                  ErrorCode.BAD_REQUEST,
                  `resume offset ${respOffset} exceeds remote file size ${respSize}`,
                  "file.get.init",
                );
              }
              nextExpectedSize = respSize;
            }
            const respMtime = parseOptionalNonNegativeIntField(
              data.mtime_ms,
              "mtime_ms",
              "file.get.init",
            );
            let nextExpectedMtimeMs = expectedMtimeMs;
            if (respMtime !== undefined) {
              if (
                confirmedOffset > 0 &&
                expectedMtimeMs !== undefined &&
                expectedMtimeMs > 0 &&
                respMtime !== expectedMtimeMs
              ) {
                throw new OpsletError(
                  ErrorCode.CONFLICT,
                  "remote file modified before resume",
                  "file.get.init",
                );
              }
              nextExpectedMtimeMs = respMtime;
            }
            expectedSize = nextExpectedSize;
            expectedMtimeMs = nextExpectedMtimeMs;
            negotiatedSegmentSize = effectiveSegmentSize;
            confirmedOffset = respOffset;
            receiver = StreamFileReceiver.fromWriter(writer, {
              streamId: sid,
              xferId,
              expectedSize,
              expectedMtimeMs,
              startOffset: respOffset,
              segmentSize: effectiveSegmentSize,
              ackInterval,
              sendAck: ctx.sendAck,
              sendEvent: ctx.sendEvent,
              onProgress: opts.onProgress,
              idleTimeoutMs: opts.idleTimeoutMs,
              autoAbortWriter: false,
            });
            ctx.mux.registerReceiver(sid, receiver);
          },
        });
        const rcv = receiver!;
        await ctx.mux.flushEarly(rcv.streamId);
        return await rcv.wait();
      } catch (err) {
        lastErr = err;
        if (receiver) {
          confirmedOffset = receiver.confirmedOffset;
          await receiver.abort("getFile attempt failed");
          if (!receiver.remoteAborted && !receiver.remoteDone) {
            await ctx.sendFileAbort(
              receiver.xferId,
              receiver.streamId,
              err instanceof Error ? err.message : String(err),
            );
          }
        }
        if (confirmedOffset > attemptStartOffset) {
          consecutiveFailures = 0;
        }
        consecutiveFailures += 1;
        const curMaxFails = writer.isSeekable ? (confirmedOffset > 0 ? maxConsecFails : Math.min(3, maxConsecFails)) : 1;
        const canRetry =
          writer.isSeekable &&
          !writer.isClosed &&
          (!ctx.shouldRetry || ctx.shouldRetry()) &&
          !(receiver && nonRecoverableTransfers.has(receiver)) &&
          consecutiveFailures < curMaxFails &&
          isRecoverableStreamError(err) &&
          !(err instanceof OpsletError && err.code === ErrorCode.CONFLICT);
        if (!canRetry) {
          throw err;
        }
      } finally {
        if (receiver) {
          ctx.mux.unregisterReceiver(receiver.streamId, receiver);
        }
      }
    }
    throw lastErr;
  } catch (err) {
    await writer.abort();
    throw err;
  }
}
