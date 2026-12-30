// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import { StringDecoder } from "node:string_decoder";

import type { StreamMux } from "./mux.js";
import {
  ErrorCode,
  FLAG_EOF,
  FLAG_ERR,
  type Frame,
  type FrameInput,
  MAX_FRAME_PAYLOAD,
  OpsletError,
  StreamKind,
} from "./protocol.js";
import type { ProgressCallback, SendFrameFn, StreamXferRpcFn } from "./xfer.js";

export type OutputCallback = (chunk: Uint8Array) => void | Promise<void>;

export interface OutputChunk {
  stream: "stdout" | "stderr";
  data: Buffer;
  readonly text: string;
}

export interface ExecOptions {
  cmd?: string;
  script?: string;
  shell?: string;
  cwd?: string;
  env?: Record<string, string>;
  stdin?: string;
  stdinEof?: boolean;
  timeoutMs?: number;
  onStdout?: OutputCallback;
  onStderr?: OutputCallback;
  /** Whether to buffer stdout/stderr in memory for ExecResult (default true). */
  captureOutput?: boolean;
  /** Optional byte cap on captured output stored in memory for ExecResult. */
  maxOutputBytes?: number;
}

export interface ExecResult {
  taskId: string;
  exitCode: number;
  reason: string;
  stdout: string;
  stderr: string;
  truncated?: boolean;
  durationMs?: number;
}

export interface PutFileOptions {
  mode?: number;
  overwrite?: boolean;
  chunkSize?: number;
  segmentSize?: number;
  window?: number;
  resumeId?: string;
  timeoutMs?: number;
  onProgress?: ProgressCallback;
}

export type ByteRangeOption = string | { start?: number; end?: number };

export interface ExecLogOptions {
  offset?: number;
  limit?: number;
}

export interface GetFileOptions {
  chunkSize?: number;
  segmentSize?: number;
  window?: number;
  timeoutMs?: number;
  onProgress?: ProgressCallback;
  range?: ByteRangeOption;
}

const HTTP_RANGE_RE = /^bytes=(?:(\d+)-(\d*)|-(\d+))$/i;

export function formatByteRange(range: ByteRangeOption): string {
  if (typeof range === "string") {
    const s = range.trim();
    const m = HTTP_RANGE_RE.exec(s);
    if (!m) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "invalid range: expected 'bytes=start-end', 'bytes=start-', or 'bytes=-suffix'",
        "file.get",
      );
    }
    const [, startS, endS, suffixS] = m;
    if (suffixS !== undefined) {
      const suffix = Number(suffixS);
      if (!Number.isSafeInteger(suffix) || suffix <= 0) {
        throw new OpsletError(ErrorCode.BAD_REQUEST, "invalid range suffix length", "file.get");
      }
      return `bytes=-${suffix}`;
    }
    const start = Number(startS);
    if (!Number.isSafeInteger(start) || start < 0) {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "invalid range start", "file.get");
    }
    if (endS) {
      const end = Number(endS);
      if (!Number.isSafeInteger(end) || end < start) {
        throw new OpsletError(ErrorCode.BAD_REQUEST, "invalid range: end < start", "file.get");
      }
      return `bytes=${start}-${end}`;
    }
    return `bytes=${start}-`;
  }

  if (range && typeof range === "object") {
    const { start, end } = range;
    if (start === undefined && end === undefined) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "range object requires at least start or end",
        "file.get",
      );
    }
    if (start === undefined) {
      if (typeof end !== "number" || !Number.isSafeInteger(end) || end <= 0) {
        throw new OpsletError(
          ErrorCode.BAD_REQUEST,
          "range suffix end must be a positive integer",
          "file.get",
        );
      }
      return `bytes=-${end}`;
    }
    if (typeof start !== "number" || !Number.isSafeInteger(start) || start < 0) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "range start must be a non-negative integer",
        "file.get",
      );
    }
    if (end === undefined) {
      return `bytes=${start}-`;
    }
    if (typeof end !== "number" || !Number.isSafeInteger(end) || end < start) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "range end must be an integer >= start",
        "file.get",
      );
    }
    return `bytes=${start}-${end}`;
  }

  throw new OpsletError(
    ErrorCode.BAD_REQUEST,
    "range must be a 'bytes=...' string or { start?, end? } object",
    "file.get",
  );
}

export function normalizeExecLogOptions(options: ExecLogOptions = {}): {
  offset: number;
  limit: number;
} {
  const offset = options.offset ?? 0;
  const limit = options.limit ?? 32768;
  if (
    typeof offset !== "number" ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    typeof limit !== "number" ||
    !Number.isSafeInteger(limit) ||
    limit <= 0
  ) {
    throw new OpsletError(
      ErrorCode.BAD_REQUEST,
      "offset must be an integer >= 0 and limit must be an integer > 0",
      "exec.log",
    );
  }
  return { offset, limit };
}

function makeOutputChunk(
  stream: "stdout" | "stderr",
  data: Buffer,
  decodedText?: string,
): OutputChunk {
  if (decodedText !== undefined) {
    return {
      stream,
      data,
      get text(): string {
        return decodedText;
      },
    };
  }
  return {
    stream,
    data,
    get text(): string {
      return this.data.toString("utf8");
    },
  };
}

const QUEUE_COMPACT_THRESHOLD = 64;

interface RawOutputChunk {
  stream: "stdout" | "stderr";
  data: Buffer;
}

interface OutputSubscriber {
  queue: Array<RawOutputChunk | null>;
  head: number;
  waiter?: () => void;
}

export class RemoteTask {
  public readonly taskId: string;
  public readonly streamId: number;
  private readonly rpcFn: (
    op: string,
    data: Record<string, unknown>,
  ) => Promise<Record<string, unknown>>;
  private readonly sendStdinFrameFn?: (frame: FrameInput) => Promise<void>;
  private readonly onStdout?: OutputCallback;
  private readonly onStderr?: OutputCallback;
  private readonly expectEofFrame: boolean;
  private readonly captureOutput: boolean;
  private readonly maxOutputBytes?: number;

  private stdinSeq = 0;
  private stdinChain: Promise<void> = Promise.resolve();
  private readonly outputChunks: RawOutputChunk[] = [];
  private capturedBytes = 0;
  private outputTruncated = false;

  private readonly outputSubscribers = new Set<OutputSubscriber>();
  private queueClosed = false;

  private eofReceived = false;
  private eofWaiters: Array<() => void> = [];
  private exitData?: Record<string, unknown>;
  private exitWaiters: Array<() => void> = [];
  private error?: OpsletError;
  private result?: ExecResult;
  private pollerPromise?: Promise<void>;
  private pollerStopped = false;
  private pollerAbort?: AbortController;
  private pollerSleepTimer?: ReturnType<typeof setTimeout>;
  private pollerSleepResolve?: () => void;
  private cleanupFn?: () => void;

  constructor(opts: {
    taskId: string;
    streamId: number;
    rpcFn: (op: string, data: Record<string, unknown>) => Promise<Record<string, unknown>>;
    sendStdinFrameFn?: (frame: FrameInput) => Promise<void>;
    onStdout?: OutputCallback;
    onStderr?: OutputCallback;
    expectEofFrame?: boolean;
    captureOutput?: boolean;
    maxOutputBytes?: number;
    onCleanup?: () => void;
  }) {
    this.taskId = opts.taskId;
    this.streamId = opts.streamId;
    this.rpcFn = opts.rpcFn;
    this.sendStdinFrameFn = opts.sendStdinFrameFn;
    this.onStdout = opts.onStdout;
    this.onStderr = opts.onStderr;
    this.expectEofFrame = opts.expectEofFrame ?? true;
    this.captureOutput = opts.captureOutput ?? true;
    this.maxOutputBytes =
      opts.maxOutputBytes !== undefined && Number.isFinite(opts.maxOutputBytes)
        ? Math.max(0, Math.trunc(opts.maxOutputBytes))
        : undefined;
    this.cleanupFn = opts.onCleanup;
  }

  private closeOutputQueues(): void {
    if (this.queueClosed) return;
    this.queueClosed = true;
    for (const sub of this.outputSubscribers) {
      sub.queue.push(null);
      if (sub.waiter) {
        const wake = sub.waiter;
        sub.waiter = undefined;
        wake();
      }
    }
    this.outputSubscribers.clear();
  }

  private recordOutput(stream: "stdout" | "stderr", buf: Buffer): void {
    if (this.queueClosed) return;
    if (this.captureOutput) {
      if (this.maxOutputBytes === undefined) {
        this.outputChunks.push({ stream, data: buf });
        this.capturedBytes += buf.length;
      } else {
        const remaining = this.maxOutputBytes - this.capturedBytes;
        if (remaining > 0) {
          const take = Math.min(remaining, buf.length);
          this.outputChunks.push({
            stream,
            data: take === buf.length ? buf : Buffer.from(buf.subarray(0, take)),
          });
          this.capturedBytes += take;
          if (take < buf.length) {
            this.outputTruncated = true;
          }
        } else {
          this.outputTruncated = true;
        }
      }
    }
    if (this.outputSubscribers.size > 0) {
      const item: RawOutputChunk = { stream, data: buf };
      for (const sub of this.outputSubscribers) {
        sub.queue.push(item);
        if (sub.waiter) {
          const wake = sub.waiter;
          sub.waiter = undefined;
          wake();
        }
      }
    }
  }

  private runCleanup(): void {
    if (this.cleanupFn) {
      const fn = this.cleanupFn;
      this.cleanupFn = undefined;
      fn();
    }
  }

  private markEof(): void {
    if (this.eofReceived) return;
    this.eofReceived = true;
    const list = this.eofWaiters;
    this.eofWaiters = [];
    for (const fn of list) fn();
    if (this.exitData) {
      this.closeOutputQueues();
      this.runCleanup();
    }
  }

  private failTask(err: OpsletError): void {
    this.stopHttpLogPoller();
    if (!this.error) {
      this.error = err;
    }
    this.markEof();
    const list = this.exitWaiters;
    this.exitWaiters = [];
    for (const fn of list) fn();
    this.closeOutputQueues();
    this.runCleanup();
  }

  async onFrame(frame: Frame): Promise<void> {
    if (this.error || this.queueClosed) return;
    if (frame.kind !== StreamKind.STDOUT && frame.kind !== StreamKind.STDERR) {
      return;
    }
    if ((frame.flags & FLAG_ERR) !== 0) {
      const msg =
        frame.payload.byteLength > 0
          ? Buffer.from(frame.payload).toString("utf8")
          : "stream error";
      this.failTask(new OpsletError(ErrorCode.INTERNAL_ERROR, msg));
      return;
    }
    const isEof = (frame.flags & FLAG_EOF) !== 0;
    if (frame.kind === StreamKind.STDOUT) {
      if (frame.payload.byteLength > 0) {
        const buf = Buffer.from(frame.payload);
        this.recordOutput("stdout", buf);
        if (this.onStdout) {
          try {
            await this.onStdout(buf);
          } catch (err) {
            const oerr =
              err instanceof OpsletError
                ? err
                : new OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    `onStdout error: ${err instanceof Error ? err.message : String(err)}`,
                  );
            this.failTask(oerr);
            return;
          }
        }
      }
      if (isEof) {
        this.markEof();
      }
    } else if (frame.kind === StreamKind.STDERR) {
      if (frame.payload.byteLength > 0) {
        const buf = Buffer.from(frame.payload);
        this.recordOutput("stderr", buf);
        if (this.onStderr) {
          try {
            await this.onStderr(buf);
          } catch (err) {
            const oerr =
              err instanceof OpsletError
                ? err
                : new OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    `onStderr error: ${err instanceof Error ? err.message : String(err)}`,
                  );
            this.failTask(oerr);
            return;
          }
        }
      }
      if (isEof) {
        this.markEof();
      }
    }
  }

  onExit(data: Record<string, unknown>): void {
    if (this.exitData) return;
    this.exitData = data;
    const list = this.exitWaiters;
    this.exitWaiters = [];
    for (const fn of list) fn();
    if (!this.expectEofFrame || this.eofReceived) {
      this.closeOutputQueues();
      this.runCleanup();
    }
  }

  private stopHttpLogPoller(): void {
    this.pollerStopped = true;
    if (this.pollerAbort) {
      this.pollerAbort.abort();
      this.pollerAbort = undefined;
    }
    if (this.pollerSleepTimer) {
      clearTimeout(this.pollerSleepTimer);
      this.pollerSleepTimer = undefined;
    }
    if (this.pollerSleepResolve) {
      const fn = this.pollerSleepResolve;
      this.pollerSleepResolve = undefined;
      fn();
    }
  }

  onDisconnect(reason = "connection closed while task running"): void {
    this.stopHttpLogPoller();
    if (!this.exitData && !this.error) {
      this.error = new OpsletError(ErrorCode.INTERNAL_ERROR, reason);
    }
    this.markEof();
    const list = this.exitWaiters;
    this.exitWaiters = [];
    for (const fn of list) fn();
    this.closeOutputQueues();
    this.runCleanup();
  }

  startHttpLogPoller(
    fetchLog: (
      taskId: string,
      offset: number,
      limit: number,
      signal?: AbortSignal,
    ) => Promise<Record<string, unknown>>,
  ): void {
    this.pollerStopped = false;
    const pollerAbort = new AbortController();
    this.pollerAbort = pollerAbort;
    this.pollerPromise = (async () => {
      let offset = 0;
      try {
        while (!this.pollerStopped) {
          const logData = await fetchLog(this.taskId, offset, 32768, pollerAbort.signal);
          if (this.pollerStopped) {
            return;
          }
          const text = typeof logData.data === "string" ? logData.data : "";
          if (text.length > 0) {
            const buf = Buffer.from(text, "utf8");
            this.recordOutput("stdout", buf);
            if (this.onStdout) {
              await this.onStdout(buf);
            }
            if (this.pollerStopped) {
              return;
            }
          }
          if (typeof logData.next_offset === "number") {
            offset = logData.next_offset;
          }
          if (logData.eof === true) {
            let reason = "ok";
            let exitCode = typeof logData.exit_code === "number" ? logData.exit_code : -1;
            try {
              const st = await this.rpcFn("exec.status", { task_id: this.taskId });
              if (this.pollerStopped) {
                return;
              }
              if (typeof st.reason === "string" && st.reason.length > 0) {
                reason = st.reason;
              }
              if (typeof st.exit_code === "number") {
                exitCode = st.exit_code;
              }
            } catch {
              if (this.pollerStopped) {
                return;
              }
            }
            if (this.pollerStopped) {
              return;
            }
            this.markEof();
            this.onExit({
              task_id: this.taskId,
              stream_id: this.streamId,
              exit_code: exitCode,
              reason,
            });
            return;
          }
          if (this.pollerStopped) {
            return;
          }
          await new Promise<void>((resolve) => {
            this.pollerSleepResolve = resolve;
            this.pollerSleepTimer = setTimeout(() => {
              this.pollerSleepTimer = undefined;
              this.pollerSleepResolve = undefined;
              resolve();
            }, 50);
          });
        }
      } catch (err) {
        if (this.pollerStopped) {
          return;
        }
        this.failTask(
          err instanceof OpsletError
            ? err
            : new OpsletError(
                ErrorCode.INTERNAL_ERROR,
                err instanceof Error ? err.message : String(err),
              ),
        );
      } finally {
        if (this.pollerAbort === pollerAbort) {
          this.pollerAbort = undefined;
        }
      }
    })();
  }

  writeStdin(data: string | Uint8Array = "", eof = false): Promise<void> {
    const snapshot =
      typeof data === "string"
        ? data
        : data instanceof Uint8Array
          ? Buffer.from(data)
          : data;
    const next = this.stdinChain.then(() => this.writeStdinImmediate(snapshot, eof));
    this.stdinChain = next.catch(() => {});
    return next;
  }

  private async writeStdinImmediate(data: string | Uint8Array, eof: boolean): Promise<void> {
    let buf: Buffer;
    if (typeof data === "string") {
      if (!data.includes("\0")) {
        await this.rpcFn("exec.stdin", {
          task_id: this.taskId,
          data,
          eof: Boolean(eof),
        });
        return;
      }
      buf = Buffer.from(data, "utf8");
    } else {
      buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
      if (!buf.includes(0)) {
        const decoded = buf.toString("utf8");
        if (Buffer.from(decoded, "utf8").equals(buf)) {
          await this.rpcFn("exec.stdin", {
            task_id: this.taskId,
            data: decoded,
            eof: Boolean(eof),
          });
          return;
        }
      }
    }

    if (!this.sendStdinFrameFn) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "binary or NUL stdin requires a streaming transport",
      );
    }
    if (buf.length === 0) {
      if (eof) {
        const seq = this.stdinSeq;
        this.stdinSeq += 1;
        await this.sendStdinFrameFn({
          kind: StreamKind.STDIN,
          streamId: this.streamId,
          seq,
          flags: FLAG_EOF,
          payload: buf,
        });
      }
      return;
    }
    for (let offset = 0; offset < buf.length; offset += MAX_FRAME_PAYLOAD) {
      const end = Math.min(offset + MAX_FRAME_PAYLOAD, buf.length);
      const isLast = end >= buf.length;
      const seq = this.stdinSeq;
      this.stdinSeq += 1;
      await this.sendStdinFrameFn({
        kind: StreamKind.STDIN,
        streamId: this.streamId,
        seq,
        flags: isLast && eof ? FLAG_EOF : 0,
        payload: buf.subarray(offset, end),
      });
    }
  }

  async kill(): Promise<Record<string, unknown>> {
    return this.rpcFn("exec.kill", { task_id: this.taskId });
  }

  async status(): Promise<Record<string, unknown>> {
    return this.rpcFn("exec.status", { task_id: this.taskId });
  }

  async log(options: ExecLogOptions = {}): Promise<Record<string, unknown>> {
    const { offset, limit } = normalizeExecLogOptions(options);
    return this.rpcFn("exec.log", { task_id: this.taskId, offset, limit });
  }

  async *output(): AsyncGenerator<OutputChunk, void, void> {
    let stdoutDecoder = new StringDecoder("utf8");
    let stderrDecoder = new StringDecoder("utf8");

    const snapshot = this.outputChunks.slice();
    const snapshotTruncated = this.outputTruncated;
    let sub: OutputSubscriber | undefined;
    if (!this.queueClosed) {
      sub = { queue: [], head: 0 };
      this.outputSubscribers.add(sub);
    }

    try {
      for (const chunk of snapshot) {
        const decoder = chunk.stream === "stdout" ? stdoutDecoder : stderrDecoder;
        yield makeOutputChunk(chunk.stream, chunk.data, decoder.write(chunk.data));
      }

      if (sub && snapshotTruncated) {
        const remOut = stdoutDecoder.end();
        stdoutDecoder = new StringDecoder("utf8");
        if (remOut) {
          yield makeOutputChunk("stdout", Buffer.alloc(0), remOut);
        }
        const remErr = stderrDecoder.end();
        stderrDecoder = new StringDecoder("utf8");
        if (remErr) {
          yield makeOutputChunk("stderr", Buffer.alloc(0), remErr);
        }
      }

      if (sub) {
        while (true) {
          if (sub.head >= sub.queue.length) {
            if (this.queueClosed) break;
            await new Promise<void>((resolve) => {
              sub.waiter = resolve;
            });
            continue;
          }
          const item = sub.queue[sub.head];
          sub.queue[sub.head] = null;
          sub.head += 1;
          if (sub.head >= sub.queue.length) {
            sub.queue.length = 0;
            sub.head = 0;
          } else if (
            sub.head >= QUEUE_COMPACT_THRESHOLD &&
            sub.head * 2 >= sub.queue.length
          ) {
            sub.queue.splice(0, sub.head);
            sub.head = 0;
          }
          if (item === undefined) continue;
          if (item === null) break;
          const decoder = item.stream === "stdout" ? stdoutDecoder : stderrDecoder;
          yield makeOutputChunk(item.stream, item.data, decoder.write(item.data));
        }
      }

      const remOut = stdoutDecoder.end();
      if (remOut) {
        yield makeOutputChunk("stdout", Buffer.alloc(0), remOut);
      }
      const remErr = stderrDecoder.end();
      if (remErr) {
        yield makeOutputChunk("stderr", Buffer.alloc(0), remErr);
      }
    } finally {
      if (sub) {
        this.outputSubscribers.delete(sub);
        sub.waiter = undefined;
      }
    }
  }

  async wait(timeoutMs?: number): Promise<ExecResult> {
    if (this.result) {
      return this.result;
    }
    if (!this.exitData && !this.error) {
      await new Promise<void>((resolve, reject) => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        const onDone = () => {
          if (timer) clearTimeout(timer);
          resolve();
        };
        if (timeoutMs !== undefined) {
          timer = setTimeout(() => {
            this.exitWaiters = this.exitWaiters.filter((fn) => fn !== onDone);
            reject(new OpsletError(ErrorCode.TIMEOUT, "timed out waiting for task exit"));
          }, timeoutMs);
        }
        this.exitWaiters.push(onDone);
      });
    }
    try {
      if (this.expectEofFrame && !this.eofReceived && !this.error) {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, 2000);
          this.eofWaiters.push(() => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      this.closeOutputQueues();
      if (this.pollerPromise) {
        await this.pollerPromise;
      }
      if (this.error) {
        throw this.error;
      }
      const ed = this.exitData!;
      const stdoutBufs: Buffer[] = [];
      const stderrBufs: Buffer[] = [];
      for (const chunk of this.outputChunks) {
        if (chunk.stream === "stdout") stdoutBufs.push(chunk.data);
        else stderrBufs.push(chunk.data);
      }
      this.result = {
        taskId: this.taskId,
        exitCode: typeof ed.exit_code === "number" ? ed.exit_code : -1,
        reason: typeof ed.reason === "string" ? ed.reason : "ok",
        stdout: Buffer.concat(stdoutBufs).toString("utf8"),
        stderr: Buffer.concat(stderrBufs).toString("utf8"),
        truncated: this.outputTruncated || undefined,
        durationMs: typeof ed.duration_ms === "number" ? ed.duration_ms : undefined,
      };
      return this.result;
    } finally {
      this.closeOutputQueues();
      this.runCleanup();
    }
  }
}

export function normalizeExecOptions(cmdOrOpts: string | ExecOptions): ExecOptions {
  if (typeof cmdOrOpts === "string") {
    return { cmd: cmdOrOpts };
  }
  return {
    cmd: cmdOrOpts.cmd,
    script: cmdOrOpts.script,
    shell: cmdOrOpts.shell,
    cwd: cmdOrOpts.cwd,
    env: cmdOrOpts.env,
    stdin: cmdOrOpts.stdin,
    stdinEof: cmdOrOpts.stdinEof,
    timeoutMs: cmdOrOpts.timeoutMs,
    onStdout: cmdOrOpts.onStdout,
    onStderr: cmdOrOpts.onStderr,
    captureOutput: cmdOrOpts.captureOutput,
    maxOutputBytes: cmdOrOpts.maxOutputBytes,
  };
}

export function buildExecRunPayload(
  opts: ExecOptions,
  stream: boolean,
  defaultStdinEof: boolean,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    stream,
    stdin_eof: opts.stdinEof ?? defaultStdinEof,
  };
  if (opts.cmd !== undefined) payload.cmd = opts.cmd;
  if (opts.script !== undefined) payload.script = opts.script;
  if (opts.shell !== undefined) payload.shell = opts.shell;
  if (opts.cwd !== undefined) payload.cwd = opts.cwd;
  if (opts.env !== undefined) payload.env = opts.env;
  if (opts.stdin !== undefined) payload.stdin = opts.stdin;
  if (opts.timeoutMs !== undefined) payload.timeout_ms = opts.timeoutMs;
  return payload;
}

export async function spawnStreamTask(
  opts: ExecOptions,
  ctx: {
    mux: StreamMux;
    rpc: StreamXferRpcFn;
    sendStdinFrameFn?: SendFrameFn;
  },
): Promise<RemoteTask> {
  const payload = buildExecRunPayload(opts, true, false);
  let createdTask: RemoteTask | undefined;
  try {
    await ctx.rpc("exec.run", payload, {
      onReply: (data) => {
        const sid = Number(data.stream_id);
        createdTask = new RemoteTask({
          taskId: String(data.task_id),
          streamId: sid,
          rpcFn: (op, d) => ctx.rpc(op, d),
          sendStdinFrameFn: ctx.sendStdinFrameFn,
          onStdout: opts.onStdout,
          onStderr: opts.onStderr,
          expectEofFrame: true,
          captureOutput: opts.captureOutput,
          maxOutputBytes: opts.maxOutputBytes,
          onCleanup: () => {
            ctx.mux.streamTasks.delete(sid);
            ctx.mux.clearEarly(sid);
          },
        });
        ctx.mux.streamTasks.set(sid, createdTask);
      },
    });
    const task = createdTask!;
    await ctx.mux.flushEarly(task.streamId);
    return task;
  } catch (err) {
    if (createdTask) {
      ctx.mux.streamTasks.delete(createdTask.streamId);
      ctx.mux.clearEarly(createdTask.streamId);
    }
    throw err;
  }
}
