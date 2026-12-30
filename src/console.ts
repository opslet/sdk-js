// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import crypto from "node:crypto";
import fsp from "node:fs/promises";

import {
  type ExecLogOptions,
  type ExecOptions,
  type ConfirmReloadResult,
  type ExecResult,
  type GetFileOptions,
  normalizeExecLogOptions,
  normalizeExecOptions,
  normalizeReloadOptions,
  type PutFileOptions,
  type ReloadOptions,
  type ReloadResult,
  type RestartOptions,
  type RestartResult,
  type RemoteTask,
  spawnStreamTask,
} from "./client.js";
import { validateTaskId } from "./httpTransport.js";
import { logWarn, type OpsletLogger } from "./logger.js";
import { type PendingRpc, StreamMux } from "./mux.js";
import {
  decodeFrameOne,
  encodeFrame,
  ErrorCode,
  FrameDecoder,
  type FrameInput,
  makeEventEnvelope,
  makeReqEnvelope,
  OpsletError,
  parseEnvelope,
  ProtocolError,
  serializeEnvelope,
  type Envelope,
  validateEnvelope,
} from "./protocol.js";
import {
  DEFAULT_STREAM_CHUNK_SIZE,
  type FileSource,
  type FileTarget,
  type FileTransferResult,
  getFileViaStream,
  normalizeChunkSize,
  type ProgressCallback,
  putFileViaStream,
  type SlidingWindowSender,
  stageStreamToTemp,
  statLocalSource,
  type StreamFileReceiver,
} from "./xfer.js";

import { HttpNonceCache } from "./sec.js";

export type TransportType = "http" | "ws" | "mqtt";
export type SecretProvider = (
  nodeId: string,
) => string | null | undefined | Promise<string | null | undefined>;
export type EncryptProvider = (nodeId: string) => boolean | Promise<boolean>;
export type NodeEventCallback = (node: NodeHandle) => void | Promise<void>;

const MAX_PENDING_HTTP_MSGS = 256;
const MAX_METADATA_KEYS = 64;
const FILE_ABORT_TIMEOUT_MS = 2000;
const FORBIDDEN_META_KEYS = new Set(["__proto__", "constructor", "prototype", "node_id"]);

function mergeMetadata(
  target: Record<string, unknown>,
  source: Record<string, unknown>,
  canonicalNodeId: string,
): void {
  target.node_id = canonicalNodeId;
  let keyCount = Object.keys(target).length;
  for (const [key, val] of Object.entries(source)) {
    if (FORBIDDEN_META_KEYS.has(key)) {
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(target, key)) {
      target[key] = val;
    } else if (keyCount < MAX_METADATA_KEYS) {
      target[key] = val;
      keyCount += 1;
    }
  }
  target.node_id = canonicalNodeId;
}

export interface ConsoleHubOptions {
  token?: string;
  secretProvider?: SecretProvider;
  /** Default payload encryption flag for all nodes when encryptProvider is not set (default: false). */
  encrypt?: boolean;
  /** Per-node payload encryption policy resolver (takes precedence over encrypt). */
  encryptProvider?: EncryptProvider;
  pollIntervalMs?: number;
  longPollMs?: number;
  rpcTimeoutMs?: number;
  xferTimeoutMs?: number;
  httpOfflineTimeoutMs?: number;
  /** Optional TTL in ms before offline sessions are evicted from memory (0 disables). */
  offlineSessionTtlMs?: number;
  /** Optional maximum number of tracked node sessions (0 disables). */
  maxSessions?: number;
  /** Optional diagnostic logger. */
  logger?: OpsletLogger;
}

export class StagedFile {
  public readonly nodeId: string;
  public readonly xferId: string;
  public readonly streamId: number;
  public readonly totalSize: number;
  public readonly mtimeMs: number;
  public readonly filePath?: string;
  public readonly rawBytes?: Buffer;
  private tempOwned: boolean;
  private activeDownloads = 0;
  private pendingCleanup = false;
  public readonly onProgress?: ProgressCallback;
  public onActivity?: () => void;
  public bytesServed = 0;
  public doneResolve?: (data: Record<string, unknown>) => void;
  public doneReject?: (err: Error) => void;
  public remoteDone = false;
  public remoteAborted = false;

  constructor(opts: {
    nodeId: string;
    xferId: string;
    streamId: number;
    totalSize: number;
    mtimeMs?: number;
    filePath?: string;
    rawBytes?: Buffer;
    tempOwned?: boolean;
    onProgress?: ProgressCallback;
    onActivity?: () => void;
    doneResolve?: (data: Record<string, unknown>) => void;
    doneReject?: (err: Error) => void;
  }) {
    this.nodeId = opts.nodeId;
    this.xferId = opts.xferId;
    this.streamId = opts.streamId;
    this.totalSize = opts.totalSize;
    this.mtimeMs = opts.mtimeMs ?? 0;
    this.filePath = opts.filePath;
    this.rawBytes = opts.rawBytes;
    this.tempOwned = opts.tempOwned ?? false;
    this.onProgress = opts.onProgress;
    this.onActivity = opts.onActivity;
    this.doneResolve = opts.doneResolve;
    this.doneReject = opts.doneReject;
  }

  async streamRange(
    start: number,
    end: number,
    onChunk: (chunk: Buffer) => Promise<boolean>,
    chunkSize = 65536,
  ): Promise<number> {
    let remaining = end - start + 1;
    if (remaining <= 0) {
      return 0;
    }
    let sent = 0;
    if (this.rawBytes) {
      let pos = start;
      while (pos <= end) {
        const chunkEnd = Math.min(pos + chunkSize, end + 1);
        const slice = this.rawBytes.subarray(pos, chunkEnd);
        sent += slice.length;
        const keepGoing = await onChunk(slice);
        if (!keepGoing) break;
        pos = chunkEnd;
      }
      return sent;
    }
    const fh = await fsp.open(this.filePath!, "r");
    try {
      const buf = Buffer.allocUnsafe(Math.min(chunkSize, remaining));
      let filePos = start;
      while (remaining > 0) {
        const want = Math.min(buf.length, remaining);
        const { bytesRead } = await fh.read(buf, 0, want, filePos);
        if (bytesRead <= 0) break;
        filePos += bytesRead;
        remaining -= bytesRead;
        sent += bytesRead;
        const keepGoing = await onChunk(Buffer.from(buf.subarray(0, bytesRead)));
        if (!keepGoing) break;
      }
      return sent;
    } finally {
      await fh.close();
    }
  }

  async checkSourceFresh(): Promise<{ ok: boolean; mtimeMs: number }> {
    if (!this.filePath || this.tempOwned) {
      return { ok: true, mtimeMs: this.mtimeMs };
    }
    try {
      const st = await fsp.stat(this.filePath);
      const curMtime = Math.trunc(st.mtimeMs);
      const ok = st.size === this.totalSize && (this.mtimeMs <= 0 || curMtime === this.mtimeMs);
      return { ok, mtimeMs: curMtime };
    } catch {
      return { ok: false, mtimeMs: 0 };
    }
  }

  acquireDownload(): boolean {
    if (this.pendingCleanup) {
      return false;
    }
    this.activeDownloads += 1;
    return true;
  }

  async releaseDownload(): Promise<void> {
    if (this.activeDownloads > 0) {
      this.activeDownloads -= 1;
    }
    if (this.activeDownloads === 0 && this.pendingCleanup) {
      await this.unlinkTempIfOwned();
    }
  }

  private async unlinkTempIfOwned(): Promise<void> {
    if (this.tempOwned && this.filePath) {
      this.tempOwned = false;
      try {
        await fsp.unlink(this.filePath);
      } catch {
        // ignore
      }
    }
  }

  async cleanup(): Promise<void> {
    this.pendingCleanup = true;
    if (this.activeDownloads === 0) {
      await this.unlinkTempIfOwned();
    }
  }
}

export class NodeSession {
  public nodeId: string;
  public transportType: TransportType;
  public online = true;
  public lastSeenMs: number = Date.now();
  public offlineSinceMs = 0;
  public metadata: Record<string, unknown>;
  public activeTasks = 0;
  public activeXfers = 0;

  public pendingMsgs: Envelope[] = [];
  public pollWaiter?: (cancelled: boolean) => void;
  public pollSeq = 0;
  public onlineNotified = false;

  public sendCtrlFn?: (text: string) => Promise<void>;
  public sendFrameFn?: (frame: FrameInput) => Promise<void>;
  public wsToken?: symbol;
  public wsAuthNodeId?: string;
  public closeWsFn?: (reason?: string) => void | Promise<void>;

  public readonly mux: StreamMux;
  public readonly stagedByXfer = new Map<string, StagedFile>();
  public readonly stagedByStream = new Map<number, StagedFile>();

  constructor(nodeId: string, transportType: TransportType, logger?: OpsletLogger) {
    this.nodeId = nodeId;
    this.transportType = transportType;
    this.metadata = { node_id: nodeId };
    this.mux = new StreamMux({
      logger,
      hasExtraConsumer: (sid) => this.stagedByStream.has(sid),
      deliverExtraEvent: (env) => this.deliverStagedEvent(env),
      failExtraConsumer: (sid, err) => {
        const staged = this.stagedByStream.get(sid);
        if (!staged) return false;
        if (this.stagedByStream.get(sid) === staged) {
          this.stagedByStream.delete(sid);
        }
        if (this.stagedByXfer.get(staged.xferId) === staged) {
          this.stagedByXfer.delete(staged.xferId);
        }
        staged.doneReject?.(err);
        void staged.cleanup();
        return true;
      },
      onFailAll: (err) => {
        for (const staged of this.stagedByXfer.values()) {
          staged.doneReject?.(err);
          void staged.cleanup();
        }
        this.stagedByXfer.clear();
        this.stagedByStream.clear();
      },
    });
  }

  get pendingRpcs(): Map<string, PendingRpc> {
    return this.mux.pendingRpcs;
  }

  get streamTasks(): Map<number, RemoteTask> {
    return this.mux.streamTasks;
  }

  get streamSenders(): Map<number, SlidingWindowSender> {
    return this.mux.streamSenders;
  }

  get streamReceivers(): Map<number, StreamFileReceiver> {
    return this.mux.streamReceivers;
  }

  get earlyFrames(): Map<number, ReturnType<StreamMux["earlyFrames"]["get"]> extends infer T ? NonNullable<T> : never> {
    return this.mux.earlyFrames;
  }

  get earlyEvents(): Map<number, Envelope[]> {
    return this.mux.earlyEvents;
  }

  private deliverStagedEvent(env: Envelope): boolean {
    const data = env.data ?? {};
    const sid = typeof data.stream_id === "number" ? data.stream_id : 0;
    const xferId = typeof data.xfer_id === "string" ? data.xfer_id : "";
    const staged = this.stagedByXfer.get(xferId) ?? this.stagedByStream.get(sid);
    if (!staged) {
      return false;
    }
    if (env.op === "file.done") {
      staged.remoteDone = true;
      staged.doneResolve?.(data);
      return true;
    }
    if (env.op === "file.abort") {
      staged.remoteAborted = true;
      const code = typeof data.code === "number" ? data.code : ErrorCode.INTERNAL_ERROR;
      const reason = typeof data.reason === "string" ? data.reason : "transfer aborted";
      staged.doneReject?.(new OpsletError(code, reason, "file.abort"));
      return true;
    }
    return false;
  }

  touch(): void {
    this.lastSeenMs = Date.now();
    this.online = true;
    this.offlineSinceMs = 0;
  }

  markOffline(): void {
    this.online = false;
    this.onlineNotified = false;
    if (this.offlineSinceMs === 0) {
      this.offlineSinceMs = Date.now();
    }
  }

  enqueueHttpMsg(env: Envelope): void {
    if (this.pendingMsgs.length >= MAX_PENDING_HTTP_MSGS) {
      throw new OpsletError(
        ErrorCode.BUSY,
        `pending reverse HTTP queue full for node ${this.nodeId}`,
      );
    }
    this.pendingMsgs.push(env);
    if (this.pollWaiter) {
      const fn = this.pollWaiter;
      this.pollWaiter = undefined;
      fn(false);
    }
  }

  cancelPollWaiter(): void {
    if (this.pollWaiter) {
      const fn = this.pollWaiter;
      this.pollWaiter = undefined;
      fn(true);
    }
  }

  removeHttpMsg(msgId: string): void {
    if (this.pendingMsgs.length === 0) return;
    this.pendingMsgs = this.pendingMsgs.filter((m) => m.id !== msgId);
  }

  popHttpMsgs(): Envelope[] {
    if (this.pendingMsgs.length === 0) {
      return [];
    }
    const out = this.pendingMsgs;
    this.pendingMsgs = [];
    return out;
  }

  failActive(reason: string): void {
    this.pendingMsgs = [];
    this.mux.failAll(reason);
  }
}

export class NodeHandle {
  private readonly hub: ConsoleHub;
  private readonly session: NodeSession;

  constructor(hub: ConsoleHub, session: NodeSession) {
    this.hub = hub;
    this.session = session;
  }

  get nodeId(): string {
    return this.session.nodeId;
  }

  get transportType(): TransportType {
    return this.session.transportType;
  }

  get online(): boolean {
    return this.session.online;
  }

  get lastSeenMs(): number {
    return this.session.lastSeenMs;
  }

  get metadata(): Record<string, unknown> {
    return { ...this.session.metadata };
  }

  async rpc(
    op: string,
    data: Record<string, unknown> = {},
    opts: { timeoutMs?: number; onReply?: (data: Record<string, unknown>) => void } = {},
  ): Promise<Record<string, unknown>> {
    return this.hub._sendRpc(this.session, op, data, opts);
  }

  async info(): Promise<Record<string, unknown>> {
    return this.rpc("sys.info", {});
  }

  async ping(): Promise<Record<string, unknown>> {
    return this.rpc("sys.ping", {});
  }

  async reload(options: ReloadOptions = {}): Promise<ReloadResult> {
    const norm = normalizeReloadOptions(options);
    const data = await this.rpc(
      "sys.reload",
      { force: norm.force, confirm_timeout_sec: norm.confirm_timeout_sec },
      norm.timeoutMs !== undefined ? { timeoutMs: norm.timeoutMs } : {},
    );
    return {
      ok: Boolean(data.ok),
      reloading: Boolean(data.reloading),
      config_path: typeof data.config_path === "string" ? data.config_path : "",
      confirm_timeout_sec:
        typeof data.confirm_timeout_sec === "number"
          ? data.confirm_timeout_sec
          : norm.confirm_timeout_sec,
      forced: Boolean(data.forced),
      active_tasks: typeof data.active_tasks === "number" ? data.active_tasks : 0,
      active_xfers: typeof data.active_xfers === "number" ? data.active_xfers : 0,
    };
  }

  async confirmReload(options: { timeoutMs?: number } = {}): Promise<ConfirmReloadResult> {
    const data = await this.rpc(
      "sys.reload.confirm",
      {},
      options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {},
    );
    return {
      ok: Boolean(data.ok),
      confirmed: Boolean(data.confirmed),
      reload_count: typeof data.reload_count === "number" ? data.reload_count : 0,
    };
  }

  async restart(options: RestartOptions = {}): Promise<RestartResult> {
    const force = Boolean(options.force ?? false);
    const data = await this.rpc(
      "sys.restart",
      { force },
      options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {},
    );
    return {
      ok: Boolean(data.ok),
      restarting: Boolean(data.restarting),
      mode: typeof data.mode === "string" ? data.mode : "",
      executable: typeof data.executable === "string" ? data.executable : "",
      forced: Boolean(data.forced),
      active_tasks: typeof data.active_tasks === "number" ? data.active_tasks : 0,
      active_xfers: typeof data.active_xfers === "number" ? data.active_xfers : 0,
    };
  }

  async execLog(taskId: string, options: ExecLogOptions = {}): Promise<Record<string, unknown>> {
    const validTaskId = validateTaskId(taskId, "exec.log");
    const { offset, limit } = normalizeExecLogOptions(options);
    return this.rpc("exec.log", { task_id: validTaskId, offset, limit });
  }

  async exec(cmdOrOpts: string | ExecOptions): Promise<ExecResult> {
    const opts = normalizeExecOptions(cmdOrOpts);
    const task = await this.spawn({
      ...opts,
      stdinEof: opts.stdinEof ?? true,
    });
    return task.wait();
  }

  async spawn(cmdOrOpts: string | ExecOptions): Promise<RemoteTask> {
    const opts = normalizeExecOptions(cmdOrOpts);
    if (!opts.cmd && !opts.script) {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "cmd or script is required", "exec.run");
    }
    const s = this.session;
    return spawnStreamTask(opts, {
      mux: s.mux,
      rpc: (op, d, rpcOpts) => this.rpc(op, d, rpcOpts),
      sendStdinFrameFn: s.transportType !== "http" ? s.sendFrameFn : undefined,
    });
  }

  async putFile(
    localSrc: FileSource,
    remotePath: string,
    options: PutFileOptions = {},
  ): Promise<FileTransferResult> {
    const chunkSize = normalizeChunkSize(options.chunkSize, DEFAULT_STREAM_CHUNK_SIZE);
    const segmentSize = options.segmentSize;
    const window = options.window;
    const resumeId = options.resumeId;
    const onProgress = options.onProgress;
    const overwrite = options.overwrite ?? true;
    const timeoutMs = options.timeoutMs;

    if (this.session.transportType === "http") {
      return this.putFileReverseHttp(localSrc, remotePath, {
        mode: options.mode,
        overwrite,
        chunkSize,
        resumeId,
        timeoutMs,
        onProgress,
      });
    }
    return this.putFileStream(localSrc, remotePath, {
      mode: options.mode,
      overwrite,
      chunkSize,
      segmentSize,
      window,
      resumeId,
      timeoutMs,
      onProgress,
    });
  }

  private async putFileReverseHttp(
    localSrc: FileSource,
    remotePath: string,
    opts: {
      mode?: number;
      overwrite: boolean;
      chunkSize: number;
      resumeId?: string;
      timeoutMs?: number;
      onProgress?: ProgressCallback;
    },
  ): Promise<FileTransferResult> {
    const s = this.session;
    let filePath: string | undefined;
    let rawBytes: Buffer | undefined;
    let tempOwned = false;
    let totalSize = 0;
    let mtimeMs = 0;
    let staged: StagedFile | undefined;
    let respResumeId: string | undefined = opts.resumeId;
    let doneData: Record<string, unknown>;
    const idleTimeoutMs = opts.timeoutMs ?? Math.max(this.hub.xferTimeoutMs, 60000);
    let idleTimer: ReturnType<typeof setTimeout> | undefined;
    let doneSettled = false;

    try {
      if (typeof localSrc === "string") {
        filePath = localSrc;
        const st = await statLocalSource(localSrc);
        totalSize = st.totalSize ?? 0;
        mtimeMs = st.mtimeMs;
      } else if (localSrc instanceof Uint8Array) {
        rawBytes = Buffer.isBuffer(localSrc)
          ? localSrc
          : Buffer.from(localSrc.buffer, localSrc.byteOffset, localSrc.byteLength);
        totalSize = rawBytes.length;
      } else {
        const stagedTmp = await stageStreamToTemp(localSrc, ".opslet_stage_");
        filePath = stagedTmp.tmpPath;
        tempOwned = true;
        totalSize = stagedTmp.size;
        mtimeMs = stagedTmp.mtimeMs;
      }

      const initReq: Record<string, unknown> = {
        path: remotePath,
        size: totalSize,
        chunk_size: opts.chunkSize,
        overwrite: opts.overwrite,
      };
      if (mtimeMs > 0) initReq.mtime_ms = mtimeMs;
      if (opts.mode !== undefined) initReq.mode = opts.mode;
      if (opts.resumeId) initReq.resume_id = opts.resumeId;

      let doneResolve!: (data: Record<string, unknown>) => void;
      let doneReject!: (err: Error) => void;
      const donePromise = new Promise<Record<string, unknown>>((resolve, reject) => {
        doneResolve = resolve;
        doneReject = reject;
      });
      donePromise.catch(() => {});

      const settleResolve = (data: Record<string, unknown>) => {
        doneSettled = true;
        if (idleTimer) {
          clearTimeout(idleTimer);
          idleTimer = undefined;
        }
        doneResolve(data);
      };
      const settleReject = (err: Error) => {
        doneSettled = true;
        if (idleTimer) {
          clearTimeout(idleTimer);
          idleTimer = undefined;
        }
        doneReject(err);
      };
      const minActivityRefreshMs = Math.min(1000, Math.floor(idleTimeoutMs / 4));
      let lastIdleResetAt = 0;
      const resetIdle = () => {
        if (doneSettled) return;
        const now = performance.now();
        if (
          idleTimer &&
          minActivityRefreshMs > 0 &&
          now >= lastIdleResetAt &&
          now - lastIdleResetAt < minActivityRefreshMs
        ) {
          return;
        }
        lastIdleResetAt = now;
        if (idleTimer) clearTimeout(idleTimer);
        idleTimer = setTimeout(() => {
          settleReject(new OpsletError(ErrorCode.TIMEOUT, "reverse HTTP putFile idle timeout"));
        }, idleTimeoutMs);
      };

      await this.rpc("file.put.init", initReq, {
        timeoutMs: opts.timeoutMs,
        onReply: (data) => {
          const rawXferId = data.xfer_id;
          if (typeof rawXferId !== "string" || rawXferId.length === 0 || rawXferId.includes("/")) {
            throw new OpsletError(
              ErrorCode.BAD_REQUEST,
              "invalid xfer_id in file.put.init reply",
              "file.put.init",
            );
          }
          const rawSid = data.stream_id;
          if (
            typeof rawSid !== "number" ||
            !Number.isSafeInteger(rawSid) ||
            rawSid <= 0 ||
            rawSid > 0xffffffff
          ) {
            throw new OpsletError(
              ErrorCode.BAD_REQUEST,
              "invalid stream_id in file.put.init reply",
              "file.put.init",
            );
          }
          if (s.stagedByXfer.has(rawXferId)) {
            throw new OpsletError(
              ErrorCode.CONFLICT,
              `duplicate staged xfer_id: ${rawXferId}`,
              "file.put.init",
            );
          }
          if (s.stagedByStream.has(rawSid) || s.mux.hasStreamConsumer(rawSid)) {
            throw new OpsletError(
              ErrorCode.CONFLICT,
              `duplicate stream_id: ${rawSid}`,
              "file.put.init",
            );
          }
          const xferId = rawXferId;
          const sid = rawSid;
          if (typeof data.resume_id === "string" && data.resume_id.length > 0) {
            respResumeId = data.resume_id;
          }
          staged = new StagedFile({
            nodeId: s.nodeId,
            xferId,
            streamId: sid,
            totalSize,
            mtimeMs,
            filePath,
            rawBytes,
            tempOwned,
            onProgress: opts.onProgress,
            onActivity: resetIdle,
            doneResolve: settleResolve,
            doneReject: settleReject,
          });
          s.stagedByXfer.set(xferId, staged);
          s.stagedByStream.set(sid, staged);
          s.mux.clearClosed(sid);
        },
      });

      const st = staged!;
      resetIdle();
      await this.hub._flushEarly(s, st.streamId);

      doneData = await donePromise;
    } catch (err) {
      if (staged && !staged.remoteAborted && !staged.remoteDone) {
        await this.hub._sendFileAbort(
          s,
          staged.xferId,
          staged.streamId,
          err instanceof Error ? err.message : String(err),
          respResumeId,
        );
      }
      throw err;
    } finally {
      doneSettled = true;
      if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = undefined;
      }
      if (staged) {
        staged.onActivity = undefined;
        if (s.stagedByXfer.get(staged.xferId) === staged) {
          s.stagedByXfer.delete(staged.xferId);
        }
        if (s.stagedByStream.get(staged.streamId) === staged) {
          s.stagedByStream.delete(staged.streamId);
          s.mux.closeStream(staged.streamId);
        }
        await staged.cleanup();
      } else if (tempOwned && filePath) {
        await fsp.unlink(filePath).catch(() => {});
      }
    }

    if (filePath && !tempOwned && mtimeMs > 0) {
      const stEnd = await fsp.stat(filePath);
      if (stEnd.size !== totalSize || Math.trunc(stEnd.mtimeMs) !== mtimeMs) {
        throw new OpsletError(
          ErrorCode.CONFLICT,
          "local source file modified during reverse HTTP upload",
          "file.put",
        );
      }
    }
    const rawSize = doneData.size;
    if (typeof rawSize !== "number" || !Number.isSafeInteger(rawSize) || rawSize < 0) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        `invalid file.done size: ${String(rawSize)}`,
        "file.put",
      );
    }
    const remoteSize = rawSize;
    if (remoteSize !== totalSize) {
      throw new OpsletError(
        ErrorCode.CHECKSUM_MISMATCH,
        `remote size mismatch: expected ${totalSize}, got ${remoteSize}`,
        "file.put",
      );
    }

    return {
      size: remoteSize,
      xferId: staged!.xferId,
      resumeId: respResumeId,
    };
  }

  private async ensureStreamConnected(timeoutMs: number, op: string): Promise<void> {
    const activeBefore = this.hub._getSession(this.session.nodeId);
    if (activeBefore !== this.session) {
      if (activeBefore && activeBefore.online && activeBefore.transportType === "http") {
        throw new OpsletError(
          ErrorCode.NOT_SUPPORTED,
          "stream file transfer cannot resume after switching to reverse HTTP transport",
          op,
        );
      }
      throw new OpsletError(
        ErrorCode.NOT_FOUND,
        `node session no longer active: ${this.session.nodeId}`,
        op,
      );
    }
    if (this.session.online && this.session.transportType === "http") {
      throw new OpsletError(
        ErrorCode.NOT_SUPPORTED,
        "stream file transfer cannot resume after switching to reverse HTTP transport",
        op,
      );
    }

    let current: NodeHandle | undefined;
    if (!this.session.online || !this.session.sendFrameFn) {
      current = await this.hub.waitForNode(this.session.nodeId, Math.min(30000, timeoutMs));
    }

    const activeAfter = this.hub._getSession(this.session.nodeId);
    const resolved = current ? current.session : activeAfter;
    if (
      resolved?.transportType === "http" ||
      (activeAfter === this.session && this.session.transportType === "http")
    ) {
      throw new OpsletError(
        ErrorCode.NOT_SUPPORTED,
        "stream file transfer cannot resume after switching to reverse HTTP transport",
        op,
      );
    }
    if (resolved !== this.session || activeAfter !== this.session) {
      throw new OpsletError(
        ErrorCode.NOT_FOUND,
        `node session no longer active: ${this.session.nodeId}`,
        op,
      );
    }
    if (!this.session.online || !this.session.sendFrameFn) {
      throw new OpsletError(
        ErrorCode.INTERNAL_ERROR,
        "node transport disconnected before stream transfer resumed",
        op,
      );
    }
  }

  private async ensureReverseHttpConnected(timeoutMs: number, op: string): Promise<void> {
    const activeBefore = this.hub._getSession(this.session.nodeId);
    if (activeBefore !== this.session) {
      if (activeBefore && activeBefore.online && activeBefore.transportType !== "http") {
        throw new OpsletError(
          ErrorCode.NOT_SUPPORTED,
          "reverse HTTP file download cannot resume after switching to stream transport",
          op,
        );
      }
      throw new OpsletError(
        ErrorCode.NOT_FOUND,
        `node session no longer active: ${this.session.nodeId}`,
        op,
      );
    }
    if (this.session.online && this.session.transportType !== "http") {
      throw new OpsletError(
        ErrorCode.NOT_SUPPORTED,
        "reverse HTTP file download cannot resume after switching to stream transport",
        op,
      );
    }

    let current: NodeHandle | undefined;
    if (!this.session.online) {
      current = await this.hub.waitForNode(this.session.nodeId, Math.min(30000, timeoutMs));
    }

    const activeAfter = this.hub._getSession(this.session.nodeId);
    const resolved = current ? current.session : activeAfter;
    if (
      (resolved !== undefined && resolved.transportType !== "http") ||
      (activeAfter === this.session && this.session.transportType !== "http")
    ) {
      throw new OpsletError(
        ErrorCode.NOT_SUPPORTED,
        "reverse HTTP file download cannot resume after switching to stream transport",
        op,
      );
    }
    if (resolved !== this.session || activeAfter !== this.session) {
      throw new OpsletError(
        ErrorCode.NOT_FOUND,
        `node session no longer active: ${this.session.nodeId}`,
        op,
      );
    }
    if (!this.session.online) {
      throw new OpsletError(
        ErrorCode.INTERNAL_ERROR,
        "node transport disconnected before reverse HTTP transfer resumed",
        op,
      );
    }
  }

  private async putFileStream(
    localSrc: FileSource,
    remotePath: string,
    opts: {
      mode?: number;
      overwrite: boolean;
      chunkSize: number;
      segmentSize?: number;
      window?: number;
      resumeId?: string;
      timeoutMs?: number;
      onProgress?: ProgressCallback;
    },
  ): Promise<FileTransferResult> {
    const s = this.session;
    if (!s.sendFrameFn) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "node transport not connected");
    }
    const ackTimeoutMs = opts.timeoutMs ?? this.hub.xferTimeoutMs;
    return putFileViaStream(
      localSrc,
      remotePath,
      {
        mode: opts.mode,
        overwrite: opts.overwrite,
        chunkSize: opts.chunkSize,
        segmentSize: opts.segmentSize,
        window: opts.window,
        resumeId: opts.resumeId,
        ackTimeoutMs,
        onProgress: opts.onProgress,
      },
      {
        mux: s.mux,
        rpc: (op, d, rpcOpts) => this.rpc(op, d, rpcOpts),
        sendFrame: async (frame) => {
          const fn = this.session.sendFrameFn;
          if (!fn) {
            throw new OpsletError(ErrorCode.INTERNAL_ERROR, "node transport not connected");
          }
          return fn(frame);
        },
        sendEvent: (op, d) => this.hub._sendEvent(this.session, op, d),
        sendFileAbort: (xferId, streamId, reason, rid) =>
          this.hub._sendFileAbort(this.session, xferId, streamId, reason, rid),
        ensureConnected: () => this.ensureStreamConnected(ackTimeoutMs, "file.put"),
      },
    );
  }

  async getFile(
    remotePath: string,
    localDst: FileTarget,
    options: Omit<GetFileOptions, "range"> = {},
  ): Promise<FileTransferResult> {
    if ("range" in options && (options as { range?: unknown }).range !== undefined) {
      throw new OpsletError(
        ErrorCode.NOT_SUPPORTED,
        "byte range download is not supported on reverse console transport",
        "file.get",
      );
    }
    const chunkSize = normalizeChunkSize(options.chunkSize, DEFAULT_STREAM_CHUNK_SIZE);
    const segmentSize = options.segmentSize;
    const window = options.window;
    const onProgress = options.onProgress;
    const idleTimeoutMs = options.timeoutMs ?? this.hub.xferTimeoutMs;
    const s = this.session;
    const isStreamTransport = s.transportType !== "http";
    const sendAck = isStreamTransport
      ? async (frame: Parameters<NonNullable<typeof s.sendFrameFn>>[0]) => {
          const fn = this.session.sendFrameFn;
          if (!fn) {
            throw new OpsletError(ErrorCode.INTERNAL_ERROR, "node transport not connected");
          }
          return fn(frame);
        }
      : undefined;
    const sendEvent = isStreamTransport
      ? (op: string, d: Record<string, unknown>) => this.hub._sendEvent(this.session, op, d)
      : undefined;
    return getFileViaStream(
      remotePath,
      localDst,
      { chunkSize, segmentSize, window, idleTimeoutMs, onProgress },
      {
        mux: s.mux,
        rpc: (op, d, rpcOpts) => this.rpc(op, d, rpcOpts),
        sendAck,
        sendEvent,
        sendFileAbort: (xferId, streamId, reason, rid) =>
          this.hub._sendFileAbort(this.session, xferId, streamId, reason, rid),
        ensureConnected: async () => {
          if (isStreamTransport) {
            await this.ensureStreamConnected(idleTimeoutMs, "file.get");
          } else {
            await this.ensureReverseHttpConnected(idleTimeoutMs, "file.get");
          }
        },
      },
    );
  }
}

export class ConsoleHub {
  private readonly secretToken?: string;
  private readonly secretProviderFn?: SecretProvider;
  private readonly encryptDefault: boolean;
  private readonly encryptProviderFn?: EncryptProvider;
  public readonly logger?: OpsletLogger;
  public readonly httpNonceCache = new HttpNonceCache();
  public readonly pollIntervalMs: number;
  public readonly longPollMs: number;
  public readonly rpcTimeoutMs: number;
  public readonly xferTimeoutMs: number;
  public readonly httpOfflineTimeoutMs: number;
  public readonly offlineSessionTtlMs: number;
  public readonly maxSessions: number;

  private readonly sessions = new Map<string, NodeSession>();
  private nodeWaiters: Array<{
    wantedId?: string;
    resolve: (node: NodeHandle) => void;
    reject: (err: Error) => void;
  }> = [];
  private readonly onlineCallbacks: NodeEventCallback[] = [];
  private readonly offlineCallbacks: NodeEventCallback[] = [];
  private readonly pendingCallbackTasks = new Set<Promise<void>>();
  private httpReaperTimer?: ReturnType<typeof setInterval>;
  private closed = false;

  constructor(options: ConsoleHubOptions) {
    if (!options.secretProvider && !options.token) {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "ConsoleHub requires token or secretProvider");
    }
    this.secretToken = options.token;
    this.secretProviderFn = options.secretProvider;
    if (options.encrypt !== undefined && typeof options.encrypt !== "boolean") {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "encrypt must be a boolean");
    }
    this.encryptDefault = options.encrypt ?? false;
    this.encryptProviderFn = options.encryptProvider;
    this.logger = options.logger;
    this.pollIntervalMs = Math.max(100, options.pollIntervalMs ?? 5000);
    this.longPollMs = Math.max(0, Math.min(25000, options.longPollMs ?? 0));
    this.rpcTimeoutMs = options.rpcTimeoutMs ?? 30000;
    this.xferTimeoutMs = options.xferTimeoutMs ?? 30000;
    this.httpOfflineTimeoutMs =
      options.httpOfflineTimeoutMs === undefined
        ? Math.max(this.pollIntervalMs * 3, this.longPollMs + this.pollIntervalMs * 2)
        : Math.max(0, Math.trunc(options.httpOfflineTimeoutMs));
    this.offlineSessionTtlMs =
      options.offlineSessionTtlMs !== undefined && Number.isFinite(options.offlineSessionTtlMs)
        ? Math.max(0, Math.trunc(options.offlineSessionTtlMs))
        : 0;
    this.maxSessions =
      options.maxSessions !== undefined && Number.isFinite(options.maxSessions)
        ? Math.max(0, Math.trunc(options.maxSessions))
        : 0;
  }

  toJSON(): Record<string, unknown> {
    return {
      pollIntervalMs: this.pollIntervalMs,
      longPollMs: this.longPollMs,
      rpcTimeoutMs: this.rpcTimeoutMs,
      xferTimeoutMs: this.xferTimeoutMs,
      httpOfflineTimeoutMs: this.httpOfflineTimeoutMs,
      offlineSessionTtlMs: this.offlineSessionTtlMs,
      maxSessions: this.maxSessions,
      sessionCount: this.sessions.size,
    };
  }

  async resolveSecret(nodeId: string): Promise<string | null> {
    if (!nodeId) {
      return null;
    }
    if (this.secretProviderFn) {
      const sk = await this.secretProviderFn(nodeId);
      return typeof sk === "string" && sk.length > 0 ? sk : null;
    }
    return this.secretToken && this.secretToken.length > 0 ? this.secretToken : null;
  }

  async resolveEncrypt(nodeId: string): Promise<boolean> {
    if (this.encryptProviderFn) {
      const val = await this.encryptProviderFn(nodeId);
      if (typeof val !== "boolean") {
        throw new OpsletError(
          ErrorCode.INTERNAL_ERROR,
          `encryptProvider must return boolean for node ${nodeId}`,
        );
      }
      return val;
    }
    return this.encryptDefault;
  }

  onNodeOnline(cb: NodeEventCallback): () => void {
    this.onlineCallbacks.push(cb);
    let active = true;
    return () => {
      if (!active) return;
      active = false;
      this.offNodeOnline(cb);
    };
  }

  offNodeOnline(cb: NodeEventCallback): void {
    const idx = this.onlineCallbacks.indexOf(cb);
    if (idx >= 0) {
      this.onlineCallbacks.splice(idx, 1);
    }
  }

  onNodeOffline(cb: NodeEventCallback): () => void {
    this.offlineCallbacks.push(cb);
    let active = true;
    return () => {
      if (!active) return;
      active = false;
      this.offNodeOffline(cb);
    };
  }

  offNodeOffline(cb: NodeEventCallback): void {
    const idx = this.offlineCallbacks.indexOf(cb);
    if (idx >= 0) {
      this.offlineCallbacks.splice(idx, 1);
    }
  }

  pruneOfflineSessions(nowMs = Date.now()): string[] {
    if (this.offlineSessionTtlMs <= 0) {
      return [];
    }
    const removed: string[] = [];
    for (const [id, s] of this.sessions.entries()) {
      if (!s.online && s.offlineSinceMs > 0 && nowMs - s.offlineSinceMs >= this.offlineSessionTtlMs) {
        this.sessions.delete(id);
        removed.push(id);
      }
    }
    return removed;
  }

  listNodes(): NodeHandle[] {
    return Array.from(this.sessions.values()).map((s) => new NodeHandle(this, s));
  }

  /** @internal */
  _getSession(nodeId: string): NodeSession | undefined {
    return this.sessions.get(nodeId);
  }

  getNode(nodeId: string): NodeHandle {
    const s = this.sessions.get(nodeId);
    if (!s) {
      throw new OpsletError(ErrorCode.NOT_FOUND, `node not connected: ${nodeId}`);
    }
    return new NodeHandle(this, s);
  }

  private invokeCloseWs(
    closeFn?: (reason?: string) => void | Promise<void>,
    reason?: string,
  ): void {
    if (!closeFn) return;
    try {
      const ret = closeFn(reason);
      if (ret && typeof (ret as PromiseLike<void>).then === "function") {
        void Promise.resolve(ret).catch((err) => {
          logWarn(this.logger, "closeWs callback threw", {
            reason,
            error: err instanceof Error ? err.message : String(err),
          });
        });
      }
    } catch (err) {
      logWarn(this.logger, "closeWs callback threw", {
        reason,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private isActiveWsToken(session: NodeSession, token?: symbol): boolean {
    if (this.closed) return false;
    if (session.transportType !== "ws" || session.wsToken === undefined) return false;
    if (this.sessions.get(session.nodeId) !== session) return false;
    if (token !== undefined && session.wsToken !== token) return false;
    return true;
  }

  async removeNode(nodeId: string): Promise<boolean> {
    const s = this.sessions.get(nodeId);
    if (!s) return false;
    this.sessions.delete(nodeId);
    const wasNotified = s.onlineNotified;
    const oldCloseWs = s.closeWsFn;
    s.online = false;
    s.onlineNotified = false;
    s.sendCtrlFn = undefined;
    s.sendFrameFn = undefined;
    s.wsToken = undefined;
    s.closeWsFn = undefined;
    s.cancelPollWaiter();
    s.failActive("node removed from console hub");
    this.invokeCloseWs(oldCloseWs, "node removed from console hub");
    if (wasNotified && !this.closed) {
      this.notifyOffline(s);
    }
    return true;
  }

  private ensureHttpReaper(): void {
    if (
      this.closed ||
      (this.httpOfflineTimeoutMs <= 0 && this.offlineSessionTtlMs <= 0) ||
      this.httpReaperTimer
    ) {
      return;
    }
    const baseMs =
      this.httpOfflineTimeoutMs > 0 && this.offlineSessionTtlMs > 0
        ? Math.min(this.httpOfflineTimeoutMs, this.offlineSessionTtlMs)
        : this.httpOfflineTimeoutMs > 0
          ? this.httpOfflineTimeoutMs
          : this.offlineSessionTtlMs;
    const intervalMs = Math.min(Math.max(Math.floor(baseMs / 3), 50), 5000);
    this.httpReaperTimer = setInterval(() => {
      void this.checkHttpTimeouts().catch((err) => {
        logWarn(this.logger, "HTTP timeout reaper failed", {
          error: err instanceof Error ? err.message : String(err),
        });
      });
    }, intervalMs);
    if (typeof this.httpReaperTimer.unref === "function") {
      this.httpReaperTimer.unref();
    }
  }

  private stopHttpReaper(): void {
    if (this.httpReaperTimer) {
      clearInterval(this.httpReaperTimer);
      this.httpReaperTimer = undefined;
    }
  }

  async checkHttpTimeouts(): Promise<string[]> {
    if (this.closed) {
      this.stopHttpReaper();
      return [];
    }
    const now = Date.now();
    this.pruneOfflineSessions(now);
    const expired: NodeSession[] = [];
    if (this.httpOfflineTimeoutMs > 0) {
      for (const s of this.sessions.values()) {
        if (
          s.transportType === "http" &&
          s.online &&
          !s.pollWaiter &&
          now - s.lastSeenMs >= this.httpOfflineTimeoutMs
        ) {
          expired.push(s);
        }
      }
    }
    const offlineIds: string[] = [];
    for (const s of expired) {
      if (!s.online || s.transportType !== "http" || s.pollWaiter) {
        continue;
      }
      const wasNotified = s.onlineNotified;
      s.markOffline();
      s.cancelPollWaiter();
      s.failActive("reverse HTTP node heartbeat timeout");
      offlineIds.push(s.nodeId);
      if (wasNotified) {
        this.notifyOffline(s);
      }
    }
    let needsReaper = false;
    for (const s of this.sessions.values()) {
      if (
        (this.httpOfflineTimeoutMs > 0 && s.transportType === "http" && s.online) ||
        (this.offlineSessionTtlMs > 0 && !s.online)
      ) {
        needsReaper = true;
        break;
      }
    }
    if (!needsReaper) {
      this.stopHttpReaper();
    }
    return offlineIds;
  }

  async waitForNode(nodeId?: string, timeoutMs = 10000): Promise<NodeHandle> {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed");
    }
    if (nodeId) {
      const s = this.sessions.get(nodeId);
      if (s && s.online) {
        return new NodeHandle(this, s);
      }
    } else {
      for (const s of this.sessions.values()) {
        if (s.online) {
          return new NodeHandle(this, s);
        }
      }
    }

    return new Promise<NodeHandle>((resolve, reject) => {
      const entry = {
        wantedId: nodeId,
        resolve: (node: NodeHandle) => {
          clearTimeout(timer);
          resolve(node);
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      const timer = setTimeout(() => {
        this.nodeWaiters = this.nodeWaiters.filter((w) => w !== entry);
        reject(
          new OpsletError(
            ErrorCode.TIMEOUT,
            nodeId ? `timed out waiting for node ${nodeId}` : "timed out waiting for any node",
          ),
        );
      }, timeoutMs);
      this.nodeWaiters.push(entry);
    });
  }

  private getOrCreateSession(
    nodeId: string,
    transportType: TransportType,
  ): { session: NodeSession; becameOnline: boolean } {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed");
    }
    this.pruneOfflineSessions();
    let s = this.sessions.get(nodeId);
    let becameOnline = false;
    if (!s) {
      if (this.maxSessions > 0 && this.sessions.size >= this.maxSessions) {
        let victimId: string | undefined;
        let oldestOffline = Infinity;
        for (const [id, cand] of this.sessions.entries()) {
          if (!cand.online) {
            const ts = cand.offlineSinceMs || cand.lastSeenMs;
            if (ts < oldestOffline) {
              oldestOffline = ts;
              victimId = id;
            }
          }
        }
        if (victimId !== undefined) {
          this.sessions.delete(victimId);
        } else {
          throw new OpsletError(
            ErrorCode.BUSY,
            `console hub session limit reached (${this.maxSessions})`,
          );
        }
      }
      s = new NodeSession(nodeId, transportType, this.logger);
      this.sessions.set(nodeId, s);
      becameOnline = true;
    } else {
      const prevTransport = s.transportType;
      becameOnline = !s.online;
      let oldCloseWs: ((reason?: string) => void | Promise<void>) | undefined;
      if (prevTransport !== transportType) {
        oldCloseWs = s.closeWsFn;
        s.wsToken = undefined;
        s.closeWsFn = undefined;
        s.sendCtrlFn = undefined;
        s.sendFrameFn = undefined;
        s.cancelPollWaiter();
        s.failActive(`agent switched transport to ${transportType}`);
      }
      s.transportType = transportType;
      s.touch();
      this.invokeCloseWs(oldCloseWs, `agent switched transport to ${transportType}`);
    }
    return { session: s, becameOnline };
  }

  private dispatchEventCallbacks(
    eventName: "onNodeOnline" | "onNodeOffline",
    callbacks: readonly NodeEventCallback[],
    nodeId: string,
    handle: NodeHandle,
  ): void {
    if (this.closed) return;
    for (const cb of [...callbacks]) {
      if (this.closed) break;
      try {
        const ret = cb(handle);
        if (ret && typeof (ret as PromiseLike<void>).then === "function") {
          let task!: Promise<void>;
          task = Promise.resolve(ret).then(
            () => {
              this.pendingCallbackTasks.delete(task);
            },
            (err) => {
              this.pendingCallbackTasks.delete(task);
              logWarn(this.logger, `${eventName} callback threw`, {
                nodeId,
                error: err instanceof Error ? err.message : String(err),
              });
            },
          );
          if (!this.closed) {
            this.pendingCallbackTasks.add(task);
          }
        }
      } catch (err) {
        logWarn(this.logger, `${eventName} callback threw`, {
          nodeId,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  private notifyOnline(s: NodeSession): void {
    const handle = new NodeHandle(this, s);
    const remaining: typeof this.nodeWaiters = [];
    for (const w of this.nodeWaiters) {
      if (!w.wantedId || w.wantedId === s.nodeId) {
        w.resolve(handle);
      } else {
        remaining.push(w);
      }
    }
    this.nodeWaiters = remaining;

    this.dispatchEventCallbacks("onNodeOnline", this.onlineCallbacks, s.nodeId, handle);
  }

  private notifyOffline(s: NodeSession): void {
    const handle = new NodeHandle(this, s);
    this.dispatchEventCallbacks("onNodeOffline", this.offlineCallbacks, s.nodeId, handle);
  }

  // ------------------------------------------------------------------
  // Reverse HTTP handlers (called by nodeHttp adapter)
  // ------------------------------------------------------------------

  async handleHttpPoll(
    nodeId: string,
    payload: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<{ interval_ms: number; messages: Envelope[] }> {
    const nodeMeta =
      payload.node && typeof payload.node === "object" && !Array.isArray(payload.node)
        ? (payload.node as Record<string, unknown>)
        : undefined;
    const bodyNodeId =
      nodeMeta && typeof nodeMeta.node_id === "string" ? nodeMeta.node_id.trim() : "";
    if (nodeId && bodyNodeId && bodyNodeId !== nodeId) {
      throw new OpsletError(ErrorCode.FORBIDDEN, "node_id mismatch", "agent.poll");
    }
    if (!nodeId && bodyNodeId) {
      nodeId = bodyNodeId;
    }
    if (!nodeId) {
      throw new ProtocolError("missing node_id");
    }

    const { session: s } = this.getOrCreateSession(nodeId, "http");
    if (nodeMeta) {
      mergeMetadata(s.metadata, nodeMeta, s.nodeId);
    }
    s.activeTasks = typeof payload.active_tasks === "number" ? payload.active_tasks : 0;
    s.activeXfers = typeof payload.active_xfers === "number" ? payload.active_xfers : 0;
    s.touch();
    this.ensureHttpReaper();

    const mySeq = ++s.pollSeq;
    // Cancel any previous waiting long-poll so it never pops newly enqueued RPCs
    s.cancelPollWaiter();

    if (!s.onlineNotified) {
      s.onlineNotified = true;
      this.notifyOnline(s);
    }

    if (mySeq !== s.pollSeq || signal?.aborted || !s.online) {
      return { interval_ms: this.pollIntervalMs, messages: [] };
    }

    let msgs = s.popHttpMsgs();
    if (msgs.length === 0 && this.longPollMs > 0) {
      s.cancelPollWaiter();
      const cancelled = await new Promise<boolean>((resolve) => {
        let done = false;
        const finish = (isCancelled: boolean) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          signal?.removeEventListener("abort", onAbort);
          if (s.pollWaiter === wake) {
            s.pollWaiter = undefined;
          }
          resolve(isCancelled);
        };
        const onAbort = () => finish(true);
        const wake = (superseded: boolean) => finish(superseded);
        const timer = setTimeout(() => finish(false), this.longPollMs);
        s.pollWaiter = wake;
        if (signal) {
          if (signal.aborted) {
            finish(true);
            return;
          }
          signal.addEventListener("abort", onAbort, { once: true });
        }
      });
      if (cancelled || signal?.aborted || mySeq !== s.pollSeq || !s.online) {
        return { interval_ms: this.pollIntervalMs, messages: [] };
      }
      msgs = s.popHttpMsgs();
    }

    s.touch();
    return { interval_ms: this.pollIntervalMs, messages: msgs };
  }

  private touchHttpActivity(nodeId: string): { session: NodeSession; shouldNotify: boolean } {
    let s = this.sessions.get(nodeId);
    if (!s) {
      s = this.getOrCreateSession(nodeId, "http").session;
    } else if (s.transportType === "http") {
      s.touch();
    } else {
      s.lastSeenMs = Date.now();
    }
    if (s.transportType === "http" && s.online) {
      this.ensureHttpReaper();
    }
    const shouldNotify = s.online && !s.onlineNotified;
    if (shouldNotify) {
      s.onlineNotified = true;
    }
    return { session: s, shouldNotify };
  }

  async handleHttpReply(
    nodeId: string,
    payload: Record<string, unknown>,
  ): Promise<{ ok: true }> {
    const bodyNodeId = typeof payload.node_id === "string" ? payload.node_id.trim() : "";
    if (nodeId && bodyNodeId && bodyNodeId !== nodeId) {
      throw new OpsletError(ErrorCode.FORBIDDEN, "node_id mismatch", "agent.reply");
    }
    if (!nodeId && bodyNodeId) {
      nodeId = bodyNodeId;
    }
    if (!nodeId) {
      throw new ProtocolError("missing node_id");
    }
    if (!Array.isArray(payload.messages)) {
      throw new ProtocolError("reply payload must include a 'messages' array");
    }
    const envs = payload.messages.map((item) => validateEnvelope(item));

    const { session: s, shouldNotify } = this.touchHttpActivity(nodeId);
    if (shouldNotify) {
      this.notifyOnline(s);
    }

    for (const env of envs) {
      await this.handleEnvelope(s, env);
    }
    return { ok: true };
  }

  async handleHttpFrames(nodeId: string, rawBytes: Uint8Array): Promise<void> {
    if (!nodeId) {
      throw new ProtocolError("missing node_id");
    }
    const decoder = new FrameDecoder();
    const frames = decoder.feed(rawBytes);
    if (decoder.pendingBytes !== 0) {
      throw new ProtocolError(`truncated trailing binary frame (${decoder.pendingBytes} bytes)`);
    }

    const { session: s, shouldNotify } = this.touchHttpActivity(nodeId);
    if (shouldNotify) {
      this.notifyOnline(s);
    }

    for (const frame of frames) {
      await this.dispatchFrame(s, frame);
    }
  }

  getStagedFile(nodeId: string, xferId: string): StagedFile | undefined {
    if (!nodeId) {
      throw new OpsletError(ErrorCode.FORBIDDEN, "missing node_id", "file.put");
    }
    const s = this.sessions.get(nodeId);
    if (s) {
      const staged = s.stagedByXfer.get(xferId);
      if (staged) {
        if (staged.nodeId !== nodeId) {
          throw new OpsletError(ErrorCode.FORBIDDEN, "xfer_id belongs to another node", "file.put");
        }
        s.touch();
        return staged;
      }
    }
    for (const [otherId, other] of this.sessions.entries()) {
      if (otherId !== nodeId && other.stagedByXfer.has(xferId)) {
        throw new OpsletError(ErrorCode.FORBIDDEN, "xfer_id belongs to another node", "file.put");
      }
    }
    return undefined;
  }

  async notifyStagedProgress(staged: StagedFile, servedEnd: number): Promise<void> {
    staged.onActivity?.();
    if (servedEnd > staged.bytesServed) {
      staged.bytesServed = servedEnd;
      if (staged.onProgress) {
        try {
          await staged.onProgress(staged.bytesServed, staged.totalSize);
        } catch (err) {
          logWarn(this.logger, "staged onProgress callback threw", {
            nodeId: staged.nodeId,
            xferId: staged.xferId,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }
  }

  // ------------------------------------------------------------------
  // Reverse WS handlers (called by nodeHttp adapter)
  // ------------------------------------------------------------------

  async registerWsConnection(
    nodeId: string,
    sendText: (text: string) => Promise<void>,
    sendBinary: (buf: Buffer) => Promise<void>,
    authMeta?: {
      authNodeId?: string;
      deferOnlineNotify?: boolean;
      closeWs?: (reason?: string) => void | Promise<void>;
    },
  ): Promise<{ session: NodeSession; token: symbol }> {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed");
    }
    const token = Symbol("ws");
    const existing = this.sessions.get(nodeId);
    const oldCloseWs = existing?.closeWsFn;
    if (existing && (existing.wsToken !== undefined || existing.online)) {
      existing.wsToken = undefined;
      existing.closeWsFn = undefined;
      existing.sendCtrlFn = undefined;
      existing.sendFrameFn = undefined;
      existing.cancelPollWaiter();
      existing.failActive("websocket agent reconnected");
    } else if (existing) {
      existing.closeWsFn = undefined;
    }
    const { session: s } = this.getOrCreateSession(nodeId, "ws");
    s.wsToken = token;
    s.wsAuthNodeId = authMeta?.authNodeId || undefined;
    s.sendCtrlFn = sendText;
    s.sendFrameFn = (f) => sendBinary(encodeFrame(f));
    s.closeWsFn = authMeta?.closeWs;
    s.touch();
    this.invokeCloseWs(oldCloseWs, "websocket agent reconnected");
    if (!authMeta?.deferOnlineNotify && nodeId && !s.onlineNotified && this.isActiveWsToken(s, token)) {
      s.onlineNotified = true;
      this.notifyOnline(s);
    }
    return { session: s, token };
  }

  async ensureWsOnlineNotified(session: NodeSession, token?: symbol): Promise<boolean> {
    if (!this.isActiveWsToken(session, token)) {
      return false;
    }
    if (session.online && session.nodeId && !session.onlineNotified) {
      session.onlineNotified = true;
      this.notifyOnline(session);
    }
    return true;
  }

  async handleWsText(session: NodeSession, text: string, token?: symbol): Promise<boolean> {
    if (!this.isActiveWsToken(session, token)) {
      return false;
    }
    session.touch();
    const env = parseEnvelope(text);
    if (env.type === "event" && env.op === "sys.hello") {
      const data = env.data ?? {};
      const realId =
        typeof data.node_id === "string" && data.node_id.trim()
          ? data.node_id.trim()
          : session.nodeId;
      let prevToNotifyOffline: NodeSession | undefined;
      let prevCloseWs: ((reason?: string) => void | Promise<void>) | undefined;
      if (realId !== session.nodeId) {
        if (session.wsAuthNodeId && realId !== session.wsAuthNodeId) {
          throw new OpsletError(
            ErrorCode.FORBIDDEN,
            "sys.hello node_id does not match authenticated node_id",
            "sys.hello",
          );
        }
        const prev = this.sessions.get(realId);
        if (prev && prev !== session) {
          const prevWasNotified = prev.onlineNotified;
          prevCloseWs = prev.closeWsFn;
          prev.online = false;
          prev.onlineNotified = false;
          prev.wsToken = undefined;
          prev.closeWsFn = undefined;
          prev.sendCtrlFn = undefined;
          prev.sendFrameFn = undefined;
          prev.cancelPollWaiter();
          prev.failActive("websocket agent reconnected");
          if (prevWasNotified) {
            prevToNotifyOffline = prev;
          }
        }
        this.sessions.delete(session.nodeId);
        session.nodeId = realId;
        this.sessions.set(realId, session);
      }
      if (!session.wsAuthNodeId && session.nodeId) {
        session.wsAuthNodeId = session.nodeId;
      }
      mergeMetadata(session.metadata, data, session.nodeId);
      this.invokeCloseWs(prevCloseWs, "websocket agent reconnected");
      if (prevToNotifyOffline && !this.closed) {
        this.notifyOffline(prevToNotifyOffline);
      }
      if (this.isActiveWsToken(session, token) && session.online && !session.onlineNotified) {
        session.onlineNotified = true;
        this.notifyOnline(session);
      }
      return true;
    }
    await this.handleEnvelope(session, env);
    return true;
  }

  async handleWsBinary(session: NodeSession, data: Uint8Array, token?: symbol): Promise<boolean> {
    if (!this.isActiveWsToken(session, token)) {
      return false;
    }
    session.touch();
    const frame = decodeFrameOne(data);
    await this.dispatchFrame(session, frame);
    return true;
  }

  async unregisterWsConnection(session: NodeSession, token: symbol): Promise<void> {
    if (this.closed || session.wsToken !== token) return;
    const wasNotified = session.onlineNotified;
    session.markOffline();
    session.sendCtrlFn = undefined;
    session.sendFrameFn = undefined;
    session.wsToken = undefined;
    session.closeWsFn = undefined;
    session.failActive("websocket agent disconnected");
    if (this.offlineSessionTtlMs > 0) {
      this.ensureHttpReaper();
    }
    if (wasNotified) {
      this.notifyOffline(session);
    }
  }

  // ------------------------------------------------------------------
  // MQTT bridge hooks
  // ------------------------------------------------------------------

  async registerMqttNode(
    nodeId: string,
    sendCtrl: (text: string) => Promise<void>,
    sendFrame: (frame: FrameInput) => Promise<void>,
    metadata?: Record<string, unknown>,
  ): Promise<NodeHandle> {
    const { session: s } = this.getOrCreateSession(nodeId, "mqtt");
    s.sendCtrlFn = sendCtrl;
    s.sendFrameFn = sendFrame;
    if (metadata) {
      mergeMetadata(s.metadata, metadata, s.nodeId);
    }
    s.touch();
    if (!s.onlineNotified) {
      s.onlineNotified = true;
      this.notifyOnline(s);
    }
    return new NodeHandle(this, s);
  }

  async handleMqttCtrl(nodeId: string, rawJson: string | Uint8Array): Promise<void> {
    const s = this.sessions.get(nodeId);
    if (!s) return;
    s.touch();
    const env = parseEnvelope(rawJson);
    if (env.type === "event" && env.op === "sys.hello") {
      const data = env.data ?? {};
      const bodyNodeId = typeof data.node_id === "string" ? data.node_id.trim() : "";
      if (bodyNodeId && bodyNodeId !== nodeId) {
        return;
      }
      mergeMetadata(s.metadata, data, s.nodeId);
      if (!s.onlineNotified) {
        s.onlineNotified = true;
        this.notifyOnline(s);
      }
      return;
    }
    await this.handleEnvelope(s, env);
  }

  async handleMqttFrame(nodeId: string, rawBytes: Uint8Array): Promise<void> {
    const s = this.sessions.get(nodeId);
    if (!s) return;
    s.touch();
    const frame = decodeFrameOne(rawBytes);
    await this.dispatchFrame(s, frame);
  }

  async setMqttNodeOffline(nodeId: string): Promise<void> {
    if (this.closed) return;
    const s = this.sessions.get(nodeId);
    if (!s || s.transportType !== "mqtt") return;
    const wasOnline = s.online;
    s.markOffline();
    s.sendCtrlFn = undefined;
    s.sendFrameFn = undefined;
    s.failActive("mqtt node went offline");
    if (this.offlineSessionTtlMs > 0) {
      this.ensureHttpReaper();
    }
    if (wasOnline) {
      this.notifyOffline(s);
    }
  }

  /**
   * Fail pending RPCs / streaming tasks bound to the old MQTT session while
   * keeping the node registered and online. Used when an agent-issued
   * AUTH_RESET proves the remote session was lost and a transparent
   * re-handshake is about to run.
   */
  resetMqttNodeSession(nodeId: string, reason = "MQTT session reset by agent"): void {
    const s = this.sessions.get(nodeId);
    if (!s || s.transportType !== "mqtt") return;
    s.failActive(reason);
  }

  // ------------------------------------------------------------------
  // Shared RPC / Frame / Event dispatch
  // ------------------------------------------------------------------

  /** @internal */
  async _sendEvent(
    s: NodeSession,
    op: string,
    data: Record<string, unknown>,
  ): Promise<void> {
    if (!s.online) {
      throw new OpsletError(ErrorCode.NOT_FOUND, `node offline: ${s.nodeId}`, op);
    }
    const env = makeEventEnvelope(op, data);
    if (s.transportType === "http") {
      s.enqueueHttpMsg(env);
    } else if (s.sendCtrlFn) {
      await s.sendCtrlFn(serializeEnvelope(env));
    }
  }

  /** @internal */
  async _sendFileAbort(
    s: NodeSession,
    xferId: string,
    streamId: number,
    reason: string,
    resumeId?: string,
  ): Promise<void> {
    if (!s.online) {
      return;
    }
    const payload: Record<string, unknown> = {
      xfer_id: xferId,
      stream_id: streamId,
      reason: (reason || "transfer aborted").slice(0, 200),
    };
    if (resumeId) {
      payload.resume_id = resumeId;
    }
    const env = makeEventEnvelope("file.abort", payload);
    try {
      if (s.transportType === "http") {
        s.enqueueHttpMsg(env);
      } else if (s.sendCtrlFn) {
        const sendCtrl = s.sendCtrlFn;
        const sendPromise = Promise.resolve().then(() => sendCtrl(serializeEnvelope(env)));
        sendPromise.catch(() => {});
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          await Promise.race([
            sendPromise,
            new Promise<void>((resolve) => {
              timer = setTimeout(resolve, FILE_ABORT_TIMEOUT_MS);
              timer.unref?.();
            }),
          ]);
        } finally {
          if (timer !== undefined) {
            clearTimeout(timer);
          }
        }
      }
    } catch {
      // best-effort abort notification
    }
  }

  /** @internal */
  async _sendRpc(
    s: NodeSession,
    op: string,
    data: Record<string, unknown>,
    opts: { timeoutMs?: number; onReply?: (data: Record<string, unknown>) => void } = {},
  ): Promise<Record<string, unknown>> {
    if (!s.online) {
      throw new OpsletError(ErrorCode.NOT_FOUND, `node offline: ${s.nodeId}`, op);
    }
    const env = makeReqEnvelope(op, data);
    const effTimeout = opts.timeoutMs ?? this.rpcTimeoutMs;
    let sendCtrl: ((text: string) => Promise<void>) | undefined;
    let wire: string | undefined;
    if (s.transportType !== "http") {
      sendCtrl = s.sendCtrlFn;
      if (!sendCtrl) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, `node transport not ready: ${s.nodeId}`, op);
      }
      wire = serializeEnvelope(env);
    }

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        s.pendingRpcs.delete(env.id);
        if (s.transportType === "http") {
          s.removeHttpMsg(env.id);
        }
        reject(new OpsletError(ErrorCode.TIMEOUT, `RPC '${op}' timed out`, op));
      }, effTimeout);

      s.pendingRpcs.set(env.id, {
        resolve: (d) => {
          clearTimeout(timer);
          resolve(d);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
        onReply: opts.onReply,
      });

      if (s.transportType === "http") {
        try {
          s.enqueueHttpMsg(env);
        } catch (err) {
          clearTimeout(timer);
          s.pendingRpcs.delete(env.id);
          reject(err as Error);
        }
      } else {
        Promise.resolve()
          .then(() => {
            if (!s.pendingRpcs.has(env.id)) {
              return;
            }
            if (s.sendCtrlFn !== sendCtrl) {
              throw new OpsletError(
                ErrorCode.INTERNAL_ERROR,
                `node transport changed before send: ${s.nodeId}`,
                op,
              );
            }
            return sendCtrl!(wire!);
          })
          .catch((err) => {
            clearTimeout(timer);
            s.pendingRpcs.delete(env.id);
            reject(err);
          });
      }
    });
  }

  private async handleEnvelope(s: NodeSession, env: Envelope): Promise<void> {
    await s.mux.handleEnvelope(env);
  }

  private async dispatchFrame(s: NodeSession, frame: Parameters<StreamMux["dispatchFrame"]>[0]): Promise<void> {
    await s.mux.dispatchFrame(frame);
  }

  /** @internal */
  async dispatchEvent(s: NodeSession, env: Envelope): Promise<void> {
    await s.mux.dispatchEvent(env);
  }

  /** @internal */
  async _flushEarly(s: NodeSession, streamId: number): Promise<void> {
    await s.mux.flushEarly(streamId);
  }

  async close(): Promise<void> {
    this.closed = true;
    this.stopHttpReaper();
    const sessions = Array.from(this.sessions.values());
    this.sessions.clear();
    for (const s of sessions) {
      const oldCloseWs = s.closeWsFn;
      s.markOffline();
      s.wsToken = undefined;
      s.sendCtrlFn = undefined;
      s.sendFrameFn = undefined;
      s.closeWsFn = undefined;
      s.cancelPollWaiter();
      s.failActive("console hub closed");
      this.invokeCloseWs(oldCloseWs, "console hub closed");
    }
    const err = new OpsletError(ErrorCode.INTERNAL_ERROR, "console hub closed");
    for (const w of this.nodeWaiters) {
      w.reject(err);
    }
    this.nodeWaiters = [];
    this.pendingCallbackTasks.clear();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
