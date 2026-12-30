// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import type http from "node:http";
import WebSocket, { type RawData } from "ws";

import { DirectHttpTransport, validateTaskId } from "./httpTransport.js";
import { logDebug, logWarn, type OpsletLogger } from "./logger.js";
import { type PendingRpc, StreamMux } from "./mux.js";
import {
  decodeFrameOne,
  encodeFrame,
  ErrorCode,
  type Frame,
  type FrameInput,
  makeEventEnvelope,
  makeReqEnvelope,
  OpsletError,
  parseEnvelope,
  serializeEnvelope,
  type Envelope,
} from "./protocol.js";
import {
  buildExecRunPayload,
  type ByteRangeOption,
  type ExecLogOptions,
  type ExecOptions,
  type ExecResult,
  formatByteRange,
  type GetFileOptions,
  normalizeExecLogOptions,
  normalizeExecOptions,
  type OutputCallback,
  type OutputChunk,
  type PutFileOptions,
  RemoteTask,
  spawnStreamTask,
} from "./remoteTask.js";
import {
  HANDSHAKE_TIMEOUT_MS,
  monoMs,
  peekRecord,
  RecType,
  SecSession,
} from "./sec.js";
import { buildNodeTlsOptions, type TlsOptions } from "./tls.js";
import {
  DEFAULT_STREAM_CHUNK_SIZE,
  type FileSource,
  type FileTarget,
  type FileTransferResult,
  getFileViaStream,
  normalizeChunkSize,
  type ProgressCallback,
  putFileViaStream,
} from "./xfer.js";

export {
  buildExecRunPayload,
  formatByteRange,
  normalizeExecLogOptions,
  normalizeExecOptions,
  RemoteTask,
  spawnStreamTask,
  type ByteRangeOption,
  type ExecLogOptions,
  type ExecOptions,
  type ExecResult,
  type GetFileOptions,
  type OutputCallback,
  type OutputChunk,
  type PendingRpc,
  type PutFileOptions,
};

const FILE_ABORT_TIMEOUT_MS = 2000;
const DEFAULT_WS_PING_INTERVAL_MS = 20_000;

export interface ReloadOptions {
  force?: boolean;
  confirmTimeoutSec?: number;
  timeoutMs?: number;
}

export interface ReloadResult {
  ok: boolean;
  reloading: boolean;
  config_path: string;
  confirm_timeout_sec: number;
  forced: boolean;
  active_tasks: number;
  active_xfers: number;
}

export interface ConfirmReloadResult {
  ok: boolean;
  confirmed: boolean;
  reload_count: number;
}

export type RestartMode = "execv" | "win_service" | "win_spawn";

export interface RestartOptions {
  force?: boolean;
  timeoutMs?: number;
}

export interface RestartResult {
  ok: boolean;
  restarting: boolean;
  mode: RestartMode | string;
  executable: string;
  forced: boolean;
  active_tasks: number;
  active_xfers: number;
}

export function normalizeReloadOptions(options: ReloadOptions = {}): {
  force: boolean;
  confirm_timeout_sec: number;
  timeoutMs?: number;
} {
  const force = Boolean(options.force ?? false);
  const rawTimeout = options.confirmTimeoutSec ?? 60;
  if (
    typeof rawTimeout !== "number" ||
    !Number.isSafeInteger(rawTimeout) ||
    rawTimeout < 0 ||
    rawTimeout > 3600
  ) {
    throw new OpsletError(
      ErrorCode.BAD_REQUEST,
      "confirmTimeoutSec must be an integer in 0..3600",
      "sys.reload",
    );
  }
  return {
    force,
    confirm_timeout_sec: rawTimeout,
    timeoutMs: options.timeoutMs,
  };
}

export type DirectTransportMode = "auto" | "http" | "ws";

export interface DirectClientOptions {
  transport?: DirectTransportMode;
  timeoutMs?: number;
  tls?: TlsOptions;
  logger?: OpsletLogger;
  /** Optional WebSocket ping keepalive interval in ms (default: 20000; <= 0 disables keepalive). */
  wsPingIntervalMs?: number;
  /** Optional callback invoked when an active WebSocket connection drops unexpectedly. */
  onDisconnect?: (reason: string) => void;
  /** Enable optional end-to-end payload encryption (default: false). */
  encrypt?: boolean;
}

export function buildWsUrl(baseUrl: string): string {
  const u = new URL(baseUrl);
  if (u.protocol === "http:") u.protocol = "ws:";
  else if (u.protocol === "https:") u.protocol = "wss:";
  else if (u.protocol !== "ws:" && u.protocol !== "wss:") {
    throw new Error(`unsupported URL scheme: ${baseUrl}`);
  }
  const p = u.pathname.replace(/\/+$/, "");
  u.pathname = p.endsWith("/v1/ws") ? p : `${p}/v1/ws`;
  u.hash = "";
  return u.toString();
}

function rawDataToBuffer(data: RawData): Buffer {
  if (Buffer.isBuffer(data)) return data;
  if (Array.isArray(data)) return Buffer.concat(data);
  return Buffer.from(data);
}

export class DirectClient {
  public readonly url: string;
  public readonly requestedTransport: DirectTransportMode;
  public readonly timeoutMs: number;
  private readonly secretToken: string;
  private readonly tlsOpts: Record<string, unknown>;
  private readonly logger?: OpsletLogger;
  private readonly wsPingIntervalMs: number;
  private readonly onDisconnectCb?: (reason: string) => void;
  private readonly encrypt: boolean;
  private readonly httpTransport: DirectHttpTransport;

  private activeTransportMode?: "http" | "ws";
  private connectPromise?: Promise<void>;
  private connectGen = 0;
  private connectingWs?: WebSocket;
  private ws?: WebSocket;
  private wsSec?: SecSession;
  private wsPingTimer?: ReturnType<typeof setInterval>;
  private readonly httpTasks = new Set<RemoteTask>();
  private readonly mux: StreamMux;
  private wsSendChain: Promise<void> = Promise.resolve();

  private get pendingRpcs() {
    return this.mux.pendingRpcs;
  }

  private get streamTasks() {
    return this.mux.streamTasks;
  }

  private get streamSenders() {
    return this.mux.streamSenders;
  }

  private get streamReceivers() {
    return this.mux.streamReceivers;
  }

  private get earlyFrames() {
    return this.mux.earlyFrames;
  }

  private get earlyEvents() {
    return this.mux.earlyEvents;
  }

  constructor(url: string, token: string, options: DirectClientOptions = {}) {
    if (!token) {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "authentication token is required");
    }
    this.url = url;
    this.secretToken = token;
    const transport = options.transport === undefined ? "auto" : options.transport;
    if (transport !== "auto" && transport !== "http" && transport !== "ws") {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        `invalid transport: ${String(transport)} (expected "auto", "http", or "ws")`,
        "client.init",
      );
    }
    this.requestedTransport = transport;
    this.timeoutMs = options.timeoutMs ?? 30000;
    this.tlsOpts = buildNodeTlsOptions(options.tls);
    this.logger = options.logger;
    this.mux = new StreamMux({
      logger: this.logger,
      onFailAll: (_err, reason) => {
        for (const task of this.httpTasks) {
          task.onDisconnect(reason);
        }
        this.httpTasks.clear();
      },
    });
    this.wsPingIntervalMs =
      options.wsPingIntervalMs !== undefined && Number.isFinite(options.wsPingIntervalMs)
        ? Math.max(0, Math.trunc(options.wsPingIntervalMs))
        : DEFAULT_WS_PING_INTERVAL_MS;
    this.onDisconnectCb = options.onDisconnect;
    if (options.encrypt !== undefined && typeof options.encrypt !== "boolean") {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "encrypt must be a boolean");
    }
    this.encrypt = options.encrypt ?? false;
    this.httpTransport = new DirectHttpTransport({
      getToken: () => this.secretToken,
      defaultTimeoutMs: this.timeoutMs,
      tlsOpts: this.tlsOpts,
      encrypt: this.encrypt,
    });
  }

  get activeTransport(): "http" | "ws" | undefined {
    return this.activeTransportMode;
  }

  toJSON(): Record<string, unknown> {
    return {
      url: this.url,
      requestedTransport: this.requestedTransport,
      activeTransport: this.activeTransportMode,
      timeoutMs: this.timeoutMs,
    };
  }

  private stopWsKeepalive(): void {
    if (this.wsPingTimer) {
      clearInterval(this.wsPingTimer);
      this.wsPingTimer = undefined;
    }
  }

  private startWsKeepalive(ws: WebSocket): void {
    this.stopWsKeepalive();
    if (this.wsPingIntervalMs <= 0) {
      return;
    }
    let awaitingPong = false;
    ws.on("pong", () => {
      awaitingPong = false;
    });
    this.wsPingTimer = setInterval(() => {
      if (this.ws !== ws || ws.readyState !== WebSocket.OPEN) {
        this.stopWsKeepalive();
        return;
      }
      if (awaitingPong) {
        logWarn(this.logger, "WS keepalive pong timeout; terminating connection", { url: this.url });
        this.stopWsKeepalive();
        ws.terminate();
        return;
      }
      awaitingPong = true;
      try {
        ws.ping();
      } catch (err) {
        logWarn(this.logger, "WS keepalive ping failed", {
          error: err instanceof Error ? err.message : String(err),
        });
        this.stopWsKeepalive();
        ws.terminate();
      }
    }, this.wsPingIntervalMs);
    if (typeof this.wsPingTimer.unref === "function") {
      this.wsPingTimer.unref();
    }
  }

  private notifyDisconnect(reason: string): void {
    if (!this.onDisconnectCb) return;
    try {
      this.onDisconnectCb(reason);
    } catch (err) {
      logWarn(this.logger, "DirectClient onDisconnect callback threw", {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async performWsHandshake(ws: WebSocket): Promise<SecSession> {
    const sec = new SecSession({ isAgent: false, encrypt: this.encrypt });
    try {
      const initPkt = sec.buildInit(this.secretToken, "ws-dir:c2a", "");
      const hsTimeoutMs = Math.min(this.timeoutMs, HANDSHAKE_TIMEOUT_MS);
      if (!(hsTimeoutMs > 0)) {
        throw new OpsletError(ErrorCode.TIMEOUT, "WS handshake timed out");
      }

      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const doneOk = () => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve();
        };
        const doneErr = (err: Error) => {
          if (settled) return;
          settled = true;
          cleanup();
          if (ws.listenerCount("error") === 0) {
            ws.on("error", () => {});
          }
          reject(err);
        };
        const onMessage = (data: RawData, isBinary: boolean) => {
          if (!isBinary) {
            doneErr(new OpsletError(ErrorCode.UNAUTHORIZED, "WS handshake rejected non-binary frame"));
            return;
          }
          const buf = rawDataToBuffer(data);
          const rec = peekRecord(buf);
          if (
            rec &&
            rec.flags === RecType.AUTH_RESP &&
            rec.sid !== 0n &&
            rec.seq === 0n &&
            rec.verAlg !== sec.expectedVerAlg
          ) {
            doneErr(new OpsletError(ErrorCode.UNAUTHORIZED, "encryption mode mismatch"));
            return;
          }
          if (!sec.handleResp(this.secretToken, "ws-dir:a2c", "ws-dir", buf)) {
            doneErr(
              new OpsletError(
                ErrorCode.UNAUTHORIZED,
                "unauthorized (check token and encrypt mode)",
              ),
            );
            return;
          }
          doneOk();
        };
        const onClose = (code: number) => {
          if (code === 4401) {
            doneErr(
              new OpsletError(
                ErrorCode.UNAUTHORIZED,
                "unauthorized (check token and encrypt mode)",
              ),
            );
          } else {
            doneErr(new OpsletError(ErrorCode.INTERNAL_ERROR, `WS handshake closed (${code})`));
          }
        };
        const onError = (err: Error) => {
          doneErr(new OpsletError(ErrorCode.INTERNAL_ERROR, `WS handshake error: ${err.message}`));
        };
        const timer = setTimeout(() => {
          doneErr(new OpsletError(ErrorCode.TIMEOUT, "WS handshake timed out"));
        }, hsTimeoutMs);
        timer.unref?.();
        const cleanup = () => {
          clearTimeout(timer);
          ws.off("message", onMessage);
          ws.off("close", onClose);
          ws.off("error", onError);
        };
        ws.on("message", onMessage);
        ws.once("close", onClose);
        ws.once("error", onError);
        try {
          ws.send(initPkt, { binary: true }, (err) => {
            if (err) {
              doneErr(
                new OpsletError(
                  ErrorCode.INTERNAL_ERROR,
                  `WS handshake send failed: ${err.message}`,
                ),
              );
            }
          });
        } catch (err) {
          doneErr(
            new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              `WS handshake send failed: ${err instanceof Error ? err.message : String(err)}`,
            ),
          );
        }
      });

      return sec;
    } catch (err) {
      sec.reset();
      throw err;
    }
  }

  async connect(): Promise<void> {
    if (this.activeTransportMode) {
      return;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }
    const gen = this.connectGen;
    const pending = this.doConnect(gen).finally(() => {
      if (this.connectPromise === pending) {
        this.connectPromise = undefined;
      }
    });
    this.connectPromise = pending;
    return pending;
  }

  private async doConnect(gen: number, forceWs = false): Promise<void> {
    if (
      this.activeTransportMode &&
      (this.activeTransportMode === "ws" ? this.ws?.readyState === WebSocket.OPEN : !forceWs)
    ) {
      return;
    }
    const u = new URL(this.url);
    let want: DirectTransportMode = forceWs ? "ws" : this.requestedTransport;
    if (want === "auto" && (u.protocol === "ws:" || u.protocol === "wss:")) {
      want = "ws";
    }

    if (want === "ws" || want === "auto") {
      const wsUrl = buildWsUrl(this.url);
      let sock: WebSocket | undefined;
      try {
        const noopError = () => {};
        const ws = await new Promise<WebSocket>((resolve, reject) => {
          const isWss = wsUrl.startsWith("wss://");
          const currentSock = new WebSocket(wsUrl, {
            handshakeTimeout: Math.min(this.timeoutMs, 10000),
            maxPayload: 2 * 1024 * 1024,
            ...(isWss ? this.tlsOpts : {}),
          });
          sock = currentSock;
          this.connectingWs = currentSock;
          const onOpen = () => {
            currentSock.on("error", noopError);
            cleanup();
            resolve(currentSock);
          };
          const onUnexpected = (_req: unknown, res: http.IncomingMessage) => {
            currentSock.on("error", noopError);
            cleanup();
            res.resume();
            currentSock.terminate();
            if (res.statusCode === 401 && want === "ws") {
              reject(
                new OpsletError(
                  ErrorCode.UNAUTHORIZED,
                  "unauthorized (check token and encrypt mode)",
                ),
              );
            } else {
              reject(new Error(`WS handshake failed with HTTP ${res.statusCode}`));
            }
          };
          const onError = (err: Error) => {
            currentSock.on("error", noopError);
            cleanup();
            currentSock.terminate();
            reject(err);
          };
          const onClose = () => {
            currentSock.on("error", noopError);
            cleanup();
            reject(new Error("WebSocket closed before open"));
          };
          const cleanup = () => {
            currentSock.off("open", onOpen);
            currentSock.off("unexpected-response", onUnexpected);
            currentSock.off("error", onError);
            currentSock.off("close", onClose);
          };
          currentSock.once("open", onOpen);
          currentSock.once("unexpected-response", onUnexpected);
          currentSock.once("error", onError);
          currentSock.once("close", onClose);
        });
        if (this.connectGen !== gen) {
          ws.terminate();
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "client.connect");
        }
        let sec: SecSession;
        try {
          sec = await this.performWsHandshake(ws);
        } catch (hsErr) {
          ws.terminate();
          throw hsErr;
        }
        if (this.connectGen !== gen) {
          sec.reset();
          ws.terminate();
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "client.connect");
        }
        const prevWs = this.ws;
        this.stopWsKeepalive();
        this.wsSec?.reset();
        this.ws = ws;
        this.wsSec = sec;
        this.wsSendChain = Promise.resolve();
        this.activeTransportMode = "ws";
        this.attachWsHandlers(ws);
        ws.off("error", noopError);
        this.startWsKeepalive(ws);
        if (prevWs && prevWs !== ws) {
          prevWs.on("error", () => {});
          try {
            prevWs.terminate();
          } catch {
            // ignore cleanup errors on replaced socket
          }
        }
        return;
      } catch (err) {
        if (this.connectGen !== gen) {
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "client.connect");
        }
        if (err instanceof OpsletError && err.code === ErrorCode.UNAUTHORIZED) {
          throw err;
        }
        if (want === "ws") {
          throw err;
        }
        logDebug(this.logger, "WS auto-connect failed, falling back to HTTP", {
          url: this.url,
          error: err instanceof Error ? err.message : String(err),
        });
      } finally {
        if (sock && this.connectingWs === sock) {
          this.connectingWs = undefined;
        }
      }
    }

    if (this.connectGen !== gen) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "client.connect");
    }
    this.httpTransport.setBaseUrl(this.url);
    this.activeTransportMode = "http";
  }

  private attachWsHandlers(ws: WebSocket): void {
    let closed = false;
    let dispatchChain: Promise<void> = Promise.resolve();
    ws.on("message", (data: RawData, isBinary: boolean) => {
      const buf = rawDataToBuffer(data);
      dispatchChain = dispatchChain
        .then(async () => {
          if (closed || this.ws !== ws || !this.wsSec) return;
          if (!isBinary) {
            closed = true;
            ws.close(4401, "binary required");
            return;
          }
          const rec = peekRecord(buf);
          if (!rec || rec.flags === RecType.STATUS) {
            logDebug(this.logger, "dropped invalid WS security record", {
              status: "err",
            });
            return;
          }
          if (
            this.wsSec.hsInFlight &&
            monoMs() - this.wsSec.hsStartedMs >= HANDSHAKE_TIMEOUT_MS
          ) {
            this.wsSec.cancelHandshake();
          }
          if (rec.flags === RecType.AUTH_RESP && this.wsSec.hsInFlight) {
            if (rec.sid !== 0n && rec.seq === 0n && rec.verAlg !== this.wsSec.expectedVerAlg) {
              closed = true;
              ws.close(4401, "encryption mode mismatch");
              return;
            }
            if (!this.wsSec.handleResp(this.secretToken, "ws-dir:a2c", "ws-dir", buf)) {
              closed = true;
              ws.close(4401, "invalid rekey response");
            }
            return;
          }
          const unwrapped = this.wsSec.unwrapData("ws-dir:a2c", buf);
          if (unwrapped.status === "ver_mismatch") {
            closed = true;
            ws.close(4401, "encryption mode mismatch");
            return;
          }
          if (unwrapped.status !== "ok") {
            logDebug(this.logger, "dropped invalid WS security record", {
              status: unwrapped.status,
            });
            return;
          }
          if (unwrapped.flags === RecType.DATA_FRAME) {
            try {
              const frame = decodeFrameOne(unwrapped.payload);
              await this.dispatchFrame(frame);
            } catch (err) {
              logDebug(this.logger, "ignored malformed WS binary frame", {
                error: err instanceof Error ? err.message : String(err),
              });
            }
          } else if (unwrapped.flags === RecType.DATA_CTRL) {
            try {
              const env = parseEnvelope(unwrapped.payload);
              await this.handleEnvelope(env);
            } catch (err) {
              logDebug(this.logger, "ignored malformed WS JSON envelope", {
                error: err instanceof Error ? err.message : String(err),
              });
            }
          }
        })
        .catch((err) => {
          logWarn(this.logger, "unexpected error in WS dispatch loop", {
            error: err instanceof Error ? err.message : String(err),
          });
        });
    });

    ws.on("close", () => {
      closed = true;
      if (this.ws !== ws) return;
      this.stopWsKeepalive();
      this.ws = undefined;
      this.wsSec?.reset();
      this.wsSec = undefined;
      this.wsSendChain = Promise.resolve();
      if (this.activeTransportMode === "ws") {
        this.activeTransportMode = undefined;
      }
      const reason = "websocket closed";
      this.failAllPending(reason);
      this.notifyDisconnect(reason);
    });

    ws.on("error", (err) => {
      closed = true;
      if (this.ws !== ws) return;
      this.stopWsKeepalive();
      this.ws = undefined;
      this.wsSec?.reset();
      this.wsSec = undefined;
      this.wsSendChain = Promise.resolve();
      if (this.activeTransportMode === "ws") {
        this.activeTransportMode = undefined;
      }
      const reason = `websocket error: ${err.message}`;
      logWarn(this.logger, reason, { url: this.url });
      this.failAllPending(reason);
      this.notifyDisconnect(reason);
    });
  }

  async close(): Promise<void> {
    this.connectGen += 1;
    this.connectPromise = undefined;
    this.stopWsKeepalive();
    const pendingWs = this.connectingWs;
    this.connectingWs = undefined;
    const sock = this.ws;
    this.ws = undefined;
    this.wsSec?.reset();
    this.wsSec = undefined;
    this.wsSendChain = Promise.resolve();
    this.activeTransportMode = undefined;
    this.httpTransport.close();
    this.failAllPending("client closed");
    if (pendingWs && pendingWs !== sock) {
      pendingWs.on("error", () => {});
      try {
        pendingWs.terminate();
      } catch {
        // ignore cleanup errors on in-flight socket
      }
    }
    if (sock) {
      await new Promise<void>((resolve) => {
        if (sock.readyState === WebSocket.CLOSED) {
          resolve();
          return;
        }
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          sock.off("close", finish);
          resolve();
        };
        const timer = setTimeout(() => {
          sock.terminate();
          finish();
        }, 500);
        sock.once("close", finish);
        sock.close();
      });
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private failAllPending(reason: string): void {
    this.mux.failAll(reason);
  }

  private enqueueWsSend(fn: () => Promise<void>): Promise<void> {
    const next = this.wsSendChain.then(fn);
    this.wsSendChain = next.catch(() => {});
    return next;
  }

  private async maybeStartWsRekey(ws: WebSocket, wsSec: SecSession): Promise<void> {
    if (this.ws !== ws || this.wsSec !== wsSec || ws.readyState !== WebSocket.OPEN) {
      return;
    }
    const now = monoMs();
    if (wsSec.hsInFlight && now - wsSec.hsStartedMs >= HANDSHAKE_TIMEOUT_MS) {
      wsSec.cancelHandshake();
    }
    if (wsSec.hsInFlight) {
      return;
    }
    const initPkt = wsSec.buildInit(this.secretToken, "ws-dir:c2a", "", now);
    try {
      await new Promise<void>((resolve, reject) => {
        ws.send(initPkt, { binary: true }, (err) => (err ? reject(err) : resolve()));
      });
    } catch {
      wsSec.cancelHandshake();
    }
  }

  private async wsSendText(text: string): Promise<void> {
    const targetWs = this.ws;
    const targetSec = this.wsSec;
    if (!targetWs || !targetSec || targetWs.readyState !== WebSocket.OPEN) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected");
    }
    return this.enqueueWsSend(async () => {
      if (
        this.ws !== targetWs ||
        this.wsSec !== targetSec ||
        targetWs.readyState !== WebSocket.OPEN
      ) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected");
      }
      const { pkt, needRekey } = targetSec.wrapData(
        RecType.DATA_CTRL,
        "ws-dir:c2a",
        Buffer.from(text, "utf8"),
      );
      await new Promise<void>((resolve, reject) => {
        targetWs.send(pkt, { binary: true }, (err) => (err ? reject(err) : resolve()));
      });
      if (needRekey) {
        await this.maybeStartWsRekey(targetWs, targetSec);
      }
    });
  }

  private async wsSendFrame(frame: FrameInput): Promise<void> {
    const encoded = encodeFrame(frame);
    const targetWs = this.ws;
    const targetSec = this.wsSec;
    if (!targetWs || !targetSec || targetWs.readyState !== WebSocket.OPEN) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected");
    }
    return this.enqueueWsSend(async () => {
      if (
        this.ws !== targetWs ||
        this.wsSec !== targetSec ||
        targetWs.readyState !== WebSocket.OPEN
      ) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected");
      }
      const { pkt, needRekey } = targetSec.wrapData(RecType.DATA_FRAME, "ws-dir:c2a", encoded);
      await new Promise<void>((resolve, reject) => {
        targetWs.send(pkt, { binary: true }, (err) => (err ? reject(err) : resolve()));
      });
      if (needRekey) {
        await this.maybeStartWsRekey(targetWs, targetSec);
      }
    });
  }

  private async sendControlEvent(op: string, data: Record<string, unknown>): Promise<void> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "WebSocket not connected", op);
    }
    const env = makeEventEnvelope(op, data);
    await this.wsSendText(serializeEnvelope(env));
  }

  private async sendFileAbort(
    xferId: string,
    streamId: number,
    reason: string,
    resumeId?: string,
  ): Promise<void> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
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
      const sendPromise = Promise.resolve().then(() => this.wsSendText(serializeEnvelope(env)));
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
    } catch {
      // best-effort abort notification
    }
  }

  private async handleEnvelope(env: Envelope): Promise<void> {
    await this.mux.handleEnvelope(env);
  }

  private async dispatchFrame(frame: Frame): Promise<void> {
    await this.mux.dispatchFrame(frame);
  }

  private async flushEarly(streamId: number): Promise<void> {
    await this.mux.flushEarly(streamId);
  }

  async rpc(
    op: string,
    data: Record<string, unknown> = {},
    opts: { timeoutMs?: number; onReply?: (data: Record<string, unknown>) => void } = {},
  ): Promise<Record<string, unknown>> {
    await this.connect();
    const effTimeout = opts.timeoutMs ?? this.timeoutMs;
    const env = makeReqEnvelope(op, data);

    if (this.activeTransportMode === "http") {
      const resp = await this.httpTransport.requestText(`${this.httpTransport.baseUrl}/v1/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: serializeEnvelope(env),
        timeoutMs: effTimeout,
        timeoutMsg: `RPC '${op}' timed out`,
        op,
      });
      let respEnv: Envelope;
      try {
        respEnv = parseEnvelope(resp.text);
      } catch {
        if (resp.status === 401) {
          throw new OpsletError(
            ErrorCode.UNAUTHORIZED,
            "unauthorized (check token and encrypt mode)",
            op,
          );
        }
        throw new OpsletError(
          ErrorCode.INTERNAL_ERROR,
          `HTTP ${resp.status}: ${resp.text.slice(0, 200)}`,
          op,
        );
      }
      if (respEnv.err) {
        throw new OpsletError(respEnv.err.code, respEnv.err.msg, respEnv.op);
      }
      const out = respEnv.data ?? {};
      if (opts.onReply) {
        opts.onReply(out);
      }
      return out;
    }

    return this.wsRpc(op, data, opts);
  }

  private wsRpc(
    op: string,
    data: Record<string, unknown> = {},
    opts: { timeoutMs?: number; onReply?: (data: Record<string, unknown>) => void } = {},
  ): Promise<Record<string, unknown>> {
    const effTimeout = opts.timeoutMs ?? this.timeoutMs;
    const env = makeReqEnvelope(op, data);
    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRpcs.delete(env.id);
        reject(new OpsletError(ErrorCode.TIMEOUT, `RPC '${op}' timed out`, op));
      }, effTimeout);

      this.pendingRpcs.set(env.id, {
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

      this.wsSendText(serializeEnvelope(env)).catch((err) => {
        clearTimeout(timer);
        this.pendingRpcs.delete(env.id);
        reject(err);
      });
    });
  }

  private wsRpcForGen(
    expectedGen: number,
    op: string,
    data: Record<string, unknown> = {},
    opts: { timeoutMs?: number; onReply?: (data: Record<string, unknown>) => void } = {},
  ): Promise<Record<string, unknown>> {
    if (this.connectGen !== expectedGen) {
      return Promise.reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", op));
    }
    if (
      this.activeTransportMode !== "ws" ||
      !this.ws ||
      this.ws.readyState !== WebSocket.OPEN
    ) {
      return Promise.reject(
        new OpsletError(ErrorCode.INTERNAL_ERROR, "websocket not connected", op),
      );
    }
    return this.wsRpc(op, data, opts);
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
    await this.connect();
    if (this.activeTransportMode === "http") {
      return this.httpTransport.fetchLog(validTaskId, offset, limit);
    }
    return this.rpc("exec.log", { task_id: validTaskId, offset, limit });
  }

  async exec(cmdOrOpts: string | ExecOptions): Promise<ExecResult> {
    await this.connect();
    const opts = normalizeExecOptions(cmdOrOpts);
    if (!opts.cmd && !opts.script) {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "cmd or script is required", "exec.run");
    }

    if (this.activeTransportMode === "http" && !opts.onStdout && !opts.onStderr) {
      const payload = buildExecRunPayload(opts, false, true);
      const rpcTimeout = Math.max(this.timeoutMs, (opts.timeoutMs ?? 60000) + 10000);
      const data = await this.rpc("exec.run", payload, { timeoutMs: rpcTimeout });
      const captureOutput = opts.captureOutput ?? true;
      let stdout = captureOutput ? String(data.stdout ?? "") : "";
      let stderr = captureOutput ? String(data.stderr ?? "") : "";
      let truncated = Boolean(data.truncated);
      if (captureOutput && opts.maxOutputBytes !== undefined && Number.isFinite(opts.maxOutputBytes)) {
        const cap = Math.max(0, Math.trunc(opts.maxOutputBytes));
        const outBuf = Buffer.from(stdout, "utf8");
        const errBuf = Buffer.from(stderr, "utf8");
        if (outBuf.length + errBuf.length > cap) {
          truncated = true;
          const outTake = Math.min(outBuf.length, cap);
          const errTake = Math.min(errBuf.length, cap - outTake);
          stdout = outBuf.subarray(0, outTake).toString("utf8");
          stderr = errBuf.subarray(0, errTake).toString("utf8");
        }
      }
      return {
        taskId: String(data.task_id ?? ""),
        exitCode: typeof data.exit_code === "number" ? data.exit_code : -1,
        reason: String(data.reason ?? "ok"),
        stdout,
        stderr,
        truncated,
        durationMs: typeof data.duration_ms === "number" ? data.duration_ms : undefined,
      };
    }

    const task = await this.spawn({
      ...opts,
      stdinEof: opts.stdinEof ?? true,
    });
    return task.wait();
  }

  async spawn(cmdOrOpts: string | ExecOptions): Promise<RemoteTask> {
    await this.connect();
    const opts = normalizeExecOptions(cmdOrOpts);
    if (!opts.cmd && !opts.script) {
      throw new OpsletError(ErrorCode.BAD_REQUEST, "cmd or script is required", "exec.run");
    }

    if (this.activeTransportMode === "http") {
      const payload = buildExecRunPayload(opts, true, false);
      const data = await this.rpc("exec.run", payload);
      const taskId = validateTaskId(data.task_id, "exec.run");
      const task = new RemoteTask({
        taskId,
        streamId: Number(data.stream_id),
        rpcFn: (op, d) => this.rpc(op, d),
        onStdout: opts.onStdout,
        onStderr: opts.onStderr,
        expectEofFrame: false,
        captureOutput: opts.captureOutput,
        maxOutputBytes: opts.maxOutputBytes,
        onCleanup: () => {
          this.httpTasks.delete(task);
        },
      });
      this.httpTasks.add(task);
      task.startHttpLogPoller((id, off, lim, sig) =>
        this.httpTransport.fetchLog(id, off, lim, sig),
      );
      return task;
    }

    return spawnStreamTask(opts, {
      mux: this.mux,
      rpc: (op, d, rpcOpts) => this.rpc(op, d, rpcOpts),
      sendStdinFrameFn: (f) => this.wsSendFrame(f),
    });
  }

  async putFile(
    localSrc: FileSource,
    remotePath: string,
    options: PutFileOptions = {},
  ): Promise<FileTransferResult> {
    const startGen = this.connectGen;
    await this.connect();
    if (this.connectGen !== startGen) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "file.put");
    }
    const chunkSize = normalizeChunkSize(options.chunkSize, DEFAULT_STREAM_CHUNK_SIZE);
    const overwrite = options.overwrite ?? true;

    if (this.activeTransportMode === "http") {
      return this.httpTransport.putFile(localSrc, remotePath, {
        mode: options.mode,
        overwrite,
        segmentSize: options.segmentSize,
        resumeId: options.resumeId,
        timeoutMs: options.timeoutMs,
        onProgress: options.onProgress,
      });
    }
    return this.putFileWs(localSrc, remotePath, {
      mode: options.mode,
      overwrite,
      chunkSize,
      segmentSize: options.segmentSize,
      window: options.window,
      resumeId: options.resumeId,
      timeoutMs: options.timeoutMs,
      onProgress: options.onProgress,
      startGen,
    });
  }

  private async ensureWsConnectedForResume(expectedGen?: number): Promise<void> {
    const gen = expectedGen ?? this.connectGen;
    for (;;) {
      if (this.connectGen !== gen) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed");
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN && this.activeTransportMode === "ws") {
        return;
      }
      if (this.connectPromise) {
        await this.connectPromise;
        continue;
      }
      const pending = this.doConnect(gen, true).finally(() => {
        if (this.connectPromise === pending) {
          this.connectPromise = undefined;
        }
      });
      this.connectPromise = pending;
      await pending;
      if (this.connectGen !== gen) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed");
      }
      if (this.activeTransportMode !== "ws" || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "WebSocket not connected");
      }
      return;
    }
  }

  private async putFileWs(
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
      startGen: number;
    },
  ): Promise<FileTransferResult> {
    const ackTimeoutMs = opts.timeoutMs ?? Math.max(this.timeoutMs, 30000);
    const startGen = opts.startGen;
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
        mux: this.mux,
        rpc: (op, d, rpcOpts) => this.wsRpcForGen(startGen, op, d, rpcOpts),
        sendFrame: (f) => this.wsSendFrame(f),
        sendEvent: (op, d) => this.sendControlEvent(op, d),
        sendFileAbort: (xferId, streamId, reason, rid) =>
          this.sendFileAbort(xferId, streamId, reason, rid),
        ensureConnected: () => this.ensureWsConnectedForResume(startGen),
        shouldRetry: () => this.connectGen === startGen,
      },
    );
  }

  async getFile(
    remotePath: string,
    localDst: FileTarget,
    options: GetFileOptions = {},
  ): Promise<FileTransferResult> {
    const rangeHeader = options.range !== undefined ? formatByteRange(options.range) : undefined;
    const startGen = this.connectGen;
    await this.connect();
    if (this.connectGen !== startGen) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "client closed", "file.get");
    }
    const chunkSize = normalizeChunkSize(options.chunkSize, DEFAULT_STREAM_CHUNK_SIZE);

    if (this.activeTransportMode === "http") {
      return this.httpTransport.getFile(
        remotePath,
        localDst,
        options.onProgress,
        options.timeoutMs,
        rangeHeader,
      );
    }
    if (rangeHeader !== undefined) {
      throw new OpsletError(
        ErrorCode.NOT_SUPPORTED,
        "byte range download is only supported over HTTP transport",
        "file.get",
      );
    }
    return this.getFileWs(
      remotePath,
      localDst,
      chunkSize,
      options.segmentSize,
      options.window,
      options.onProgress,
      options.timeoutMs,
      startGen,
    );
  }

  private async getFileWs(
    remotePath: string,
    localDst: FileTarget,
    chunkSize: number,
    segmentSize: number | undefined,
    window: number | undefined,
    onProgress?: ProgressCallback,
    timeoutMs?: number,
    startGen: number = this.connectGen,
  ): Promise<FileTransferResult> {
    const idleTimeoutMs = timeoutMs ?? Math.max(this.timeoutMs, 30000);
    return getFileViaStream(
      remotePath,
      localDst,
      { chunkSize, segmentSize, window, idleTimeoutMs, onProgress },
      {
        mux: this.mux,
        rpc: (op, d, rpcOpts) => this.wsRpcForGen(startGen, op, d, rpcOpts),
        sendAck: (f) => this.wsSendFrame(f),
        sendEvent: (op, d) => this.sendControlEvent(op, d),
        sendFileAbort: (xferId, streamId, reason, rid) =>
          this.sendFileAbort(xferId, streamId, reason, rid),
        ensureConnected: () => this.ensureWsConnectedForResume(startGen),
        shouldRetry: () => this.connectGen === startGen,
      },
    );
  }
}
