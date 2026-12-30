// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import crypto from "node:crypto";

import type { ConsoleHub } from "./console.js";
import { logDebug, logError, logWarn, type OpsletLogger } from "./logger.js";
import {
  encodeFrame,
  ErrorCode,
  type Envelope,
  FRAME_HDR_SIZE,
  type FrameInput,
  makeReqEnvelope,
  MAX_FRAME_PAYLOAD,
  OpsletError,
  parseEnvelope,
  serializeEnvelope,
} from "./protocol.js";
import {
  isValidCtrlId,
  isValidMqttPrefix,
  isValidNodeId,
  monoMs,
  openMqttStatus,
  peekRecord,
  RecType,
  SEC_OVERHEAD,
  SEC_STATUS_MAX_SIZE,
  SEC_STATUS_MIN_SIZE,
  SEC_VER_ALG_AEAD,
  SecSession,
} from "./sec.js";
import { buildNodeTlsOptions, type TlsOptions } from "./tls.js";

const MAX_MQTT_CTRL_BYTES = 2 * 1024 * 1024;
const MAX_MQTT_STREAM_BYTES = SEC_OVERHEAD + FRAME_HDR_SIZE + MAX_FRAME_PAYLOAD;
const HANDSHAKE_TIMEOUT_MS = 5_000;
const HANDSHAKE_RETRY_MS = 1_500;
const INIT_INFO_TIMEOUT_MS = 5_000;
const LIVENESS_PROBE_MIN_INTERVAL_MS = 3_000;
const LIVENESS_PROBE_TIMEOUT_MS = 5_000;
const AUTH_RESET_MIN_INTERVAL_MS = 1_000;
const CTRL_PUBLISH_TIMEOUT_MS = 5_000;
const MAX_NODE_DISPATCH_QUEUE = 256;
const MAX_RATE_LIMIT_ENTRIES = 4096;
const STATUS_MODE_MISMATCH_LOG_MS = 60_000;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

type InboundKind = "status" | "ctrlUp" | "streamUp";

interface AuthWaiter {
  finish(ok: boolean): void;
  abort(): void;
}

interface InfoWaiter {
  id: string;
  resolve(env: Envelope): void;
  reject(err: Error): void;
}

export interface MqttBridgeOptions {
  prefix?: string;
  username?: string;
  password?: string;
  clientId?: string;
  controllerId?: string;
  qos?: 0 | 1;
  keepalive?: number;
  tls?: TlsOptions;
  logger?: OpsletLogger;
}

interface MqttClientLike {
  on(event: string, listener: (...args: any[]) => void): this;
  once(event: string, listener: (...args: any[]) => void): this;
  off(event: string, listener: (...args: any[]) => void): this;
  subscribe(
    topic: string | string[],
    opts: { qos: 0 | 1 },
    cb?: (err?: Error | null, granted?: Array<{ topic: string; qos: number }>) => void,
  ): void;
  publish(
    topic: string,
    message: string | Buffer,
    opts: { qos: 0 | 1; retain?: boolean },
    cb?: (err?: Error | null) => void,
  ): void;
  end(force?: boolean, opts?: Record<string, unknown>, cb?: () => void): void;
  reconnect?: () => void;
  stream?: { destroy?: () => void };
}

export class MqttBridge {
  public readonly hub: ConsoleHub;
  public readonly brokerUrl: string;
  public readonly prefix: string;
  public readonly username?: string;
  public readonly password?: string;
  public readonly clientId: string;
  public readonly controllerId: string;
  public readonly qos: 0 | 1;
  public readonly keepalive: number;
  private readonly tlsOpts: Record<string, unknown>;
  private readonly logger?: OpsletLogger;

  private client?: MqttClientLike;
  private started = false;
  private startPromise?: Promise<void>;
  private abortStart?: (err: Error) => void;
  private brokerOffline = false;
  private readonly registeredNodes = new Set<string>();
  private readonly pendingOfflineNodes = new Set<string>();
  private readonly nodeSec = new Map<string, SecSession>();
  private readonly lastResetMs = new Map<string, number>();
  private readonly lastProbeMs = new Map<string, number>();
  private lastStatusMismatchLogMs = 0;
  private statusMismatchSuppressed = 0;
  private readonly activeProbes = new Map<string, Promise<void>>();
  private readonly inflightProbes = new Set<Promise<void>>();
  private readonly delayedProbeTimers = new Map<string, ReturnType<typeof setTimeout>>();
  /** Nodes that announced online:true while a liveness probe was already in flight. */
  private readonly onlineDuringProbe = new Set<string>();
  private readonly nodeDispatchQueues = new Map<
    string,
    { chain: Promise<void>; pending: number }
  >();
  private readonly pendingPublishes = new Set<(err: Error) => void>();
  /** Per-node activation tasks; guarantees one handshake/info flow at a time. */
  private readonly activationTasks = new Map<string, Promise<void>>();
  /** Nodes needing a fresh activation immediately after the current task settles. */
  private readonly pendingReactivation = new Set<string>();
  private readonly authWaiters = new Map<string, AuthWaiter>();
  private readonly infoWaiters = new Map<string, InfoWaiter>();
  private initRequestSeq = 0;
  /** Bumped on every broker drop/stop so stale activations cannot re-register. */
  private connectionEpoch = 0;
  private offlineChain: Promise<void> = Promise.resolve();

  constructor(hub: ConsoleHub, brokerUrl: string, options: MqttBridgeOptions = {}) {
    this.hub = hub;
    this.brokerUrl = brokerUrl;
    const prefix = options.prefix ?? "opslet";
    if (!isValidMqttPrefix(prefix)) {
      throw new Error(`invalid MQTT prefix: ${prefix}`);
    }
    this.prefix = prefix;
    this.username = options.username;
    this.password = options.password;
    this.clientId = options.clientId ?? `opslet-hub-${crypto.randomBytes(4).toString("hex")}`;
    if (options.controllerId !== undefined) {
      if (!isValidCtrlId(options.controllerId)) {
        throw new Error(`invalid MQTT controllerId: ${options.controllerId}`);
      }
      this.controllerId = options.controllerId;
    } else {
      this.controllerId = `c-${crypto.randomBytes(12).toString("hex")}`;
    }
    this.qos = options.qos ?? 1;
    this.keepalive = options.keepalive ?? 30;
    this.tlsOpts = buildNodeTlsOptions(options.tls);
    this.logger = options.logger ?? hub.logger;
  }

  // ------------------------------------------------------------------
  // Topic / AAD helpers (single source of truth for the c/{ctrl_id} layout)
  // ------------------------------------------------------------------

  private topicStatus(): string {
    return `${this.prefix}/+/status`;
  }

  private topicCtrlUpPattern(): string {
    return `${this.prefix}/+/c/${this.controllerId}/ctrl/up`;
  }

  private topicStreamUpPattern(): string {
    return `${this.prefix}/+/c/${this.controllerId}/stream/up`;
  }

  private topicCtrlDown(nodeId: string): string {
    return `${this.prefix}/${nodeId}/c/${this.controllerId}/ctrl/down`;
  }

  private topicStreamDown(nodeId: string): string {
    return `${this.prefix}/${nodeId}/c/${this.controllerId}/stream/down`;
  }

  private channelId(nodeId: string): string {
    return `mqtt:${this.prefix}/${nodeId}/c/${this.controllerId}`;
  }

  private aadCtrlDown(nodeId: string): string {
    return `mqtt:c2a:${this.topicCtrlDown(nodeId)}`;
  }

  private aadCtrlUp(nodeId: string): string {
    return `mqtt:a2c:${this.prefix}/${nodeId}/c/${this.controllerId}/ctrl/up`;
  }

  private aadStreamDown(nodeId: string): string {
    return `mqtt:c2a:${this.topicStreamDown(nodeId)}`;
  }

  private aadStreamUp(nodeId: string): string {
    return `mqtt:a2c:${this.prefix}/${nodeId}/c/${this.controllerId}/stream/up`;
  }

  /**
   * Parse a subscribed topic into (node_id, kind). Returns null for anything
   * outside the three topics this bridge subscribes to, including packets that
   * carry another controller instance's `ctrl_id`.
   */
  private parseTopic(topic: string): { nodeId: string; kind: InboundKind } | null {
    const prefixSlash = `${this.prefix}/`;
    if (!topic.startsWith(prefixSlash)) return null;
    const rest = topic.slice(prefixSlash.length);
    const slashIdx = rest.indexOf("/");
    if (slashIdx <= 0) return null;
    const nodeId = rest.slice(0, slashIdx);
    if (!isValidNodeId(nodeId)) return null;
    const sub = rest.slice(slashIdx + 1);
    if (sub === "status") return { nodeId, kind: "status" };
    const ctrlPrefix = `c/${this.controllerId}/`;
    if (!sub.startsWith(ctrlPrefix)) return null;
    const tail = sub.slice(ctrlPrefix.length);
    if (tail === "ctrl/up") return { nodeId, kind: "ctrlUp" };
    if (tail === "stream/up") return { nodeId, kind: "streamUp" };
    return null;
  }

  // ------------------------------------------------------------------
  // Publish / dispatch plumbing
  // ------------------------------------------------------------------

  private abortPendingPublishes(reason: string): void {
    if (this.pendingPublishes.size === 0) return;
    const err = new OpsletError(ErrorCode.INTERNAL_ERROR, reason);
    const aborters = Array.from(this.pendingPublishes);
    this.pendingPublishes.clear();
    for (const abort of aborters) {
      abort(err);
    }
  }

  private publishBuffer(
    topic: string,
    buf: Buffer,
    timeoutMs = CTRL_PUBLISH_TIMEOUT_MS,
  ): Promise<void> {
    const cl = this.client;
    if (!cl) {
      return Promise.reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge not started"));
    }
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const finish = (err?: Error | null) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        this.pendingPublishes.delete(onAbort);
        if (err) reject(err);
        else resolve();
      };
      const onAbort = (err: Error) => {
        finish(err);
      };
      this.pendingPublishes.add(onAbort);
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          finish(new OpsletError(ErrorCode.TIMEOUT, "MQTT publish timed out"));
        }, timeoutMs);
      }
      try {
        cl.publish(topic, buf, { qos: this.qos, retain: false }, (err) => {
          finish(err);
        });
      } catch (err) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private enqueueNodeTask(nodeId: string, fn: () => Promise<void>): void {
    let entry = this.nodeDispatchQueues.get(nodeId);
    if (!entry) {
      if (this.nodeDispatchQueues.size >= MAX_RATE_LIMIT_ENTRIES) {
        logWarn(this.logger, "MQTT dispatch queue table full; dropping packet", { nodeId });
        return;
      }
      entry = { chain: Promise.resolve(), pending: 0 };
      this.nodeDispatchQueues.set(nodeId, entry);
    }
    if (entry.pending >= MAX_NODE_DISPATCH_QUEUE) {
      logWarn(this.logger, "MQTT per-node dispatch queue full; dropping packet", {
        nodeId,
        pending: entry.pending,
      });
      return;
    }
    entry.pending += 1;
    const cur = entry;
    cur.chain = cur.chain
      .catch(() => {})
      .then(fn)
      .finally(() => {
        cur.pending -= 1;
        if (cur.pending <= 0 && this.nodeDispatchQueues.get(nodeId) === cur) {
          this.nodeDispatchQueues.delete(nodeId);
        }
      });
  }

  // ------------------------------------------------------------------
  // Activation state machine
  // ------------------------------------------------------------------

  private deleteNodeSec(nodeId: string): void {
    const sec = this.nodeSec.get(nodeId);
    if (sec) {
      sec.reset();
      this.nodeSec.delete(nodeId);
    }
  }

  private clearAllNodeSec(): void {
    for (const sec of this.nodeSec.values()) {
      sec.reset();
    }
    this.nodeSec.clear();
  }

  private ensureSecSession(nodeId: string, encrypt: boolean): SecSession {
    const existing = this.nodeSec.get(nodeId);
    if (existing && existing.encrypt === encrypt) return existing;
    if (existing) {
      existing.reset();
      this.nodeSec.delete(nodeId);
    } else if (this.nodeSec.size >= MAX_RATE_LIMIT_ENTRIES) {
      const now = monoMs();
      for (const [nid, sec] of Array.from(this.nodeSec.entries())) {
        if (
          !sec.isReady &&
          !sec.hsInFlight &&
          !sec.hasLivePending(now) &&
          !this.activationTasks.has(nid)
        ) {
          sec.reset();
          this.nodeSec.delete(nid);
        }
      }
      if (this.nodeSec.size >= MAX_RATE_LIMIT_ENTRIES) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT session table is full");
      }
    }
    const created = new SecSession({ isAgent: false, encrypt });
    this.nodeSec.set(nodeId, created);
    return created;
  }

  private abortInfoWaiter(nodeId: string, reason: string): void {
    const waiter = this.infoWaiters.get(nodeId);
    if (waiter) {
      this.infoWaiters.delete(nodeId);
      waiter.reject(new OpsletError(ErrorCode.INTERNAL_ERROR, reason));
    }
  }

  /** Start (or join) a per-node activation task. Never awaited inside a dispatch queue. */
  private startActivation(nodeId: string, opts: { restart?: boolean } = {}): Promise<void> {
    if (!this.client) return Promise.resolve();
    const existing = this.activationTasks.get(nodeId);
    if (existing) {
      if (opts.restart || this.pendingOfflineNodes.has(nodeId)) {
        this.pendingReactivation.add(nodeId);
        if (opts.restart) {
          this.abortInfoWaiter(nodeId, "MQTT session reset by agent");
        }
      }
      return existing;
    }
    const epoch = this.connectionEpoch;
    let task: Promise<void>;
    task = this.runActivation(nodeId, epoch).finally(() => {
      if (this.activationTasks.get(nodeId) === task) {
        this.activationTasks.delete(nodeId);
      }
      if (
        this.pendingReactivation.delete(nodeId) &&
        this.client &&
        epoch === this.connectionEpoch
      ) {
        void this.startActivation(nodeId).catch(() => {});
      }
    });
    this.activationTasks.set(nodeId, task);
    return task;
  }

  private async runActivation(nodeId: string, epoch: number): Promise<void> {
    if (!this.client) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge not started");
    }
    let succeeded = false;
    try {
      const sk = await this.hub.resolveSecret(nodeId);
      if (!sk || epoch !== this.connectionEpoch) return;
      let encrypt: boolean;
      try {
        encrypt = await this.hub.resolveEncrypt(nodeId);
      } catch (err) {
        logError(this.logger, "resolveEncrypt failed during MQTT activation", {
          nodeId,
          error: err instanceof Error ? err.message : String(err),
        });
        return;
      }
      if (epoch !== this.connectionEpoch) return;
      const sec = this.ensureSecSession(nodeId, encrypt);
      this.pendingReactivation.delete(nodeId);
      if (!(await this.performHandshake(nodeId, sec, sk, epoch))) return;
      if (epoch !== this.connectionEpoch || this.nodeSec.get(nodeId) !== sec) return;
      succeeded = await this.requestNodeInfo(nodeId, sec, epoch);
    } finally {
      if (!succeeded && epoch === this.connectionEpoch && !this.pendingReactivation.has(nodeId)) {
        const curSec = this.nodeSec.get(nodeId);
        if (curSec && !curSec.isReady && !curSec.hsInFlight && !curSec.hasLivePending()) {
          this.deleteNodeSec(nodeId);
        }
        if (this.registeredNodes.has(nodeId) && (!curSec || !curSec.isReady)) {
          this.registeredNodes.delete(nodeId);
          this.deleteNodeSec(nodeId);
          this.cancelLivenessProbe(nodeId);
          this.pendingOfflineNodes.add(nodeId);
          try {
            await this.hub.setMqttNodeOffline(nodeId);
          } catch {
            // isolate offline callback errors
          } finally {
            this.pendingOfflineNodes.delete(nodeId);
          }
        }
      }
    }
  }

  private waitAuthResp(
    nodeId: string,
    timeoutMs: number,
  ): { promise: Promise<boolean>; waiter: AuthWaiter } {
    let waiter!: AuthWaiter;
    const promise = new Promise<boolean>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        waiter.finish(false);
      }, timeoutMs);
      const cleanup = () => {
        clearTimeout(timer);
        if (this.authWaiters.get(nodeId) === waiter) this.authWaiters.delete(nodeId);
      };
      waiter = {
        finish: (ok: boolean) => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve(ok);
        },
        abort: () => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT activation aborted"));
        },
      };
      this.authWaiters.set(nodeId, waiter);
    });
    return { promise, waiter };
  }

  private async performHandshake(
    nodeId: string,
    sec: SecSession,
    sk: string,
    epoch: number,
  ): Promise<boolean> {
    let completed = false;
    try {
      const deadline = monoMs() + HANDSHAKE_TIMEOUT_MS;
      while (monoMs() < deadline) {
        if (epoch !== this.connectionEpoch || this.nodeSec.get(nodeId) !== sec) {
          return false;
        }
        const remaining = deadline - monoMs();
        if (remaining <= 0) break;
        const { promise: wait, waiter } = this.waitAuthResp(
          nodeId,
          Math.min(HANDSHAKE_RETRY_MS, remaining),
        );
        void wait.catch(() => {});
        let pkt: Buffer;
        try {
          pkt = sec.buildInit(sk, this.aadCtrlDown(nodeId), nodeId);
          await this.publishBuffer(this.topicCtrlDown(nodeId), pkt);
        } catch (err) {
          waiter.abort();
          await wait.catch(() => false);
          throw err;
        }
        if (epoch !== this.connectionEpoch || this.nodeSec.get(nodeId) !== sec) {
          waiter.abort();
          await wait.catch(() => false);
          return false;
        }
        if (await wait) {
          if (epoch !== this.connectionEpoch || this.nodeSec.get(nodeId) !== sec) {
            return false;
          }
          completed = true;
          return true;
        }
      }
      return false;
    } finally {
      if (!completed) {
        sec.cancelHandshake();
      }
    }
  }

  private waitInfoResp(
    nodeId: string,
    id: string,
    timeoutMs: number,
  ): { promise: Promise<Envelope>; waiter: InfoWaiter } {
    let waiter!: InfoWaiter;
    const promise = new Promise<Envelope>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        waiter.reject(new OpsletError(ErrorCode.TIMEOUT, "MQTT sys.info timed out", "sys.info"));
      }, timeoutMs);
      const cleanup = () => {
        clearTimeout(timer);
        if (this.infoWaiters.get(nodeId) === waiter) this.infoWaiters.delete(nodeId);
      };
      waiter = {
        id,
        resolve: (env: Envelope) => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve(env);
        },
        reject: (err: Error) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        },
      };
      this.infoWaiters.set(nodeId, waiter);
    });
    return { promise, waiter };
  }

  private async requestNodeInfo(
    nodeId: string,
    sec: SecSession,
    epoch: number,
  ): Promise<boolean> {
    if (epoch !== this.connectionEpoch) return false;
    this.initRequestSeq += 1;
    const requestId = `mqtt-init-${this.initRequestSeq.toString(16)}`;
    const env = makeReqEnvelope("sys.info", {}, requestId);
    const text = serializeEnvelope(env);
    const { promise: wait, waiter } = this.waitInfoResp(nodeId, requestId, INIT_INFO_TIMEOUT_MS);
    void wait.catch(() => {});
    try {
      if (!sec.isReady || this.nodeSec.get(nodeId) !== sec) {
        throw new OpsletError(
          ErrorCode.UNAUTHORIZED,
          `MQTT node session not authenticated: ${nodeId}`,
        );
      }
      const raw = sec.wrapData(RecType.DATA_CTRL, this.aadCtrlDown(nodeId), Buffer.from(text, "utf8")).pkt;
      await this.publishBuffer(this.topicCtrlDown(nodeId), raw);
      if (epoch !== this.connectionEpoch) {
        waiter.reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT activation superseded"));
        await wait.catch(() => undefined);
        return false;
      }
      const resp = await wait;
      if (epoch !== this.connectionEpoch) {
        return false;
      }
      if (
        !sec.isReady ||
        this.nodeSec.get(nodeId) !== sec ||
        this.pendingReactivation.has(nodeId)
      ) {
        return false;
      }
      if (resp.err) {
        throw new OpsletError(resp.err.code, resp.err.msg, "sys.info");
      }
      const data = resp.data ?? {};
      const bodyNodeId = typeof data.node_id === "string" ? data.node_id : "";
      if (bodyNodeId !== nodeId) {
        throw new OpsletError(
          ErrorCode.INTERNAL_ERROR,
          `MQTT sys.info node_id mismatch: expected ${nodeId}, got ${bodyNodeId || "<empty>"}`,
          "sys.info",
        );
      }
      const { sendCtrl, sendFrame } = this.makeSendCallbacks(nodeId);
      const wasRegistered = this.registeredNodes.has(nodeId);
      this.pendingOfflineNodes.delete(nodeId);
      this.registeredNodes.add(nodeId);
      try {
        await this.hub.registerMqttNode(nodeId, sendCtrl, sendFrame, data);
      } catch (regErr) {
        if (epoch === this.connectionEpoch && !wasRegistered) {
          this.registeredNodes.delete(nodeId);
        }
        throw regErr;
      }
      if (epoch !== this.connectionEpoch) {
        return false;
      }
      if (
        !sec.isReady ||
        this.nodeSec.get(nodeId) !== sec ||
        this.pendingReactivation.has(nodeId)
      ) {
        return false;
      }
      this.cancelLivenessProbe(nodeId);
      return true;
    } catch (err) {
      waiter.reject(err instanceof Error ? err : new Error(String(err)));
      await wait.catch(() => undefined);
      throw err;
    }
  }

  // ------------------------------------------------------------------
  // Liveness probing
  // ------------------------------------------------------------------

  private cancelDelayedProbe(nodeId: string): void {
    const timer = this.delayedProbeTimers.get(nodeId);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.delayedProbeTimers.delete(nodeId);
    }
  }

  private cancelAllDelayedProbes(): void {
    for (const timer of this.delayedProbeTimers.values()) {
      clearTimeout(timer);
    }
    this.delayedProbeTimers.clear();
  }

  private cancelLivenessProbe(nodeId: string): void {
    this.cancelDelayedProbe(nodeId);
    this.onlineDuringProbe.delete(nodeId);
    this.activeProbes.delete(nodeId);
  }

  private triggerLivenessProbe(nodeId: string): void {
    if (!this.client) return;
    if (!this.registeredNodes.has(nodeId) || this.activeProbes.has(nodeId)) {
      return;
    }
    const sec = this.nodeSec.get(nodeId);
    const expectedSid = sec ? sec.activeSid : 0n;
    if (expectedSid === 0n) return;
    const now = monoMs();
    const last = this.lastProbeMs.get(nodeId) ?? 0;
    if (last && now - last < LIVENESS_PROBE_MIN_INTERVAL_MS) {
      if (!this.delayedProbeTimers.has(nodeId)) {
        const delayMs = Math.max(1, LIVENESS_PROBE_MIN_INTERVAL_MS - (now - last));
        const epoch = this.connectionEpoch;
        const timer = setTimeout(() => {
          if (this.delayedProbeTimers.get(nodeId) === timer) {
            this.delayedProbeTimers.delete(nodeId);
          }
          if (!this.client || epoch !== this.connectionEpoch) return;
          this.triggerLivenessProbe(nodeId);
        }, delayMs);
        this.delayedProbeTimers.set(nodeId, timer);
      }
      return;
    }
    this.cancelDelayedProbe(nodeId);
    if (this.lastProbeMs.size >= MAX_RATE_LIMIT_ENTRIES && !this.lastProbeMs.has(nodeId)) {
      const oldest = this.lastProbeMs.keys().next().value;
      if (oldest !== undefined) this.lastProbeMs.delete(oldest);
    }
    this.lastProbeMs.set(nodeId, now);
    const epoch = this.connectionEpoch;
    let probePromise!: Promise<void>;
    probePromise = Promise.resolve().then(async () => {
      try {
        if (
          !this.client ||
          epoch !== this.connectionEpoch ||
          this.activeProbes.get(nodeId) !== probePromise
        ) {
          return;
        }
        const node = this.hub.getNode(nodeId);
        await node.rpc("sys.ping", {}, { timeoutMs: LIVENESS_PROBE_TIMEOUT_MS });
        if (epoch === this.connectionEpoch && this.activeProbes.get(nodeId) === probePromise) {
          this.onlineDuringProbe.delete(nodeId);
        }
      } catch {
        if (
          !this.client ||
          epoch !== this.connectionEpoch ||
          this.activeProbes.get(nodeId) !== probePromise
        ) {
          return;
        }
        const curSec = this.nodeSec.get(nodeId);
        const curSid = curSec ? curSec.activeSid : 0n;
        if (curSid !== expectedSid) {
          return;
        }
        this.registeredNodes.delete(nodeId);
        this.deleteNodeSec(nodeId);
        this.cancelDelayedProbe(nodeId);
        const sawOnline = this.onlineDuringProbe.delete(nodeId);
        this.pendingOfflineNodes.add(nodeId);
        try {
          await this.hub.setMqttNodeOffline(nodeId);
        } catch {
          // isolate offline callback errors
        } finally {
          this.pendingOfflineNodes.delete(nodeId);
        }
        if (sawOnline && this.client && epoch === this.connectionEpoch) {
          // The agent announced it is back while our probe was in flight; handshake immediately.
          void this.startActivation(nodeId).catch(() => {});
        }
      } finally {
        this.inflightProbes.delete(probePromise);
        if (this.activeProbes.get(nodeId) === probePromise) {
          this.activeProbes.delete(nodeId);
        }
      }
    });
    this.activeProbes.set(nodeId, probePromise);
    this.inflightProbes.add(probePromise);
  }

  // ------------------------------------------------------------------
  // Outbound control / frame callbacks
  // ------------------------------------------------------------------

  private makeSendCallbacks(nodeId: string): {
    sendCtrl: (text: string) => Promise<void>;
    sendFrame: (frame: FrameInput) => Promise<void>;
  } {
    const ctrlTopic = this.topicCtrlDown(nodeId);
    const streamTopic = this.topicStreamDown(nodeId);
    const aadCtrl = this.aadCtrlDown(nodeId);
    const aadStream = this.aadStreamDown(nodeId);

    const sendCtrl = async (text: string): Promise<void> => {
      const sec = this.nodeSec.get(nodeId);
      if (!sec || !sec.isReady) {
        throw new OpsletError(
          ErrorCode.UNAUTHORIZED,
          `MQTT node session not authenticated: ${nodeId}`,
        );
      }
      const wrapped = sec.wrapData(RecType.DATA_CTRL, aadCtrl, Buffer.from(text, "utf8"));
      if (wrapped.needRekey && !sec.hsInFlight) {
        void this.startActivation(nodeId).catch(() => {});
      }
      await this.publishBuffer(ctrlTopic, wrapped.pkt, CTRL_PUBLISH_TIMEOUT_MS);
    };

    const sendFrame = async (frame: FrameInput): Promise<void> => {
      const sec = this.nodeSec.get(nodeId);
      if (!sec || !sec.isReady) {
        throw new OpsletError(
          ErrorCode.UNAUTHORIZED,
          `MQTT node session not authenticated: ${nodeId}`,
        );
      }
      const wrapped = sec.wrapData(RecType.DATA_FRAME, aadStream, encodeFrame(frame));
      if (wrapped.needRekey && !sec.hsInFlight) {
        void this.startActivation(nodeId).catch(() => {});
      }
      await this.publishBuffer(streamTopic, wrapped.pkt, CTRL_PUBLISH_TIMEOUT_MS);
    };

    return { sendCtrl, sendFrame };
  }

  // ------------------------------------------------------------------
  // Lifecycle
  // ------------------------------------------------------------------

  async start(connectTimeoutMs = 10000): Promise<void> {
    if (this.started && this.client) return;
    if (this.startPromise) {
      return this.startPromise;
    }

    const startEpoch = this.connectionEpoch;
    const task = this.startInternal(startEpoch, connectTimeoutMs);
    this.startPromise = task;
    try {
      await task;
    } finally {
      if (this.startPromise === task) {
        this.startPromise = undefined;
      }
    }
  }

  private async startInternal(startEpoch: number, connectTimeoutMs: number): Promise<void> {
    let mqttMod: { connect: (url: string, opts: Record<string, unknown>) => MqttClientLike };
    try {
      const modName = "mqtt";
      const imported = (await import(modName)) as Record<string, unknown>;
      mqttMod = (imported.default ?? imported) as typeof mqttMod;
    } catch (err) {
      throw new Error(
        `optional peer dependency 'mqtt' is required for MqttBridge: ${(err as Error).message}`,
      );
    }

    if (this.connectionEpoch !== startEpoch) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge stopped");
    }

    const connectOpts: Record<string, unknown> = {
      clientId: this.clientId,
      keepalive: this.keepalive,
      clean: true,
      resubscribe: false,
      protocolVersion: 4,
      connectTimeout: connectTimeoutMs,
      ...this.tlsOpts,
    };
    if (this.username !== undefined) {
      connectOpts.username = this.username;
    }
    if (this.password !== undefined) {
      connectOpts.password = this.password;
    }
    const client = mqttMod.connect(this.brokerUrl, connectOpts);
    this.client = client;
    this.brokerOffline = false;

    const topics = [this.topicStatus(), this.topicCtrlUpPattern(), this.topicStreamUpPattern()];

    client.on("message", (topic: string, payload: Buffer) => {
      if (this.client !== client) return;
      const parsed = this.parseTopic(topic);
      if (!parsed) return;
      const limit = parsed.kind === "streamUp" ? MAX_MQTT_STREAM_BYTES : MAX_MQTT_CTRL_BYTES;
      if (payload.length > limit) return;
      this.enqueueNodeTask(parsed.nodeId, async () => {
        if (this.client !== client) return;
        await this.handleMessage(parsed.nodeId, parsed.kind, payload);
      });
    });

    const markAllOffline = () => {
      if (this.client !== client) return;
      if (
        this.brokerOffline &&
        this.registeredNodes.size === 0 &&
        this.pendingPublishes.size === 0 &&
        this.authWaiters.size === 0 &&
        this.infoWaiters.size === 0
      ) {
        return;
      }
      this.brokerOffline = true;
      const epoch = ++this.connectionEpoch;
      this.abortPendingPublishes("MQTT broker disconnected");
      this.abortWaiters();
      this.cancelAllDelayedProbes();
      this.pendingReactivation.clear();
      // Snapshot and clear synchronously: a fast reconnect must not resurrect
      // sessions that the old broker connection was holding.
      const nodesToReset = Array.from(this.registeredNodes);
      for (const nid of nodesToReset) {
        this.pendingOfflineNodes.add(nid);
      }
      this.registeredNodes.clear();
      this.clearAllNodeSec();
      this.lastResetMs.clear();
      this.lastProbeMs.clear();
      this.activeProbes.clear();
      this.onlineDuringProbe.clear();
      for (const nid of nodesToReset) {
        try {
          this.hub.resetMqttNodeSession(nid, "MQTT broker disconnected");
        } catch {
          // isolate hub reset errors
        }
      }
      const inFlight = Array.from(this.nodeDispatchQueues.values(), (e) =>
        e.chain.catch(() => {}),
      );
      const activations = Array.from(this.activationTasks.values(), (t) =>
        t.catch(() => {}),
      );
      const probes = Array.from(this.inflightProbes, (p) => p.catch(() => {}));
      this.offlineChain = this.offlineChain
        .catch(() => {})
        .then(async () => {
          if (inFlight.length > 0 || activations.length > 0 || probes.length > 0) {
            await Promise.all([...inFlight, ...activations, ...probes]);
          }
          if (this.connectionEpoch !== epoch) return;
          for (const nid of Array.from(this.pendingOfflineNodes)) {
            if (this.connectionEpoch !== epoch) return;
            if (this.registeredNodes.has(nid)) {
              this.pendingOfflineNodes.delete(nid);
              continue;
            }
            this.pendingOfflineNodes.delete(nid);
            try {
              await this.hub.setMqttNodeOffline(nid);
            } catch {
              // isolate offline callback errors
            }
          }
        });
    };
    client.on("offline", markAllOffline);
    client.on("close", markAllOffline);

    let initialSettled = false;
    let abortFn: ((err: Error) => void) | undefined;
    try {
      await new Promise<void>((resolve, reject) => {
        const settle = (err?: Error) => {
          if (initialSettled) return;
          initialSettled = true;
          clearTimeout(timer);
          client.off("error", onInitialError);
          if (this.abortStart === abortFn) {
            this.abortStart = undefined;
          }
          if (err) reject(err);
          else resolve();
        };

        const timer = setTimeout(() => {
          settle(new Error("MQTT bridge connect timed out"));
        }, connectTimeoutMs);

        abortFn = (err: Error) => {
          settle(err);
        };
        this.abortStart = abortFn;

        const onConnect = () => {
          if (this.client !== client) return;
          this.brokerOffline = false;
          client.subscribe(topics, { qos: 1 }, (err, granted) => {
            if (this.client !== client) return;
            let subErr: Error | null = err ?? null;
            if (!subErr) {
              if (!Array.isArray(granted) || granted.length !== topics.length) {
                subErr = new OpsletError(
                  ErrorCode.INTERNAL_ERROR,
                  `MQTT subscription count mismatch: expected ${topics.length}, got ${Array.isArray(granted) ? granted.length : 0}`,
                );
              } else if (granted.some((g) => g.qos === 128 || g.qos > 2 || g.qos < 0)) {
                const failed = granted
                  .filter((g) => g.qos === 128 || g.qos > 2 || g.qos < 0)
                  .map((g) => g.topic);
                subErr = new OpsletError(
                  ErrorCode.INTERNAL_ERROR,
                  `MQTT subscription rejected by broker: ${failed.join(", ")}`,
                );
              }
            }
            if (!initialSettled) {
              settle(subErr ?? undefined);
              return;
            }
            if (subErr) {
              // Reconnect subscription rejected/incomplete: drop transport and let mqtt.js retry.
              markAllOffline();
              if (client.stream && typeof client.stream.destroy === "function") {
                client.stream.destroy();
              } else if (typeof client.reconnect === "function") {
                client.reconnect();
              }
            }
          });
        };

        const onInitialError = (err: Error) => {
          settle(err);
        };

        client.on("connect", onConnect);
        client.once("error", onInitialError);
        // Prevent unhandled 'error' events during transient broker drops after initial connect
        client.on("error", () => {});
      });
      if (this.client !== client) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge stopped");
      }
      this.started = true;
    } catch (err) {
      if (this.abortStart === abortFn) {
        this.abortStart = undefined;
      }
      if (this.client === client) {
        await this.stop();
      }
      throw err;
    }
  }

  private async handleMessage(nodeId: string, kind: InboundKind, payload: Buffer): Promise<void> {
    try {
      if (kind === "status") {
        await this.handleStatus(nodeId, payload);
        return;
      }
      if (kind === "ctrlUp") {
        await this.handleCtrlUp(nodeId, payload);
        return;
      }
      await this.handleStreamUp(nodeId, payload);
    } catch (err) {
      logDebug(this.logger, "ignored malformed MQTT payload", {
        nodeId,
        kind,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private logStatusModeMismatch(nodeId: string, expectedEncrypt: boolean): void {
    const now = monoMs();
    if (
      this.lastStatusMismatchLogMs === 0 ||
      now - this.lastStatusMismatchLogMs >= STATUS_MODE_MISMATCH_LOG_MS
    ) {
      logWarn(this.logger, "MQTT status encryption mode mismatch", {
        nodeId,
        expectedEncrypt,
        suppressed: this.statusMismatchSuppressed,
      });
      this.lastStatusMismatchLogMs = now;
      this.statusMismatchSuppressed = 0;
    } else {
      this.statusMismatchSuppressed += 1;
    }
  }

  private looksLikePlainStatusJson(payload: Buffer): boolean {
    if (payload.length < 2 || payload.length > SEC_STATUS_MAX_SIZE || payload[0] !== 0x7b) {
      return false;
    }
    try {
      const parsed = JSON.parse(utf8Decoder.decode(payload));
      return (
        Boolean(parsed) &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        typeof (parsed as Record<string, unknown>).online === "boolean"
      );
    } catch {
      return false;
    }
  }

  private async handleStatus(nodeId: string, payload: Buffer): Promise<void> {
    if (payload.length > MAX_MQTT_CTRL_BYTES) return;
    let encrypt: boolean;
    try {
      encrypt = await this.hub.resolveEncrypt(nodeId);
    } catch (err) {
      logError(this.logger, "resolveEncrypt failed handling MQTT status", {
        nodeId,
        error: err instanceof Error ? err.message : String(err),
      });
      return;
    }
    let jsonText: string;
    if (encrypt) {
      if (payload.length < SEC_STATUS_MIN_SIZE || payload.length > SEC_STATUS_MAX_SIZE) {
        if (this.looksLikePlainStatusJson(payload)) {
          this.logStatusModeMismatch(nodeId, true);
        }
        return;
      }
      const sk = await this.hub.resolveSecret(nodeId);
      if (!sk) return;
      const fullTopic = `${this.prefix}/${nodeId}/status`;
      const plain = openMqttStatus(sk, fullTopic, payload);
      if (!plain) {
        if (this.looksLikePlainStatusJson(payload)) {
          this.logStatusModeMismatch(nodeId, true);
        }
        return;
      }
      try {
        jsonText = utf8Decoder.decode(plain);
      } catch {
        return;
      }
    } else {
      if (
        payload.length >= SEC_STATUS_MIN_SIZE &&
        payload.length <= SEC_STATUS_MAX_SIZE &&
        payload[0] === 0x4f &&
        payload[1] === 0x53 &&
        payload[2] === SEC_VER_ALG_AEAD &&
        payload[3] === RecType.STATUS
      ) {
        this.logStatusModeMismatch(nodeId, false);
        return;
      }
      try {
        jsonText = utf8Decoder.decode(payload);
      } catch {
        return;
      }
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
    const info = parsed as Record<string, unknown>;
    if (encrypt && info.node_id !== nodeId) {
      return;
    }
    if (info.online === true) {
      const sec = this.nodeSec.get(nodeId);
      if (!this.registeredNodes.has(nodeId) || !sec || !sec.isReady) {
        void this.startActivation(nodeId).catch(() => {});
        return;
      }
      // Never reset an existing session on an unauthenticated broadcast: probe instead.
      // Trigger probe first so the newly created probe/timer records this online signal.
      this.triggerLivenessProbe(nodeId);
      if (this.activeProbes.has(nodeId) || this.delayedProbeTimers.has(nodeId)) {
        this.onlineDuringProbe.add(nodeId);
      }
      return;
    }
    if (info.online === false) {
      this.triggerLivenessProbe(nodeId);
    }
  }

  private async handleCtrlUp(nodeId: string, payload: Buffer): Promise<void> {
    if (payload.length > MAX_MQTT_CTRL_BYTES) return;
    const epoch = this.connectionEpoch;

    const rec = peekRecord(payload);
    if (!rec) return;

    if (rec.flags === RecType.AUTH_RESP) {
      const sec = this.nodeSec.get(nodeId);
      const waiter = this.authWaiters.get(nodeId);
      if (!sec || !waiter || !sec.hsInFlight) return;
      const sk = await this.hub.resolveSecret(nodeId);
      if (!sk || epoch !== this.connectionEpoch) return;
      if (
        this.nodeSec.get(nodeId) !== sec ||
        this.authWaiters.get(nodeId) !== waiter ||
        !sec.hsInFlight
      ) {
        return;
      }
      if (sec.handleResp(sk, this.aadCtrlUp(nodeId), this.channelId(nodeId), payload)) {
        waiter.finish(true);
      }
      return;
    }

    if (rec.flags === RecType.AUTH_RESET) {
      const sec = this.nodeSec.get(nodeId);
      if (!sec || !sec.isReady || sec.hsInFlight) return;
      const now = monoMs();
      const last = this.lastResetMs.get(nodeId) ?? 0;
      if (last && now - last < AUTH_RESET_MIN_INTERVAL_MS) return;
      const sk = await this.hub.resolveSecret(nodeId);
      if (!sk || epoch !== this.connectionEpoch) return;
      if (this.nodeSec.get(nodeId) !== sec || !sec.isReady || sec.hsInFlight) return;
      if (!sec.verifyReset(sk, this.aadCtrlUp(nodeId), payload)) return;
      if (this.lastResetMs.size >= MAX_RATE_LIMIT_ENTRIES && !this.lastResetMs.has(nodeId)) {
        const oldest = this.lastResetMs.keys().next().value;
        if (oldest !== undefined) this.lastResetMs.delete(oldest);
      }
      this.lastResetMs.set(nodeId, monoMs());
      sec.clearActive();
      this.cancelLivenessProbe(nodeId);
      this.hub.resetMqttNodeSession(nodeId);
      void this.startActivation(nodeId, { restart: true }).catch(() => {});
      return;
    }

    if (rec.flags !== RecType.DATA_CTRL) return;
    const sec = this.nodeSec.get(nodeId);
    if (!sec) return;
    const unwrapped = sec.unwrapData(this.aadCtrlUp(nodeId), payload);
    if (unwrapped.status !== "ok" || unwrapped.flags !== RecType.DATA_CTRL) return;
    this.cancelLivenessProbe(nodeId);
    let text: string;
    try {
      text = utf8Decoder.decode(unwrapped.payload);
    } catch {
      return;
    }
    if (this.deliverInfoResponse(nodeId, text)) return;
    if (!this.registeredNodes.has(nodeId)) return;
    await this.hub.handleMqttCtrl(nodeId, text);
  }

  private async handleStreamUp(nodeId: string, payload: Buffer): Promise<void> {
    if (payload.length > MAX_MQTT_STREAM_BYTES) return;

    const rec = peekRecord(payload);
    if (!rec || rec.flags !== RecType.DATA_FRAME) return;
    const sec = this.nodeSec.get(nodeId);
    if (!sec) return;
    const unwrapped = sec.unwrapData(this.aadStreamUp(nodeId), payload);
    if (unwrapped.status !== "ok" || unwrapped.flags !== RecType.DATA_FRAME) return;
    this.cancelLivenessProbe(nodeId);
    if (!this.registeredNodes.has(nodeId)) return;
    await this.hub.handleMqttFrame(nodeId, unwrapped.payload);
  }

  /** Deliver an internal activation `sys.info` response if the id matches. */
  private deliverInfoResponse(nodeId: string, text: string): boolean {
    const waiter = this.infoWaiters.get(nodeId);
    if (!waiter) return false;
    let env: Envelope;
    try {
      env = parseEnvelope(text);
    } catch {
      return false;
    }
    if (env.type !== "resp" || env.id !== waiter.id) return false;
    waiter.resolve(env);
    return true;
  }

  private abortWaiters(): void {
    for (const waiter of Array.from(this.authWaiters.values())) {
      waiter.abort();
    }
    this.authWaiters.clear();
    for (const waiter of Array.from(this.infoWaiters.values())) {
      waiter.reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT activation aborted"));
    }
    this.infoWaiters.clear();
  }

  async stop(): Promise<void> {
    const cl = this.client;
    this.started = false;
    this.brokerOffline = false;
    this.connectionEpoch += 1;
    this.client = undefined;
    this.startPromise = undefined;
    const abortStart = this.abortStart;
    this.abortStart = undefined;
    if (abortStart) {
      abortStart(new OpsletError(ErrorCode.INTERNAL_ERROR, "MQTT bridge stopped"));
    }
    this.abortPendingPublishes("MQTT bridge stopped");
    this.abortWaiters();
    this.cancelAllDelayedProbes();
    this.pendingReactivation.clear();
    const nodesToReset = new Set([...this.registeredNodes, ...this.pendingOfflineNodes]);
    for (const nid of nodesToReset) {
      try {
        this.hub.resetMqttNodeSession(nid, "MQTT bridge stopped");
      } catch {
        // isolate hub reset errors
      }
    }
    if (cl) {
      await new Promise<void>((resolve) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(finish, 500);
        cl.end(true, {}, finish);
      });
    }
    while (true) {
      if (this.client || this.startPromise) {
        return;
      }
      const pendingActivations = Array.from(this.activationTasks.values(), (t) =>
        t.catch(() => {}),
      );
      const pendingProbes = Array.from(this.inflightProbes, (p) => p.catch(() => {}));
      const pendingNodes = Array.from(this.nodeDispatchQueues.values(), (e) =>
        e.chain.catch(() => {}),
      );
      const pendingOffline = this.offlineChain;
      await Promise.all([
        ...pendingActivations,
        ...pendingProbes,
        ...pendingNodes,
        pendingOffline.catch(() => {}),
      ]);
      if (this.client || this.startPromise) {
        return;
      }
      if (
        this.activationTasks.size === 0 &&
        this.inflightProbes.size === 0 &&
        this.nodeDispatchQueues.size === 0 &&
        this.offlineChain === pendingOffline
      ) {
        break;
      }
    }
    const nodes = new Set([...this.registeredNodes, ...this.pendingOfflineNodes]);
    this.registeredNodes.clear();
    this.pendingOfflineNodes.clear();
    this.clearAllNodeSec();
    this.lastResetMs.clear();
    this.lastProbeMs.clear();
    this.activeProbes.clear();
    this.onlineDuringProbe.clear();
    for (const nid of nodes) {
      try {
        await this.hub.setMqttNodeOffline(nid);
      } catch {
        // isolate offline callback errors
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }
}