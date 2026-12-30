// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import {
  ErrorCode,
  type Envelope,
  type Frame,
  OpsletError,
  StreamKind,
} from "./protocol.js";
import { logWarn, type OpsletLogger } from "./logger.js";
import type { RemoteTask } from "./client.js";
import type { SlidingWindowSender, StreamFileReceiver } from "./xfer.js";

export const MAX_EARLY_STREAMS = 64;
export const MAX_EARLY_FRAMES_PER_STREAM = 64;
export const MAX_EARLY_EVENTS_PER_STREAM = 32;
export const MAX_CLOSED_STREAMS = 256;
const MAX_NO_FLUSHER_YIELDS = 8;

export interface PendingRpc {
  resolve: (data: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  onReply?: (data: Record<string, unknown>) => void;
}

export interface StreamMuxHooks {
  hasExtraConsumer?: (sid: number) => boolean;
  deliverExtraEvent?: (env: Envelope) => boolean | Promise<boolean>;
  failExtraConsumer?: (sid: number, err: OpsletError, reason: string) => boolean;
  onFailAll?: (err: OpsletError, reason: string) => void;
  logger?: OpsletLogger;
}

/**
 * Shared control-plane RPC & binary-stream multiplexer with early-packet buffering.
 */
export class StreamMux {
  public readonly pendingRpcs = new Map<string, PendingRpc>();
  public readonly streamTasks = new Map<number, RemoteTask>();
  public readonly streamSenders = new Map<number, SlidingWindowSender>();
  public readonly streamReceivers = new Map<number, StreamFileReceiver>();
  public readonly earlyFrames = new Map<number, Frame[]>();
  public readonly earlyEvents = new Map<number, Envelope[]>();
  private readonly earlyFrameHeads = new Map<number, number>();
  private readonly earlyEventHeads = new Map<number, number>();
  private readonly earlyOverflows = new Map<number, string>();
  private readonly closedStreams = new Set<number>();
  private readonly flushingStreams = new Map<number, Promise<void>>();
  private readonly earlyDrainWaiters = new Map<number, Array<() => void>>();
  private resetGen = 0;
  private readonly hooks: StreamMuxHooks;

  constructor(hooks: StreamMuxHooks = {}) {
    this.hooks = hooks;
  }

  private addClosedStream(streamId: number): void {
    if (streamId <= 0) return;
    if (this.closedStreams.has(streamId)) {
      this.closedStreams.delete(streamId);
    } else {
      while (this.closedStreams.size >= MAX_CLOSED_STREAMS) {
        const oldest = this.closedStreams.values().next().value;
        if (oldest === undefined) break;
        this.closedStreams.delete(oldest);
      }
    }
    this.closedStreams.add(streamId);
  }

  private pruneEarlyOverflow(streamId: number): void {
    if (!this.earlyFrames.has(streamId) && !this.earlyEvents.has(streamId)) {
      this.earlyOverflows.delete(streamId);
    }
  }

  private recordEarlyOverflow(streamId: number, kind: "frames" | "events", limit: number): void {
    if (this.earlyOverflows.has(streamId)) {
      return;
    }
    const reason = `early ${kind} buffer overflow for stream ${streamId} (limit ${limit})`;
    this.earlyOverflows.set(streamId, reason);
    logWarn(this.hooks.logger, reason, { streamId, kind, limit });
  }

  private failStream(streamId: number, reason: string): void {
    const task = this.streamTasks.get(streamId);
    if (task) {
      this.streamTasks.delete(streamId);
      this.addClosedStream(streamId);
      task.onDisconnect(reason);
      return;
    }
    const sender = this.streamSenders.get(streamId);
    if (sender) {
      this.streamSenders.delete(streamId);
      this.addClosedStream(streamId);
      sender.onDisconnect(reason);
      return;
    }
    const receiver = this.streamReceivers.get(streamId);
    if (receiver) {
      this.streamReceivers.delete(streamId);
      this.addClosedStream(streamId);
      receiver.onDisconnect(reason);
      return;
    }
    if (this.hooks.failExtraConsumer) {
      const err = new OpsletError(ErrorCode.INTERNAL_ERROR, reason);
      if (this.hooks.failExtraConsumer(streamId, err, reason)) {
        this.addClosedStream(streamId);
      }
    }
  }

  registerTask(streamId: number, task: RemoteTask): void {
    this.closedStreams.delete(streamId);
    this.streamTasks.set(streamId, task);
  }

  unregisterTask(streamId: number, task?: RemoteTask): boolean {
    if (task !== undefined) {
      if (this.streamTasks.get(streamId) !== task) {
        return false;
      }
      this.streamTasks.delete(streamId);
      this.closeStream(streamId);
      return true;
    }
    if (!this.streamTasks.delete(streamId)) {
      return false;
    }
    this.closeStream(streamId);
    return true;
  }

  registerSender(streamId: number, sender: SlidingWindowSender): void {
    this.closedStreams.delete(streamId);
    this.streamSenders.set(streamId, sender);
  }

  unregisterSender(streamId: number, sender?: SlidingWindowSender): boolean {
    if (sender !== undefined) {
      if (this.streamSenders.get(streamId) !== sender) {
        return false;
      }
      this.streamSenders.delete(streamId);
      this.closeStream(streamId);
      return true;
    }
    if (!this.streamSenders.delete(streamId)) {
      return false;
    }
    this.closeStream(streamId);
    return true;
  }

  registerReceiver(streamId: number, receiver: StreamFileReceiver): void {
    this.closedStreams.delete(streamId);
    this.streamReceivers.set(streamId, receiver);
  }

  unregisterReceiver(streamId: number, receiver?: StreamFileReceiver): boolean {
    if (receiver !== undefined) {
      if (this.streamReceivers.get(streamId) !== receiver) {
        return false;
      }
      this.streamReceivers.delete(streamId);
      this.closeStream(streamId);
      return true;
    }
    if (!this.streamReceivers.delete(streamId)) {
      return false;
    }
    this.closeStream(streamId);
    return true;
  }

  clearClosed(streamId: number): void {
    this.closedStreams.delete(streamId);
  }

  closeStream(streamId: number): void {
    this.clearEarly(streamId);
    this.addClosedStream(streamId);
  }

  private earlyFrameCount(sid: number, buf: Frame[]): number {
    return Math.max(0, buf.length - (this.earlyFrameHeads.get(sid) ?? 0));
  }

  private earlyEventCount(sid: number, buf: Envelope[]): number {
    return Math.max(0, buf.length - (this.earlyEventHeads.get(sid) ?? 0));
  }

  private notifyEarlyDrain(sid: number): void {
    const waiters = this.earlyDrainWaiters.get(sid);
    if (!waiters || waiters.length === 0) return;
    this.earlyDrainWaiters.delete(sid);
    for (const fn of waiters) fn();
  }

  private waitForEarlyDrain(sid: number): Promise<void> {
    return new Promise<void>((resolve) => {
      let waiters = this.earlyDrainWaiters.get(sid);
      if (!waiters) {
        waiters = [];
        this.earlyDrainWaiters.set(sid, waiters);
      }
      waiters.push(resolve);
    });
  }

  clearEarly(streamId: number): void {
    this.earlyFrames.delete(streamId);
    this.earlyEvents.delete(streamId);
    this.earlyFrameHeads.delete(streamId);
    this.earlyEventHeads.delete(streamId);
    this.earlyOverflows.delete(streamId);
    this.notifyEarlyDrain(streamId);
  }

  private evictUnclaimedEarlyFrame(): boolean {
    for (const oldest of this.earlyFrames.keys()) {
      if (!this.hasStreamConsumer(oldest)) {
        this.earlyFrames.delete(oldest);
        this.earlyFrameHeads.delete(oldest);
        this.pruneEarlyOverflow(oldest);
        this.notifyEarlyDrain(oldest);
        return true;
      }
    }
    return false;
  }

  private evictUnclaimedEarlyEvent(): boolean {
    for (const oldest of this.earlyEvents.keys()) {
      if (!this.hasStreamConsumer(oldest)) {
        this.earlyEvents.delete(oldest);
        this.earlyEventHeads.delete(oldest);
        this.pruneEarlyOverflow(oldest);
        this.notifyEarlyDrain(oldest);
        return true;
      }
    }
    return false;
  }

  failAll(reason: string): void {
    this.resetGen += 1;
    const err = new OpsletError(ErrorCode.INTERNAL_ERROR, reason);
    const pendingList = Array.from(this.pendingRpcs.values());
    const tasks = Array.from(this.streamTasks.values());
    const senders = Array.from(this.streamSenders.values());
    const receivers = Array.from(this.streamReceivers.values());
    const drainWaiters = Array.from(this.earlyDrainWaiters.values());

    this.pendingRpcs.clear();
    this.streamTasks.clear();
    this.streamSenders.clear();
    this.streamReceivers.clear();
    this.earlyFrames.clear();
    this.earlyEvents.clear();
    this.earlyFrameHeads.clear();
    this.earlyEventHeads.clear();
    this.earlyOverflows.clear();
    this.closedStreams.clear();
    this.flushingStreams.clear();
    this.earlyDrainWaiters.clear();

    const runSafe = (stage: string, fn: () => void): void => {
      try {
        fn();
      } catch (cbErr) {
        logWarn(this.hooks.logger, "StreamMux.failAll callback threw", {
          stage,
          error: cbErr instanceof Error ? cbErr.message : String(cbErr),
        });
      }
    };

    for (const pending of pendingList) {
      runSafe("pendingRpc", () => pending.reject(err));
    }
    for (const task of tasks) {
      runSafe("streamTask", () => task.onDisconnect(reason));
    }
    for (const sender of senders) {
      runSafe("streamSender", () => sender.onDisconnect(reason));
    }
    for (const receiver of receivers) {
      runSafe("streamReceiver", () => receiver.onDisconnect(reason));
    }
    for (const waiters of drainWaiters) {
      for (const fn of waiters) {
        runSafe("earlyDrainWaiter", fn);
      }
    }
    if (this.hooks.onFailAll) {
      runSafe("onFailAll", () => this.hooks.onFailAll?.(err, reason));
    }
    this.closedStreams.clear();
  }

  async handleEnvelope(env: Envelope): Promise<void> {
    if (env.type === "resp") {
      const pending = this.pendingRpcs.get(env.id);
      if (!pending) return;
      this.pendingRpcs.delete(env.id);
      if (env.err) {
        pending.reject(new OpsletError(env.err.code, env.err.msg, env.op));
        return;
      }
      const data = env.data ?? {};
      if (pending.onReply) {
        try {
          pending.onReply(data);
        } catch (err) {
          pending.reject(err as Error);
          return;
        }
      }
      pending.resolve(data);
    } else if (env.type === "event") {
      await this.dispatchEvent(env);
    }
  }

  hasStreamConsumer(sid: number): boolean {
    return (
      this.streamTasks.has(sid) ||
      this.streamReceivers.has(sid) ||
      this.streamSenders.has(sid) ||
      Boolean(this.hooks.hasExtraConsumer?.(sid))
    );
  }

  async deliverFrame(frame: Frame): Promise<boolean> {
    const sid = frame.streamId;
    const task = this.streamTasks.get(sid);
    if (task) {
      await task.onFrame(frame);
      return true;
    }
    const receiver = this.streamReceivers.get(sid);
    if (receiver) {
      await receiver.onChunk(frame);
      return true;
    }
    const sender = this.streamSenders.get(sid);
    if (sender) {
      if (frame.kind === StreamKind.FILE_ACK) {
        sender.onAck(frame);
      }
      return true;
    }
    return false;
  }

  async dispatchFrame(frame: Frame): Promise<void> {
    const sid = frame.streamId;
    const gen = this.resetGen;
    let noFlusherYields = 0;
    while (true) {
      if (this.resetGen !== gen) {
        return;
      }
      if (this.earlyOverflows.has(sid)) {
        return;
      }
      if (!this.hasStreamConsumer(sid)) {
        break;
      }
      const pendingEarly = this.earlyFrames.get(sid);
      if (!pendingEarly) {
        await this.deliverFrame(frame);
        return;
      }
      if (this.earlyFrameCount(sid, pendingEarly) < MAX_EARLY_FRAMES_PER_STREAM) {
        pendingEarly.push(frame);
        return;
      }
      if (this.flushingStreams.has(sid)) {
        await this.waitForEarlyDrain(sid);
        if (this.resetGen !== gen) {
          return;
        }
        continue;
      }
      if (noFlusherYields < MAX_NO_FLUSHER_YIELDS) {
        noFlusherYields += 1;
        await Promise.resolve();
        if (this.resetGen !== gen) {
          return;
        }
        continue;
      }
      this.recordEarlyOverflow(sid, "frames", MAX_EARLY_FRAMES_PER_STREAM);
      return;
    }
    if (this.resetGen !== gen || this.closedStreams.has(sid)) {
      return;
    }
    let buf = this.earlyFrames.get(sid);
    if (!buf) {
      while (this.earlyFrames.size >= MAX_EARLY_STREAMS) {
        if (!this.evictUnclaimedEarlyFrame()) {
          return;
        }
      }
      buf = [];
      this.earlyFrames.set(sid, buf);
      this.earlyFrameHeads.delete(sid);
    }
    if (this.earlyFrameCount(sid, buf) < MAX_EARLY_FRAMES_PER_STREAM) {
      buf.push(frame);
    } else {
      this.recordEarlyOverflow(sid, "frames", MAX_EARLY_FRAMES_PER_STREAM);
    }
  }

  private static extractStreamId(v: unknown): number {
    return typeof v === "number" && Number.isInteger(v) && v > 0 && v <= 0xffffffff ? v : 0;
  }

  async deliverEvent(env: Envelope): Promise<boolean> {
    const data = env.data ?? {};
    const sid = StreamMux.extractStreamId(data.stream_id);
    if (env.op === "exec.exit") {
      const task = this.streamTasks.get(sid);
      if (task) {
        task.onExit(data);
        return true;
      }
    } else if (env.op === "file.seg.hash") {
      const receiver = this.streamReceivers.get(sid);
      if (receiver) {
        receiver.onSegHash(data);
        return true;
      }
    } else if (env.op === "file.seg.ack") {
      const sender = this.streamSenders.get(sid);
      if (sender) {
        sender.onSegAck(data);
        return true;
      }
    } else if (env.op === "file.done") {
      if (this.hooks.deliverExtraEvent && (await this.hooks.deliverExtraEvent(env))) {
        return true;
      }
      const sender = this.streamSenders.get(sid);
      if (sender) {
        sender.onDone(data);
        return true;
      }
      const receiver = this.streamReceivers.get(sid);
      if (receiver) {
        receiver.onDone(data);
        return true;
      }
    } else if (env.op === "file.abort") {
      if (this.hooks.deliverExtraEvent && (await this.hooks.deliverExtraEvent(env))) {
        return true;
      }
      const sender = this.streamSenders.get(sid);
      if (sender) {
        sender.onAbort(data);
        return true;
      }
      const receiver = this.streamReceivers.get(sid);
      if (receiver) {
        receiver.onAbort(data);
        return true;
      }
    }
    return false;
  }

  async dispatchEvent(env: Envelope): Promise<void> {
    const data = env.data ?? {};
    const sid = StreamMux.extractStreamId(data.stream_id);
    const gen = this.resetGen;
    if (sid > 0) {
      let noFlusherYields = 0;
      while (true) {
        if (this.resetGen !== gen) {
          return;
        }
        if (this.earlyOverflows.has(sid)) {
          return;
        }
        if (!this.hasStreamConsumer(sid)) {
          break;
        }
        if (!this.earlyFrames.has(sid) && !this.earlyEvents.has(sid)) {
          await this.deliverEvent(env);
          return;
        }
        let buf = this.earlyEvents.get(sid);
        if (!buf) {
          buf = [];
          this.earlyEvents.set(sid, buf);
          this.earlyEventHeads.delete(sid);
        }
        if (this.earlyEventCount(sid, buf) < MAX_EARLY_EVENTS_PER_STREAM) {
          buf.push(env);
          return;
        }
        if (this.flushingStreams.has(sid)) {
          await this.waitForEarlyDrain(sid);
          if (this.resetGen !== gen) {
            return;
          }
          continue;
        }
        if (noFlusherYields < MAX_NO_FLUSHER_YIELDS) {
          noFlusherYields += 1;
          await Promise.resolve();
          if (this.resetGen !== gen) {
            return;
          }
          continue;
        }
        this.recordEarlyOverflow(sid, "events", MAX_EARLY_EVENTS_PER_STREAM);
        return;
      }
      if (this.resetGen !== gen || this.closedStreams.has(sid)) {
        return;
      }
    }
    if (await this.deliverEvent(env)) {
      return;
    }
    if (this.resetGen !== gen) {
      return;
    }
    if (sid > 0) {
      if (this.closedStreams.has(sid)) {
        return;
      }
      let buf = this.earlyEvents.get(sid);
      if (!buf) {
        while (this.earlyEvents.size >= MAX_EARLY_STREAMS) {
          if (!this.evictUnclaimedEarlyEvent()) {
            return;
          }
        }
        buf = [];
        this.earlyEvents.set(sid, buf);
        this.earlyEventHeads.delete(sid);
      }
      if (this.earlyEventCount(sid, buf) < MAX_EARLY_EVENTS_PER_STREAM) {
        buf.push(env);
      } else {
        this.recordEarlyOverflow(sid, "events", MAX_EARLY_EVENTS_PER_STREAM);
      }
    }
  }

  async flushEarly(streamId: number): Promise<void> {
    const existing = this.flushingStreams.get(streamId);
    if (existing) {
      await existing;
      return;
    }
    const gen = this.resetGen;
    let finished = false;
    let completed = false;
    let run!: Promise<void>;
    const doFlush = async (): Promise<void> => {
      try {
        const overflowReason = this.earlyOverflows.get(streamId);
        if (overflowReason !== undefined) {
          this.clearEarly(streamId);
          this.failStream(streamId, overflowReason);
          completed = true;
          return;
        }
        while (true) {
          if (this.resetGen !== gen) {
            completed = true;
            return;
          }
          if (!this.hasStreamConsumer(streamId)) {
            this.clearEarly(streamId);
            completed = true;
            return;
          }
          const frames = this.earlyFrames.get(streamId);
          let head = this.earlyFrameHeads.get(streamId) ?? 0;
          if (!frames || head >= frames.length) {
            this.earlyFrames.delete(streamId);
            this.earlyFrameHeads.delete(streamId);
            this.notifyEarlyDrain(streamId);
            break;
          }
          const f = frames[head]!;
          (frames as Array<Frame | undefined>)[head] = undefined;
          head += 1;
          if (head >= frames.length) {
            frames.length = 0;
            this.earlyFrameHeads.delete(streamId);
          } else if (head >= MAX_EARLY_FRAMES_PER_STREAM && head * 2 >= frames.length) {
            frames.splice(0, head);
            this.earlyFrameHeads.delete(streamId);
          } else {
            this.earlyFrameHeads.set(streamId, head);
          }
          this.notifyEarlyDrain(streamId);
          await this.deliverFrame(f);
        }
        while (true) {
          if (this.resetGen !== gen) {
            completed = true;
            return;
          }
          if (!this.hasStreamConsumer(streamId)) {
            this.clearEarly(streamId);
            completed = true;
            return;
          }
          const events = this.earlyEvents.get(streamId);
          let head = this.earlyEventHeads.get(streamId) ?? 0;
          if (!events || head >= events.length) {
            this.earlyEvents.delete(streamId);
            this.earlyEventHeads.delete(streamId);
            this.notifyEarlyDrain(streamId);
            break;
          }
          const ev = events[head]!;
          (events as Array<Envelope | undefined>)[head] = undefined;
          head += 1;
          if (head >= events.length) {
            events.length = 0;
            this.earlyEventHeads.delete(streamId);
          } else if (head >= MAX_EARLY_EVENTS_PER_STREAM && head * 2 >= events.length) {
            events.splice(0, head);
            this.earlyEventHeads.delete(streamId);
          } else {
            this.earlyEventHeads.set(streamId, head);
          }
          this.notifyEarlyDrain(streamId);
          await this.deliverEvent(ev);
        }
        completed = true;
      } finally {
        finished = true;
        if (this.resetGen === gen) {
          if (!completed) {
            this.earlyFrames.delete(streamId);
            this.earlyEvents.delete(streamId);
            this.earlyFrameHeads.delete(streamId);
            this.earlyEventHeads.delete(streamId);
            this.earlyOverflows.delete(streamId);
          } else {
            const remFrames = this.earlyFrames.get(streamId);
            const fHead = this.earlyFrameHeads.get(streamId) ?? 0;
            if (!remFrames || fHead >= remFrames.length) {
              this.earlyFrames.delete(streamId);
              this.earlyFrameHeads.delete(streamId);
            }
            const remEvents = this.earlyEvents.get(streamId);
            const eHead = this.earlyEventHeads.get(streamId) ?? 0;
            if (!remEvents || eHead >= remEvents.length) {
              this.earlyEvents.delete(streamId);
              this.earlyEventHeads.delete(streamId);
            }
            this.pruneEarlyOverflow(streamId);
          }
          if (this.flushingStreams.get(streamId) === run) {
            this.flushingStreams.delete(streamId);
          }
          this.notifyEarlyDrain(streamId);
        }
      }
    };
    run = doFlush();
    if (!finished && this.resetGen === gen) {
      this.flushingStreams.set(streamId, run);
    }
    await run;
  }
}
