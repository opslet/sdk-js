// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import {
  ErrorCode,
  type Envelope,
  type Frame,
  OpsletError,
  StreamKind,
} from "./protocol.js";
import type { RemoteTask } from "./client.js";
import type { SlidingWindowSender, StreamFileReceiver } from "./xfer.js";

export const MAX_EARLY_STREAMS = 64;
const MAX_EARLY_FRAMES_PER_STREAM = 64;
const MAX_EARLY_EVENTS_PER_STREAM = 32;

export interface PendingRpc {
  resolve: (data: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  onReply?: (data: Record<string, unknown>) => void;
}

export interface StreamMuxHooks {
  hasExtraConsumer?: (sid: number) => boolean;
  deliverExtraEvent?: (env: Envelope) => boolean | Promise<boolean>;
  onFailAll?: (err: OpsletError, reason: string) => void;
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
  private readonly flushingStreams = new Map<number, Promise<void>>();
  private readonly earlyDrainWaiters = new Map<number, Array<() => void>>();
  private readonly hooks: StreamMuxHooks;

  constructor(hooks: StreamMuxHooks = {}) {
    this.hooks = hooks;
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
    this.notifyEarlyDrain(streamId);
  }

  failAll(reason: string): void {
    const err = new OpsletError(ErrorCode.INTERNAL_ERROR, reason);
    for (const pending of this.pendingRpcs.values()) {
      pending.reject(err);
    }
    this.pendingRpcs.clear();
    for (const task of this.streamTasks.values()) {
      task.onDisconnect(reason);
    }
    this.streamTasks.clear();
    for (const sender of this.streamSenders.values()) {
      sender.onDisconnect(reason);
    }
    this.streamSenders.clear();
    for (const receiver of this.streamReceivers.values()) {
      receiver.onDisconnect(reason);
    }
    this.streamReceivers.clear();
    this.earlyFrames.clear();
    this.earlyEvents.clear();
    this.earlyFrameHeads.clear();
    this.earlyEventHeads.clear();
    this.flushingStreams.clear();
    for (const waiters of this.earlyDrainWaiters.values()) {
      for (const fn of waiters) fn();
    }
    this.earlyDrainWaiters.clear();
    this.hooks.onFailAll?.(err, reason);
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
    const pendingEarly = this.earlyFrames.get(sid);
    if (this.hasStreamConsumer(sid)) {
      if (pendingEarly) {
        pendingEarly.push(frame);
        while (
          this.earlyFrames.get(sid) === pendingEarly &&
          this.flushingStreams.has(sid) &&
          this.earlyFrameCount(sid, pendingEarly) >= MAX_EARLY_FRAMES_PER_STREAM
        ) {
          await this.waitForEarlyDrain(sid);
        }
        return;
      }
      await this.deliverFrame(frame);
      return;
    }
    let buf = pendingEarly;
    if (!buf) {
      while (this.earlyFrames.size >= MAX_EARLY_STREAMS) {
        const oldest = this.earlyFrames.keys().next().value;
        if (oldest !== undefined) {
          this.earlyFrames.delete(oldest);
          this.earlyFrameHeads.delete(oldest);
          this.notifyEarlyDrain(oldest);
        }
      }
      buf = [];
      this.earlyFrames.set(sid, buf);
      this.earlyFrameHeads.delete(sid);
    }
    if (this.earlyFrameCount(sid, buf) < MAX_EARLY_FRAMES_PER_STREAM) {
      buf.push(frame);
    }
  }

  async deliverEvent(env: Envelope): Promise<boolean> {
    const data = env.data ?? {};
    const sid = typeof data.stream_id === "number" ? data.stream_id : 0;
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
    const sid = typeof data.stream_id === "number" ? data.stream_id : 0;
    if (sid > 0 && this.hasStreamConsumer(sid)) {
      if (this.earlyFrames.has(sid) || this.earlyEvents.has(sid)) {
        let buf = this.earlyEvents.get(sid);
        if (!buf) {
          buf = [];
          this.earlyEvents.set(sid, buf);
          this.earlyEventHeads.delete(sid);
        }
        buf.push(env);
        while (
          this.earlyEvents.get(sid) === buf &&
          this.flushingStreams.has(sid) &&
          this.earlyEventCount(sid, buf) >= MAX_EARLY_EVENTS_PER_STREAM
        ) {
          await this.waitForEarlyDrain(sid);
        }
        return;
      }
      await this.deliverEvent(env);
      return;
    }
    if (await this.deliverEvent(env)) {
      return;
    }
    if (sid > 0) {
      let buf = this.earlyEvents.get(sid);
      if (!buf) {
        while (this.earlyEvents.size >= MAX_EARLY_STREAMS) {
          const oldest = this.earlyEvents.keys().next().value;
          if (oldest !== undefined) {
            this.earlyEvents.delete(oldest);
            this.earlyEventHeads.delete(oldest);
          }
        }
        buf = [];
        this.earlyEvents.set(sid, buf);
        this.earlyEventHeads.delete(sid);
      }
      if (this.earlyEventCount(sid, buf) < MAX_EARLY_EVENTS_PER_STREAM) {
        buf.push(env);
      }
    }
  }

  async flushEarly(streamId: number): Promise<void> {
    const existing = this.flushingStreams.get(streamId);
    if (existing) {
      await existing;
      return;
    }
    let finished = false;
    let run!: Promise<void>;
    const doFlush = async (): Promise<void> => {
      try {
        while (true) {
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
          const events = this.earlyEvents.get(streamId);
          let head = this.earlyEventHeads.get(streamId) ?? 0;
          if (!events || head >= events.length) {
            this.earlyEvents.delete(streamId);
            this.earlyEventHeads.delete(streamId);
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
      } finally {
        finished = true;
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
        if (this.flushingStreams.get(streamId) === run) {
          this.flushingStreams.delete(streamId);
        }
        this.notifyEarlyDrain(streamId);
      }
    };
    run = doFlush();
    if (!finished) {
      this.flushingStreams.set(streamId, run);
    }
    await run;
  }
}
