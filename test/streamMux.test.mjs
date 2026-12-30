// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  AtomicFileWriter,
  ErrorCode,
  FLAG_EOF,
  makeEventEnvelope,
  makeRespOkEnvelope,
  OpsletError,
  PROTO_VER,
  RemoteTask,
  SlidingWindowSender,
  StreamFileReceiver,
  StreamKind,
} from "../dist/index.js";
import {
  MAX_CLOSED_STREAMS,
  MAX_EARLY_EVENTS_PER_STREAM,
  MAX_EARLY_FRAMES_PER_STREAM,
  MAX_EARLY_STREAMS,
  StreamMux,
} from "../dist/mux.js";

test("StreamMux tombstones drop late frames/events with bounded FIFO eviction and clear on re-register or failAll", async () => {
  const mux = new StreamMux();
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });
  const makeTask = (streamId) =>
    new RemoteTask({
      taskId: `t-${streamId}`,
      streamId,
      expectEofFrame: true,
      rpcFn: async () => ({}),
    });

  // 1. Unregistering a stream drops subsequent late frames and events instead of leaking into early buffers
  const t10 = makeTask(10);
  mux.registerTask(10, t10);
  assert.equal(mux.unregisterTask(10, t10), true);

  await mux.dispatchFrame(makeStdoutFrame(10, 0, "late-frame"));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-10", stream_id: 10, exit_code: 0 }));
  assert.equal(mux.earlyFrames.has(10), false);
  assert.equal(mux.earlyEvents.has(10), false);

  // 2. Re-registering the same sid clears its tombstone
  const t10Reuse = makeTask(10);
  mux.registerTask(10, t10Reuse);
  await mux.dispatchFrame(makeStdoutFrame(10, 0, "reused", FLAG_EOF));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-10", stream_id: 10, exit_code: 0 }));
  const reuseRes = await t10Reuse.wait();
  assert.equal(reuseRes.exitCode, 0);
  assert.equal(reuseRes.stdout, "reused");
  mux.unregisterTask(10, t10Reuse);

  // 3. failAll() clears tombstones so post-reconnect stream_id reuse buffers early frames normally
  await mux.dispatchFrame(makeStdoutFrame(10, 1, "still-dropped"));
  assert.equal(mux.earlyFrames.has(10), false);

  mux.failAll("reconnecting");
  await mux.dispatchFrame(makeStdoutFrame(10, 0, "after-reconnect", FLAG_EOF));
  assert.equal(mux.earlyFrames.get(10)?.length, 1);

  const t10AfterReconnect = makeTask(10);
  mux.registerTask(10, t10AfterReconnect);
  await mux.flushEarly(10);
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-10", stream_id: 10, exit_code: 0 }));
  const afterReconnectRes = await t10AfterReconnect.wait();
  assert.equal(afterReconnectRes.stdout, "after-reconnect");
  mux.failAll("reset");

  // 4. Tombstone set is bounded by MAX_CLOSED_STREAMS with FIFO eviction
  const baseSid = 1001;
  for (let i = 0; i < MAX_CLOSED_STREAMS; i += 1) {
    mux.closeStream(baseSid + i);
  }
  await mux.dispatchFrame(makeStdoutFrame(baseSid, 0, "still-closed"));
  assert.equal(mux.earlyFrames.has(baseSid), false);

  // Closing one more stream evicts the oldest tombstone (baseSid)
  const newestSid = baseSid + MAX_CLOSED_STREAMS;
  mux.closeStream(newestSid);

  await mux.dispatchFrame(makeStdoutFrame(baseSid + 1, 0, "still-closed"));
  await mux.dispatchFrame(makeStdoutFrame(newestSid, 0, "newest-closed"));
  assert.equal(mux.earlyFrames.has(baseSid + 1), false);
  assert.equal(mux.earlyFrames.has(newestSid), false);

  await mux.dispatchFrame(makeStdoutFrame(baseSid, 0, "evicted-tombstone"));
  assert.equal(mux.earlyFrames.get(baseSid)?.length, 1);
});

test("StreamMux early frame/event overflow warns once, stays bounded, and fails streams explicitly on flushEarly", async () => {
  const warns = [];
  let extraConsumerActive = false;
  let extraFailed = null;
  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
    hasExtraConsumer: (sid) => extraConsumerActive && sid === 52,
    failExtraConsumer: (sid, err) => {
      if (!extraConsumerActive || sid !== 52) return false;
      extraConsumerActive = false;
      extraFailed = err;
      return true;
    },
  });
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Early frame overflow fails RemoteTask on flushEarly without delivering dropped stream data
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM + 5; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(30, i, `chunk-${i}`));
  }
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-30", stream_id: 30, exit_code: 0 }));
  assert.equal(mux.earlyFrames.get(30)?.length, MAX_EARLY_FRAMES_PER_STREAM);
  assert.equal(warns.length, 1);
  assert.equal(warns[0].meta?.streamId, 30);
  assert.equal(warns[0].meta?.kind, "frames");

  const receivedChunks = [];
  const task30 = new RemoteTask({
    taskId: "t-30",
    streamId: 30,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: (buf) => {
      receivedChunks.push(buf.toString("utf8"));
    },
    onCleanup: () => {
      mux.unregisterTask(30, task30);
    },
  });
  mux.registerTask(30, task30);
  await mux.flushEarly(30);

  await assert.rejects(
    () => task30.wait(),
    (err) =>
      err instanceof OpsletError &&
      err.code === ErrorCode.INTERNAL_ERROR &&
      /early frames buffer overflow/i.test(err.message),
  );
  assert.deepEqual(receivedChunks, []);
  assert.equal(mux.streamTasks.has(30), false);
  assert.equal(mux.earlyFrames.has(30), false);
  assert.equal(mux.earlyEvents.has(30), false);
  // Late frame after overflow failure is tombstoned
  await mux.dispatchFrame(makeStdoutFrame(30, 999, "late"));
  assert.equal(mux.earlyFrames.has(30), false);

  // 2. Early event overflow warns once and fails RemoteTask on flushEarly
  warns.length = 0;
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 3; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-31", stream_id: 31, exit_code: 0 }));
  }
  assert.equal(mux.earlyEvents.get(31)?.length, MAX_EARLY_EVENTS_PER_STREAM);
  assert.equal(warns.length, 1);
  assert.equal(warns[0].meta?.streamId, 31);
  assert.equal(warns[0].meta?.kind, "events");

  const received31 = [];
  const task31 = new RemoteTask({
    taskId: "t-31",
    streamId: 31,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: (buf) => {
      received31.push(buf.toString("utf8"));
    },
    onCleanup: () => {
      mux.unregisterTask(31, task31);
    },
  });
  mux.registerTask(31, task31);
  // A frame arriving after registerTask but before flushEarly on an event-overflowed stream
  // must be dropped rather than delivered directly to the doomed consumer.
  await mux.dispatchFrame(makeStdoutFrame(31, 0, "must-not-deliver"));
  assert.deepEqual(received31, []);
  await mux.flushEarly(31);
  await assert.rejects(
    () => task31.wait(),
    (err) =>
      err instanceof OpsletError &&
      err.code === ErrorCode.INTERNAL_ERROR &&
      /early events buffer overflow/i.test(err.message),
  );
  assert.deepEqual(received31, []);

  // 3. Overflow tracking is pruned when an unregistered stream is evicted by MAX_EARLY_STREAMS flood
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM + 1; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(40, i, "x"));
  }
  for (let sid = 41; sid <= 40 + MAX_EARLY_STREAMS; sid += 1) {
    await mux.dispatchFrame(makeStdoutFrame(sid, 0, "y"));
  }
  assert.equal(mux.earlyFrames.has(40), false);
  const task40 = new RemoteTask({
    taskId: "t-40",
    streamId: 40,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(40, task40);
  await mux.flushEarly(40);
  await mux.dispatchFrame(makeStdoutFrame(40, 0, "ok", FLAG_EOF));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-40", stream_id: 40, exit_code: 0 }));
  const res40 = await task40.wait();
  assert.equal(res40.exitCode, 0);
  assert.equal(res40.stdout, "ok");
  mux.failAll("reset");

  // 4. Early overflow also fails SlidingWindowSender, StreamFileReceiver, and extra consumers
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 1; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("file.seg.ack", { xfer_id: "x-50", stream_id: 50, seg_idx: i }));
  }
  const sender50 = new SlidingWindowSender(50, "x-50", 1024, 4, 1000);
  mux.registerSender(50, sender50);
  await mux.flushEarly(50);
  await assert.rejects(
    () => sender50.send(Buffer.from("abc"), async () => {}),
    (err) =>
      err instanceof OpsletError &&
      err.code === ErrorCode.INTERNAL_ERROR &&
      /early events buffer overflow/i.test(err.message),
  );
  assert.equal(mux.streamSenders.has(50), false);

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "opslet-mux-ovf-"));
  try {
    for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM + 1; i += 1) {
      await mux.dispatchFrame({
        ver: PROTO_VER,
        flags: 0,
        kind: StreamKind.FILE_CHUNK,
        streamId: 51,
        seq: i,
        payload: Buffer.from("d"),
      });
    }
    const writer51 = AtomicFileWriter.deferred(path.join(tmpDir, "dst.bin"));
    const receiver51 = StreamFileReceiver.fromWriter(writer51, {
      streamId: 51,
      xferId: "x-51",
      idleTimeoutMs: 1000,
    });
    mux.registerReceiver(51, receiver51);
    await mux.flushEarly(51);
    await assert.rejects(
      () => receiver51.wait(),
      (err) =>
        err instanceof OpsletError &&
        err.code === ErrorCode.INTERNAL_ERROR &&
        /early frames buffer overflow/i.test(err.message),
    );
    assert.equal(mux.streamReceivers.has(51), false);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true });
  }

  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 1; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("file.done", { xfer_id: "x-52", stream_id: 52, size: 1 }));
  }
  extraConsumerActive = true;
  mux.clearClosed(52);
  await mux.flushEarly(52);
  assert.ok(extraFailed instanceof OpsletError);
  assert.equal(extraFailed.code, ErrorCode.INTERNAL_ERROR);
  assert.match(extraFailed.message, /early events buffer overflow/i);
  // Late event after extra consumer failure is tombstoned
  await mux.dispatchEvent(makeEventEnvelope("file.done", { xfer_id: "x-52", stream_id: 52, size: 1 }));
  assert.equal(mux.earlyEvents.has(52), false);
});

test("StreamMux.flushEarly stops delivering remaining buffered frames and events if unregistered mid-flush", async () => {
  const mux = new StreamMux();
  for (let i = 0; i < 3; i += 1) {
    await mux.dispatchFrame({
      ver: PROTO_VER,
      flags: 0,
      kind: StreamKind.STDOUT,
      streamId: 70,
      seq: i,
      payload: Buffer.from(`f${i}`, "utf8"),
    });
  }
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-70", stream_id: 70, exit_code: 0 }));

  const delivered = [];
  const task70 = new RemoteTask({
    taskId: "t-70",
    streamId: 70,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async (buf) => {
      delivered.push(buf.toString("utf8"));
      // Unregister mid-flush after the first frame
      mux.unregisterTask(70, task70);
    },
  });
  mux.registerTask(70, task70);
  await mux.flushEarly(70);

  assert.deepEqual(delivered, ["f0"]);
  assert.equal(mux.earlyFrames.has(70), false);
  assert.equal(mux.earlyEvents.has(70), false);
  // Late frame after mid-flush unregister is dropped by tombstone
  await mux.dispatchFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 70,
    seq: 9,
    payload: Buffer.from("late", "utf8"),
  });
  assert.equal(mux.earlyFrames.has(70), false);
});

test("StreamMux.flushEarly across failAll does not clear or consume new-generation early buffers for the same sid", async () => {
  const mux = new StreamMux();
  const makeStdoutFrame = (streamId, seq, text, flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // Queue two early frames for sid = 1 on generation 0
  await mux.dispatchFrame(makeStdoutFrame(1, 0, "old-0"));
  await mux.dispatchFrame(makeStdoutFrame(1, 1, "old-1"));

  let releaseOldFlush;
  const oldFrameStarted = new Promise((resolve) => {
    releaseOldFlush = resolve;
  });
  let resumeOldCallback;
  const oldCallbackGate = new Promise((resolve) => {
    resumeOldCallback = resolve;
  });

  const oldDelivered = [];
  const oldTask = new RemoteTask({
    taskId: "t-old-1",
    streamId: 1,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async (buf) => {
      oldDelivered.push(buf.toString("utf8"));
      releaseOldFlush();
      await oldCallbackGate;
    },
  });
  mux.registerTask(1, oldTask);

  // Start flushing old generation; pause inside the first frame's onStdout callback
  const oldFlushPromise = mux.flushEarly(1);
  await oldFrameStarted;

  // Disconnect / reconnect resets the mux (increments resetGen) while oldFlushPromise is suspended
  mux.failAll("reconnecting");

  // New connection buffers an early frame for reused sid = 1 before registration
  await mux.dispatchFrame(makeStdoutFrame(1, 0, "new-0", FLAG_EOF));
  assert.equal(mux.earlyFrames.get(1)?.length, 1);

  // Resume suspended old flush: it must exit without touching the new generation's early buffer
  resumeOldCallback();
  await oldFlushPromise;

  assert.deepEqual(oldDelivered, ["old-0"]);
  assert.equal(mux.earlyFrames.get(1)?.length, 1);

  // Register new-generation task on sid = 1 and flush: new-0 must be delivered intact
  const newTask = new RemoteTask({
    taskId: "t-new-1",
    streamId: 1,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(1, newTask);
  await mux.flushEarly(1);
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-new-1", stream_id: 1, exit_code: 0 }));
  const newRes = await newTask.wait();
  assert.equal(newRes.exitCode, 0);
  assert.equal(newRes.stdout, "new-0");
});

test("StreamMux.flushEarly cleans up residual queues on error and bounds registered early queues without flusher", async () => {
  const warns = [];
  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
  });
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Throwing inside deliverFrame during flushEarly clears remaining early queues and avoids stuck state
  for (let i = 0; i < 3; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(80, i, `f${i}`));
  }
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-80", stream_id: 80, exit_code: 0 }));

  const delivered80 = [];
  let failFirst = true;
  const task80 = {
    onFrame: async (frame) => {
      if (failFirst) {
        failFirst = false;
        throw new Error("boom-in-flush");
      }
      delivered80.push(frame.payload.toString("utf8"));
    },
    onExit: () => {},
    onDisconnect: () => {},
  };
  mux.registerTask(80, task80);
  await assert.rejects(() => mux.flushEarly(80), /boom-in-flush/);
  assert.equal(mux.earlyFrames.has(80), false);
  assert.equal(mux.earlyEvents.has(80), false);

  // Subsequent frames deliver directly instead of accumulating unboundedly in an orphan early queue
  await mux.dispatchFrame(makeStdoutFrame(80, 10, "after-fail"));
  assert.deepEqual(delivered80, ["after-fail"]);
  assert.equal(mux.earlyFrames.has(80), false);
  mux.unregisterTask(80, task80);

  // 2. Registered stream with early frames but no active flusher enforces MAX_EARLY_FRAMES_PER_STREAM
  await mux.dispatchFrame(makeStdoutFrame(81, 0, "early-0"));
  const task81 = new RemoteTask({
    taskId: "t-81",
    streamId: 81,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(81, task81);
  for (let i = 1; i < MAX_EARLY_FRAMES_PER_STREAM + 10; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(81, i, `m-${i}`));
  }
  assert.equal(mux.earlyFrames.get(81)?.length, MAX_EARLY_FRAMES_PER_STREAM);
  await mux.flushEarly(81);
  await assert.rejects(
    () => task81.wait(),
    (err) => err instanceof OpsletError && /early frames buffer overflow/i.test(err.message),
  );

  // 3. Registered stream with early queue and no active flusher enforces MAX_EARLY_EVENTS_PER_STREAM
  await mux.dispatchFrame(makeStdoutFrame(82, 0, "early-0"));
  const task82 = new RemoteTask({
    taskId: "t-82",
    streamId: 82,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  mux.registerTask(82, task82);
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM + 5; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-82", stream_id: 82, exit_code: 0 }));
  }
  assert.equal(mux.earlyEvents.get(82)?.length, MAX_EARLY_EVENTS_PER_STREAM);
  await mux.flushEarly(82);
  await assert.rejects(
    () => task82.wait(),
    (err) => err instanceof OpsletError && /early events buffer overflow/i.test(err.message),
  );
  assert.ok(warns.length >= 2);
});

test("StreamMux FIFO eviction preserves active registered streams and drops unknown packets when all slots are active", async () => {
  const mux = new StreamMux();
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Active stream 90 is the oldest entry in both earlyFrames and earlyEvents while paused mid-flush
  await mux.dispatchFrame(makeStdoutFrame(90, 0, "f0"));
  await mux.dispatchFrame(makeStdoutFrame(90, 1, "f1", FLAG_EOF));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-90", stream_id: 90, exit_code: 0 }));

  let markStarted;
  const started = new Promise((r) => {
    markStarted = r;
  });
  let releaseGate;
  const gate = new Promise((r) => {
    releaseGate = r;
  });

  const chunks = [];
  const task90 = new RemoteTask({
    taskId: "t-90",
    streamId: 90,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async (buf) => {
      chunks.push(buf.toString("utf8"));
      if (chunks.length === 1) {
        markStarted();
        await gate;
      }
    },
  });
  mux.registerTask(90, task90);

  const flushPromise = mux.flushEarly(90);
  await started;

  // Flood more than MAX_EARLY_STREAMS unknown stream IDs
  for (let sid = 200; sid < 200 + MAX_EARLY_STREAMS + 20; sid += 1) {
    await mux.dispatchFrame(makeStdoutFrame(sid, 0, "spam"));
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: `u-${sid}`, stream_id: sid, exit_code: 1 }));
  }

  assert.equal(mux.earlyFrames.has(90), true);
  assert.equal(mux.earlyEvents.has(90), true);
  assert.equal(mux.earlyFrames.size, MAX_EARLY_STREAMS);
  assert.equal(mux.earlyEvents.size, MAX_EARLY_STREAMS);

  releaseGate();
  await flushPromise;
  const res90 = await task90.wait();
  assert.equal(res90.exitCode, 0);
  assert.deepEqual(chunks, ["f0", "f1"]);
  mux.failAll("reset");

  // 2. When all MAX_EARLY_STREAMS slots are occupied by active streams, new unknown packets are dropped
  for (let i = 0; i < MAX_EARLY_STREAMS; i += 1) {
    const sid = 300 + i;
    await mux.dispatchFrame(makeStdoutFrame(sid, 0, `a-${i}`));
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: `t-${sid}`, stream_id: sid, exit_code: 0 }));
    mux.registerTask(
      sid,
      new RemoteTask({
        taskId: `t-${sid}`,
        streamId: sid,
        expectEofFrame: true,
        rpcFn: async () => ({}),
      }),
    );
  }
  await mux.dispatchFrame(makeStdoutFrame(999, 0, "drop-me"));
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-999", stream_id: 999, exit_code: 0 }));
  assert.equal(mux.earlyFrames.has(999), false);
  assert.equal(mux.earlyEvents.has(999), false);
  assert.equal(mux.earlyFrames.has(300), true);
  assert.equal(mux.earlyEvents.has(300), true);
});

test("StreamMux.failAll snapshots and clears internal state upfront and isolates callback exceptions", () => {
  const warns = [];
  let onFailAllCalled = false;
  let mapsClearedBeforeFirstCallback = false;
  let secondRpcRejected = false;
  let secondTaskDisconnected = false;
  let receiverDisconnected = false;

  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
    onFailAll: () => {
      onFailAllCalled = true;
      throw new Error("onFailAll-boom");
    },
  });

  mux.pendingRpcs.set("rpc-1", {
    resolve: () => {},
    reject: () => {
      mapsClearedBeforeFirstCallback =
        mux.pendingRpcs.size === 0 &&
        mux.streamTasks.size === 0 &&
        mux.streamSenders.size === 0 &&
        mux.streamReceivers.size === 0 &&
        mux.earlyFrames.size === 0 &&
        mux.earlyEvents.size === 0;
      throw new Error("rpc-1-boom");
    },
  });
  mux.pendingRpcs.set("rpc-2", {
    resolve: () => {},
    reject: () => {
      secondRpcRejected = true;
    },
  });

  mux.streamTasks.set(1, {
    onDisconnect: () => {
      throw new Error("task-1-boom");
    },
  });
  mux.streamTasks.set(2, {
    onDisconnect: () => {
      secondTaskDisconnected = true;
    },
  });
  mux.streamSenders.set(3, {
    onDisconnect: () => {
      throw new Error("sender-3-boom");
    },
  });
  mux.streamReceivers.set(4, {
    onDisconnect: () => {
      receiverDisconnected = true;
    },
  });
  mux.earlyFrames.set(5, []);
  mux.earlyEvents.set(5, []);

  assert.doesNotThrow(() => mux.failAll("disconnect-test"));
  assert.equal(mapsClearedBeforeFirstCallback, true);
  assert.equal(secondRpcRejected, true);
  assert.equal(secondTaskDisconnected, true);
  assert.equal(receiverDisconnected, true);
  assert.equal(onFailAllCalled, true);
  assert.equal(mux.pendingRpcs.size, 0);
  assert.equal(mux.streamTasks.size, 0);
  assert.equal(mux.streamSenders.size, 0);
  assert.equal(mux.streamReceivers.size, 0);
  assert.ok(warns.length >= 4);
});

test("StreamMux tolerates multi-hop async rpc -> onReply -> flushEarly at full early buffer and drops stale waiters across failAll", async () => {
  const warns = [];
  const mux = new StreamMux({
    logger: {
      warn(message, meta) {
        warns.push({ message, meta });
      },
    },
  });
  const makeStdoutFrame = (streamId, seq, text = "x", flags = 0) => ({
    ver: PROTO_VER,
    flags,
    kind: StreamKind.STDOUT,
    streamId,
    seq,
    payload: Buffer.from(text, "utf8"),
  });

  // 1. Buffer exactly MAX_EARLY_FRAMES_PER_STREAM frames before RPC reply arrives.
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(85, i, `c${i},`));
  }

  let createdTask;
  const rawRpc = (id, onReply) =>
    new Promise((resolve, reject) => {
      mux.pendingRpcs.set(id, { resolve, reject, onReply });
    });
  // Simulate nested async rpc wrappers (ConsoleNode.rpc -> _sendRpc -> exec) adding 3-4 microtask hops
  const innerRpc = async (id, onReply) => await rawRpc(id, onReply);
  const middleRpc = async (id, onReply) => await innerRpc(id, onReply);
  const outerExec = async () => {
    await middleRpc("rpc-85", (data) => {
      const sid = Number(data.stream_id);
      createdTask = new RemoteTask({
        taskId: String(data.task_id),
        streamId: sid,
        expectEofFrame: true,
        rpcFn: async () => ({}),
      });
      mux.registerTask(sid, createdTask);
    });
    await mux.flushEarly(createdTask.streamId);
    return createdTask;
  };

  const execPromise = outerExec();
  await mux.handleEnvelope(makeRespOkEnvelope("rpc-85", "exec.run", { task_id: "t-85", stream_id: 85 }));
  // Immediately dispatch the 65th frame before the multi-hop async chain reaches flushEarly
  await mux.dispatchFrame(makeStdoutFrame(85, MAX_EARLY_FRAMES_PER_STREAM, "last", FLAG_EOF));
  const task85 = await execPromise;
  await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-85", stream_id: 85, exit_code: 0 }));
  const res85 = await task85.wait();
  assert.equal(res85.exitCode, 0);
  assert.equal(res85.stdout.endsWith("last"), true);
  assert.equal(warns.length, 0);
  mux.failAll("reset");

  // 2. Packets suspended in drain waiters across failAll must not pollute new-generation early buffers
  for (let i = 0; i < MAX_EARLY_FRAMES_PER_STREAM; i += 1) {
    await mux.dispatchFrame(makeStdoutFrame(86, i, `f${i}`));
  }
  for (let i = 0; i < MAX_EARLY_EVENTS_PER_STREAM; i += 1) {
    await mux.dispatchEvent(makeEventEnvelope("exec.exit", { task_id: "t-86", stream_id: 86, exit_code: i }));
  }

  let markPaused;
  const paused = new Promise((r) => {
    markPaused = r;
  });
  let releaseFlush;
  const flushGate = new Promise((r) => {
    releaseFlush = r;
  });

  const task86 = new RemoteTask({
    taskId: "t-86",
    streamId: 86,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: async () => {
      markPaused();
      await flushGate;
    },
  });
  mux.registerTask(86, task86);
  const flush86 = mux.flushEarly(86);
  await paused;

  // Refill the single popped slot so the next frame & event suspend on waitForEarlyDrain(86)
  await mux.dispatchFrame(makeStdoutFrame(86, 999, "refill"));
  const staleFrameDisp = mux.dispatchFrame(makeStdoutFrame(86, 1000, "stale-frame"));
  const staleEventDisp = mux.dispatchEvent(
    makeEventEnvelope("exec.exit", { task_id: "t-86", stream_id: 86, exit_code: 99 }),
  );
  await Promise.resolve();

  mux.failAll("reconnecting");
  await staleFrameDisp;
  await staleEventDisp;
  releaseFlush();
  await flush86;

  assert.equal(mux.earlyFrames.has(86), false);
  assert.equal(mux.earlyEvents.has(86), false);
});
