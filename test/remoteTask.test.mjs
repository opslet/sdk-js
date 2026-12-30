// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ErrorCode,
  FLAG_EOF,
  MAX_FRAME_PAYLOAD,
  OpsletError,
  PROTO_VER,
  RemoteTask,
  StreamKind,
} from "../dist/index.js";

test("RemoteTask.onDisconnect settles wait(), output(), decoder flush, and cleanup immediately when exitData is already set", async () => {
  let cleanupCalls = 0;
  const task = new RemoteTask({
    taskId: "task-disconnect-after-exit",
    streamId: 101,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onCleanup: () => {
      cleanupCalls += 1;
    },
  });

  const chunks = [];
  const iterDone = (async () => {
    for await (const chunk of task.output()) {
      chunks.push(chunk);
    }
  })();

  // Send stdout with a trailing incomplete 3-byte UTF-8 sequence (no FLAG_EOF)
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 101,
    seq: 0,
    payload: Buffer.from([0x68, 0x69, 0xe4, 0xb8]),
  });

  // exec.exit arrives before FLAG_EOF
  task.onExit({ task_id: "task-disconnect-after-exit", exit_code: 0, reason: "ok" });
  assert.equal(cleanupCalls, 0);

  const waitPromise = task.wait();
  // Yield once so wait() enters its 2000ms EOF wait
  await new Promise((r) => setTimeout(r, 10));

  const t0 = Date.now();
  task.onDisconnect("connection dropped after exit");

  const [res] = await Promise.all([waitPromise, iterDone]);
  const elapsedMs = Date.now() - t0;

  assert.equal(res.exitCode, 0);
  assert.equal(res.reason, "ok");
  assert.equal(cleanupCalls, 1);
  assert.ok(elapsedMs < 500, `expected immediate settle without 2000ms EOF timer, took ${elapsedMs}ms`);
  assert.equal(chunks.map((c) => c.text).join(""), "hi\uFFFD");
});

test("RemoteTask.onDisconnect fails wait() when exitData has not arrived yet", async () => {
  let cleanupCalls = 0;
  const task = new RemoteTask({
    taskId: "task-disconnect-before-exit",
    streamId: 102,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onCleanup: () => {
      cleanupCalls += 1;
    },
  });

  const chunks = [];
  const iterDone = (async () => {
    for await (const chunk of task.output()) {
      chunks.push(chunk);
    }
  })();

  const waitPromise = task.wait();
  task.onDisconnect("transport lost");

  await assert.rejects(
    () => waitPromise,
    (err) =>
      err instanceof OpsletError &&
      err.code === ErrorCode.INTERNAL_ERROR &&
      err.message.includes("transport lost"),
  );
  await iterDone;
  assert.equal(cleanupCalls, 1);
  assert.equal(chunks.length, 0);
});

test("RemoteTask.writeStdin serializes concurrent >64 KiB binary writes and text RPCs in call order", async () => {
  const events = [];
  let inFlight = 0;
  let maxInFlight = 0;

  const task = new RemoteTask({
    taskId: "task-stdin-serial",
    streamId: 201,
    rpcFn: async (op, data) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      try {
        await new Promise((r) => setTimeout(r, 5));
        events.push({ type: "rpc", op, data });
        return {};
      } finally {
        inFlight -= 1;
      }
    },
    sendStdinFrameFn: async (frame) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      try {
        // Longer delay on earlier frames to maximize interleaving if unserialized
        const delayMs = frame.seq === 0 ? 25 : 5;
        await new Promise((r) => setTimeout(r, delayMs));
        events.push({
          type: "frame",
          seq: frame.seq,
          flags: frame.flags ?? 0,
          payload: Buffer.from(frame.payload ?? []),
        });
      } finally {
        inFlight -= 1;
      }
    },
  });

  const bufA = Buffer.alloc(MAX_FRAME_PAYLOAD * 2 + 123, 0x41);
  bufA[0] = 0x00; // force binary frame path
  const expectedA = Buffer.from(bufA);

  const bufB = Buffer.alloc(MAX_FRAME_PAYLOAD + 45, 0x42);
  bufB[0] = 0x00; // force binary frame path
  const expectedB = Buffer.from(bufB);

  const p1 = task.writeStdin(bufA, false);
  // Mutate caller's buffer immediately after queuing to verify snapshot semantics
  bufA.fill(0xff);
  const p2 = task.writeStdin("middle-text", false);
  const p3 = task.writeStdin(bufB, true);

  await Promise.all([p1, p2, p3]);

  assert.equal(maxInFlight, 1, "writeStdin operations must not overlap");
  // 3 frames for bufA, 1 rpc for middle-text, 2 frames for bufB
  assert.equal(events.length, 6);

  const framesA = events.slice(0, 3);
  assert.ok(framesA.every((e) => e.type === "frame"));
  assert.deepEqual(
    framesA.map((e) => e.seq),
    [0, 1, 2],
  );
  assert.deepEqual(
    framesA.map((e) => e.flags),
    [0, 0, 0],
  );
  assert.deepEqual(Buffer.concat(framesA.map((e) => e.payload)), expectedA);

  assert.equal(events[3].type, "rpc");
  assert.deepEqual(events[3].data, {
    task_id: "task-stdin-serial",
    data: "middle-text",
    eof: false,
  });

  const framesB = events.slice(4, 6);
  assert.ok(framesB.every((e) => e.type === "frame"));
  assert.deepEqual(
    framesB.map((e) => e.seq),
    [3, 4],
  );
  assert.deepEqual(
    framesB.map((e) => e.flags),
    [0, FLAG_EOF],
  );
  assert.deepEqual(Buffer.concat(framesB.map((e) => e.payload)), expectedB);
});

test("RemoteTask.writeStdin isolates errors without poisoning subsequent queued calls", async () => {
  const completed = [];
  let frameCalls = 0;

  const task = new RemoteTask({
    taskId: "task-stdin-error-isolation",
    streamId: 202,
    rpcFn: async (_op, data) => {
      await new Promise((r) => setTimeout(r, 5));
      completed.push(`rpc:${data.data}`);
      return {};
    },
    sendStdinFrameFn: async (frame) => {
      frameCalls += 1;
      await new Promise((r) => setTimeout(r, 5));
      if (frameCalls === 2) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "simulated frame send failure");
      }
      completed.push(`frame:${frame.seq}:${frame.flags ?? 0}`);
    },
  });

  const failingBin = Buffer.alloc(MAX_FRAME_PAYLOAD + 10, 0x58);
  failingBin[0] = 0x00;
  const okBin = Buffer.from([0x00, 0x01, 0x02]);

  const p1 = task.writeStdin(failingBin, false);
  const p2 = task.writeStdin("after-failure", false);
  const p3 = task.writeStdin(okBin, true);

  const [r1, r2, r3] = await Promise.allSettled([p1, p2, p3]);
  assert.equal(r1.status, "rejected");
  assert.ok(r1.reason instanceof OpsletError);
  assert.match(r1.reason.message, /simulated frame send failure/);
  assert.equal(r2.status, "fulfilled");
  assert.equal(r3.status, "fulfilled");
  assert.deepEqual(completed, ["frame:0:0", "rpc:after-failure", `frame:2:${FLAG_EOF}`]);

  // Also verify synchronous-style validation error (no streaming transport) does not poison chain
  const rpcOnly = [];
  const taskNoStream = new RemoteTask({
    taskId: "task-no-stream",
    streamId: 203,
    rpcFn: async (_op, data) => {
      rpcOnly.push(data.data);
      return {};
    },
  });

  const [nr1, nr2] = await Promise.allSettled([
    taskNoStream.writeStdin(Buffer.from([0x00, 0x01])),
    taskNoStream.writeStdin("still-works", true),
  ]);
  assert.equal(nr1.status, "rejected");
  assert.ok(nr1.reason instanceof OpsletError && nr1.reason.code === ErrorCode.BAD_REQUEST);
  assert.equal(nr2.status, "fulfilled");
  assert.deepEqual(rpcOnly, ["still-works"]);
});

test("RemoteTask.output() isolates UTF-8 decoders across early break and post-completion replays", async () => {
  const task = new RemoteTask({
    taskId: "task-utf8-replay",
    streamId: 301,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });

  // "hi" + first 2 bytes of "中" (e4 b8 ad)
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 301,
    seq: 0,
    payload: Buffer.from([0x68, 0x69, 0xe4, 0xb8]),
  });

  // Break mid-character during first output() iteration
  const firstPass = [];
  for await (const chunk of task.output()) {
    firstPass.push(chunk.text);
    break;
  }
  assert.deepEqual(firstPass, ["hi"]);

  // Remaining byte of "中" + first 2 bytes of "😀" (f0 9f 98 80)
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 301,
    seq: 1,
    payload: Buffer.from([0xad, 0xf0, 0x9f]),
  });
  // Split 3-byte stderr char "错" (e9 94 99)
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDERR,
    streamId: 301,
    seq: 2,
    payload: Buffer.from([0xe9, 0x94]),
  });
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDERR,
    streamId: 301,
    seq: 3,
    payload: Buffer.from([0x99]),
  });
  // Remaining 2 bytes of "😀" + "!" with FLAG_EOF
  await task.onFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.STDOUT,
    streamId: 301,
    seq: 4,
    payload: Buffer.from([0x98, 0x80, 0x21]),
  });
  task.onExit({ task_id: "task-utf8-replay", exit_code: 0, reason: "ok" });

  // Replaying output() multiple times after task completion must decode cleanly without leaking queues
  for (let pass = 0; pass < 2; pass += 1) {
    let outText = "";
    let errText = "";
    for await (const chunk of task.output()) {
      if (chunk.stream === "stdout") outText += chunk.text;
      else errText += chunk.text;
    }
    assert.equal(outText, "hi中😀!");
    assert.equal(errText, "错");
  }
  assert.equal(task["outputSubscribers"].size, 0);
});

test("RemoteTask.output() multicasts to concurrent consumers without starvation or premature stop on break", async () => {
  const task = new RemoteTask({
    taskId: "task-concurrent-multicast",
    streamId: 302,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });

  const chunksA = [];
  const chunksB = [];
  let releaseA;
  const aSawFirst = new Promise((r) => {
    releaseA = r;
  });

  const consumerA = (async () => {
    for await (const chunk of task.output()) {
      chunksA.push(chunk.text);
      releaseA();
      break;
    }
  })();

  const consumerB = (async () => {
    for await (const chunk of task.output()) {
      chunksB.push(chunk.text);
    }
  })();

  await new Promise((r) => setTimeout(r, 5));

  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 302,
    seq: 0,
    payload: Buffer.from("one-", "utf8"),
  });
  await aSawFirst;
  await consumerA;

  // After A breaks out, B must still receive all subsequent chunks and terminate cleanly
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 302,
    seq: 1,
    payload: Buffer.from("two-", "utf8"),
  });
  await task.onFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.STDOUT,
    streamId: 302,
    seq: 2,
    payload: Buffer.from("three", "utf8"),
  });
  task.onExit({ task_id: "task-concurrent-multicast", exit_code: 0, reason: "ok" });

  await consumerB;

  assert.deepEqual(chunksA, ["one-"]);
  assert.equal(chunksB.join(""), "one-two-three");
  assert.equal(task["outputSubscribers"].size, 0);
});

test("RemoteTask.output() has no duplicate or missed chunks when live frames arrive during snapshot replay", async () => {
  const task = new RemoteTask({
    taskId: "task-replay-live-boundary",
    streamId: 303,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });

  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 303,
    seq: 0,
    payload: Buffer.from("c1|", "utf8"),
  });
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 303,
    seq: 1,
    payload: Buffer.from("c2|", "utf8"),
  });

  const received = [];
  const gen = task.output();

  // Pull first replayed chunk; generator is now paused mid-replay
  const first = await gen.next();
  assert.equal(first.done, false);
  received.push(first.value.text);

  // Deliver live chunks and complete the task while generator is paused mid-replay
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 303,
    seq: 2,
    payload: Buffer.from("c3|", "utf8"),
  });
  await task.onFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.STDOUT,
    streamId: 303,
    seq: 3,
    payload: Buffer.from("c4", "utf8"),
  });
  task.onExit({ task_id: "task-replay-live-boundary", exit_code: 0, reason: "ok" });

  for await (const chunk of gen) {
    received.push(chunk.text);
  }

  assert.deepEqual(received, ["c1|", "c2|", "c3|", "c4"]);
});

test("RemoteTask.output() flushes local decoder after truncated UTF-8 replay without corrupting live chunks", async () => {
  const task = new RemoteTask({
    taskId: "task-truncated-utf8",
    streamId: 304,
    expectEofFrame: true,
    maxOutputBytes: 3,
    rpcFn: async () => ({}),
  });

  // "a中" is 4 bytes (0x61, 0xe4, 0xb8, 0xad); maxOutputBytes=3 truncates mid-character
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 304,
    seq: 0,
    payload: Buffer.from("a中", "utf8"),
  });

  const liveReceived = [];
  const consumer = (async () => {
    for await (const chunk of task.output()) {
      liveReceived.push(chunk.text);
    }
  })();

  await new Promise((r) => setTimeout(r, 5));

  // Subsequent live chunks include a valid 3-byte char and a split 3-byte char "好" (e5 a5 bd)
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 304,
    seq: 1,
    payload: Buffer.from([0xe6, 0x96, 0x87, 0xe5, 0xa5]),
  });
  await task.onFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.STDOUT,
    streamId: 304,
    seq: 2,
    payload: Buffer.from([0xbd]),
  });
  task.onExit({ task_id: "task-truncated-utf8", exit_code: 0, reason: "ok" });

  await consumer;
  assert.equal(liveReceived.join(""), "a\uFFFD文好");

  // Post-completion replay flushes once (no double replacement character)
  const postReplay = [];
  for await (const chunk of task.output()) {
    postReplay.push(chunk.text);
  }
  assert.equal(postReplay.join(""), "a\uFFFD");
});

test("RemoteTask.onFrame accepts pre-EOF data after onExit and ignores late frames after output close", async () => {
  const callbackChunks = [];
  const task = new RemoteTask({
    taskId: "task-late-frame",
    streamId: 305,
    expectEofFrame: true,
    rpcFn: async () => ({}),
    onStdout: (buf) => {
      callbackChunks.push(Buffer.from(buf).toString("utf8"));
    },
  });

  // exec.exit arrives before FLAG_EOF; pre-EOF data must still be accepted
  task.onExit({ task_id: "task-late-frame", exit_code: 0, reason: "ok" });
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 305,
    seq: 0,
    payload: Buffer.from("before-eof", "utf8"),
  });
  await task.onFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.STDOUT,
    streamId: 305,
    seq: 1,
    payload: Buffer.from("-final", "utf8"),
  });

  // Output queue is now closed; late frames must be ignored
  await task.onFrame({
    ver: PROTO_VER,
    flags: 0,
    kind: StreamKind.STDOUT,
    streamId: 305,
    seq: 2,
    payload: Buffer.from("-late-ignored", "utf8"),
  });

  const res = await task.wait();
  assert.equal(res.stdout, "before-eof-final");
  assert.deepEqual(callbackChunks, ["before-eof", "-final"]);

  const replayed = [];
  for await (const chunk of task.output()) {
    replayed.push(chunk.text);
  }
  assert.equal(replayed.join(""), "before-eof-final");
});

test("RemoteTask.wait() always returns boolean truncated (false when not truncated, true when truncated)", async () => {
  const fullTask = new RemoteTask({
    taskId: "task-not-truncated",
    streamId: 306,
    expectEofFrame: true,
    rpcFn: async () => ({}),
  });
  await fullTask.onFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.STDOUT,
    streamId: 306,
    seq: 0,
    payload: Buffer.from("hello", "utf8"),
  });
  fullTask.onExit({ task_id: "task-not-truncated", exit_code: 0, reason: "ok" });
  const fullRes = await fullTask.wait();
  assert.equal(typeof fullRes.truncated, "boolean");
  assert.equal(fullRes.truncated, false);
  assert.equal(fullRes.stdout, "hello");

  const truncTask = new RemoteTask({
    taskId: "task-truncated",
    streamId: 307,
    expectEofFrame: true,
    maxOutputBytes: 4,
    rpcFn: async () => ({}),
  });
  await truncTask.onFrame({
    ver: PROTO_VER,
    flags: FLAG_EOF,
    kind: StreamKind.STDOUT,
    streamId: 307,
    seq: 0,
    payload: Buffer.from("hello world", "utf8"),
  });
  truncTask.onExit({ task_id: "task-truncated", exit_code: 0, reason: "ok" });
  const truncRes = await truncTask.wait();
  assert.equal(typeof truncRes.truncated, "boolean");
  assert.equal(truncRes.truncated, true);
  assert.equal(truncRes.stdout, "hell");
});
