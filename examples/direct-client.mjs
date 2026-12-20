// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

/**
 * Minimal DirectClient example for @opslet/sdk.
 *
 * Usage (after `npm run build`):
 *   OPSLET_URL=http://127.0.0.1:8380 OPSLET_TOKEN=secret node examples/direct-client.mjs
 */

import { Writable } from "node:stream";
import { DirectClient } from "../dist/index.js";

const url = process.env.OPSLET_URL ?? "http://127.0.0.1:8380";
const token = process.env.OPSLET_TOKEN ?? "secret";
const transport = process.env.OPSLET_TRANSPORT ?? "auto";

const client = new DirectClient(url, token, { transport });
await client.connect();
try {
  const info = await client.info();
  console.log(`connected: node=${info.node_id} transport=${client.activeTransport}`);

  const res = await client.exec("uname -a");
  console.log(`exec exit=${res.exitCode}: ${res.stdout.trim()}`);

  const payload = Buffer.from("hello from opslet nodejs sdk\n", "utf8");
  const remotePath = "/tmp/opslet-node-example.txt";
  const up = await client.putFile(payload, remotePath, { overwrite: true });
  console.log(`uploaded ${up.size} bytes${up.resumeId ? ` (resumeId=${up.resumeId})` : ""}`);

  const chunks = [];
  const sink = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(Buffer.from(chunk));
      cb();
    },
  });
  const down = await client.getFile(remotePath, sink);
  console.log(
    `downloaded ${down.size} bytes: ${Buffer.concat(chunks).toString("utf8").trim()}`,
  );
} finally {
  await client.close();
}
