// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

/**
 * Minimal reverse ConsoleHub + node:http adapter example for @opslet/sdk.
 *
 * Usage (after `npm run build`):
 *   OPSLET_TOKEN=secret node examples/console-hub.mjs
 * Then point an opslet agent at:
 *   opslet --console ws://127.0.0.1:8443/v1/agent/ws --token secret
 */

import http from "node:http";
import { ConsoleHub, attachToServer } from "../dist/index.js";

const token = process.env.OPSLET_TOKEN ?? "secret";
const host = process.env.OPSLET_HOST ?? "127.0.0.1";
const port = Number(process.env.OPSLET_PORT ?? "8443");

const hub = new ConsoleHub({ token, longPollMs: 5000 });
const server = http.createServer((_req, res) => {
  res.writeHead(404).end("not found");
});
const attached = attachToServer(server, hub);

await new Promise((resolve) => server.listen(port, host, resolve));
console.log(`console hub listening on http://${host}:${port}/v1/agent (waiting for agent...)`);

try {
  const node = await hub.waitForNode(undefined, 60_000);
  console.log(`node online: id=${node.nodeId} transport=${node.transportType}`);
  const res = await node.exec("hostname && uptime");
  console.log(`exit=${res.exitCode}\n${res.stdout}`);
} finally {
  await attached.detach();
  await hub.close();
  await new Promise((resolve) => server.close(resolve));
}
