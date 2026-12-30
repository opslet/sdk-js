<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">@opslet/sdk</h1>

<p align="center">English | <a href="https://github.com/opslet/sdk-js/blob/HEAD/README.zh-CN.md">简体中文</a></p>

Official Node.js TypeScript client and Control Hub SDK (ESM-only) for `opslet`, encapsulating wire-protocol codecs, direct connection client (`DirectClient`), reverse console (`ConsoleHub`), `node:http` server adapter, and MQTT bridge.

## Key Features

- **Three connection modes**:
  - `DirectClient`: Actively connects to an `opslet` agent listening in direct mode (`--listen http(s)://` / `ws(s)://`). Defaults to `auto`, attempting WebSocket first and falling back to HTTP on non-authentication errors.
  - `ConsoleHub` + `attachToServer`: Accepts reverse console connections from `--console http(s)://` / `ws(s)://` managed nodes; mounts onto native `http.Server`, Express, Fastify, or Koa.
  - `ConsoleHub` + `MqttBridge`: Manages `--mqtt` agents through an MQTT broker; multiple instances can attach concurrently to the same broker, each isolated by an independent `controllerId` (`c/<ctrl_id>` topic namespace).
- **Unified control-plane and file-transfer API**: Direct, reverse console, and MQTT connections expose the same `info` / `ping` / `rpc` / `exec` / `spawn` / `execLog` / `putFile` / `getFile` interface.
- **Built-in security and reliable transfer**: Automatically handles bidirectional HTTP `OPSLET-HMAC-SHA256` signing and clock-skew calibration, WS / MQTT binary handshake and secure record layer, custom TLS / mTLS, streaming SHA-256 verification, and atomic write.
- **Modern runtime ergonomics**: Built on native `node:http` / `node:https` (zero extra HTTP dependencies), providing complete TypeScript definitions and `Symbol.asyncDispose` (`await using`) support.

## Requirements

- **opslet protocol**: wire protocol v1 (`PROTO_VER = 1`, compatible with `opslet >= 0.1.0`; optional end-to-end payload encryption requires `opslet >= 0.4.0`; `reload`, `confirmReload`, and `restart` require `opslet >= 0.5.0`)
- **Node.js**: `>= 20.4.0` (ESM-only; CommonJS `require` is not supported)
- **Required dependency**: `ws` (`^8.18.0`)
- **Optional dependency**: `mqtt` (`>= 5.0.0`, optional `peerDependencies`, required only when using `MqttBridge`)

## Installation

```bash
npm install @opslet/sdk
```

To enable MQTT bridging, also install `mqtt`:

```bash
npm install mqtt
```

For local development from a repository checkout:

```bash
npm install
npm run build   # Compile TypeScript to dist/
```

## Quick Start

### Direct Connection (`DirectClient`)

```ts
import { DirectClient } from "@opslet/sdk";

const client = new DirectClient("http://127.0.0.1:8380", "secret", {
  transport: "auto",
  timeoutMs: 30_000,
});

await client.connect();
try {
  const info = await client.info();
  console.log("node:", info.node_id, "transport:", client.activeTransport);

  const res = await client.exec("uname -a");
  console.log("exit:", res.exitCode, "stdout:", res.stdout);

  await client.putFile("./local.bin", "/tmp/remote.bin", { mode: 0o644 });
  await client.getFile("/tmp/remote.bin", "./downloaded.bin");
} finally {
  await client.close();
}
```

### Reverse Console Connection (`ConsoleHub` + `attachToServer`)

```ts
import http from "node:http";
import { ConsoleHub, attachToServer } from "@opslet/sdk";

const hub = new ConsoleHub({ token: "secret", longPollMs: 10_000 });
const server = http.createServer((_req, res) => {
  res.writeHead(404).end("not found");
});
const attached = attachToServer(server, hub);

await new Promise<void>((resolve) => server.listen(8443, "127.0.0.1", resolve));
try {
  const node = await hub.waitForNode(undefined, 60_000);
  const res = await node.exec("hostname && uptime");
  console.log(node.nodeId, res.stdout);
} finally {
  await attached.detach();
  await hub.close();
  await new Promise<void>((resolve) => server.close(() => resolve()));
}
```

### MQTT Connection (`ConsoleHub` + `MqttBridge`)

```ts
import { ConsoleHub, MqttBridge } from "@opslet/sdk";

const hub = new ConsoleHub({ token: "secret" });
const bridge = new MqttBridge(hub, "mqtt://127.0.0.1:1883", { prefix: "opslet" });

await bridge.start();
try {
  const node = await hub.waitForNode(undefined, 30_000);
  const res = await node.exec("uptime");
  console.log(node.nodeId, res.stdout);
} finally {
  await bridge.stop();
  await hub.close();
}
```

Minimal runnable examples included in the repository (run after building):

```bash
OPSLET_URL=http://127.0.0.1:8380 OPSLET_TOKEN=secret node examples/direct-client.mjs
OPSLET_TOKEN=secret node examples/console-hub.mjs
```

## Running Tests

```bash
# Run unit and resilience tests (zero external infrastructure required)
npm test
```

End-to-end interoperability tests against real `opslet`, Nginx, and Mosquitto containers live in the [`docker-integration`](https://github.com/opslet/docker-integration) repository (`tests/test_sdk_js_interop.py`).

## Directory Structure

```text
.
├── src/
│   ├── index.ts              # Main entry exports
│   ├── client.ts             # DirectClient
│   ├── remoteTask.ts         # RemoteTask and execution/transfer option types
│   ├── httpTransport.ts      # Direct HTTP signing, segmented upload, and Range download
│   ├── console.ts            # ConsoleHub and NodeHandle
│   ├── adapters/nodeHttp.ts  # node:http / WebSocket server adapter
│   ├── mqttBridge.ts         # MQTT bridge
│   ├── protocol.ts / sec.ts  # Wire-protocol codecs and security layer
│   └── mux.ts / xfer.ts / tls.ts / logger.ts
├── examples/                 # Minimal runnable example scripts
├── test/                     # Protocol, security, and resilience unit tests
├── docs/                     # Detailed documentation
├── package.json
├── LICENSE
├── NOTICE
└── SECURITY.md
```

## Detailed Documentation

For full API signatures, streaming task interaction, MQTT bridging, TLS / mTLS, and error handling, see [docs/nodejs.md](https://github.com/opslet/sdk-js/blob/HEAD/docs/nodejs.md).

## License & Security

- Copyright (C) 2026 ZhangTianJie `<ztj1993@gmail.com>`; see [NOTICE](https://github.com/opslet/sdk-js/blob/HEAD/NOTICE).
- This project is licensed under `Apache-2.0`; see [LICENSE](https://github.com/opslet/sdk-js/blob/HEAD/LICENSE).
- Do not disclose security vulnerabilities via public issues; follow [SECURITY.md](https://github.com/opslet/sdk-js/blob/HEAD/SECURITY.md) for private reporting.
