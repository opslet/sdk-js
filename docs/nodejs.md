# Node.js SDK (`@opslet/sdk`) Guide

English | [简体中文](nodejs.zh-CN.md)

`@opslet/sdk` is a TypeScript, native-ESM Node.js client and Control Hub SDK. Its standalone repository is located at `https://github.com/opslet/sdk-js`.

---

## 1. Requirements & Installation

- **Node.js version**: `>= 20.4.0`
- **Module format**: ESM-only (`"type": "module"`, no CJS entry point)
- **Required dependency**: `ws` (`^8.18.0`); HTTP transport uses Node.js built-in `node:http` / `node:https` (zero extra HTTP dependencies, native custom TLS/mTLS support)
- **Optional dependency**: `mqtt` (`>= 5.0.0`, listed as optional in `peerDependencies`, required only when using `MqttBridge`)

Install from npm:

```bash
npm install @opslet/sdk
# Optional: required only when using MqttBridge
npm install mqtt
```

Local build and tests:

```bash
npm install
npm run build   # Compile TypeScript to dist/
npm test        # Runs unit/security tests by default; skips C agent E2E tests when OPSLET_BIN is unset

# Run full E2E tests (pointing to the opslet binary; optionally set OPSLET_E2E_REQUIRE=1 to enforce execution)
OPSLET_BIN=/path/to/opslet OPSLET_E2E_REQUIRE=1 npm test
```

---

## 2. Public Exports & Entry Points

`package.json` defines two subpath exports:

- **`@opslet/sdk`**:
  - Client and tasks: `DirectClient`, `RemoteTask`, and related types (`DirectClientOptions`, `TlsOptions`, `OpsletLogger`, `ExecOptions`, `ExecLogOptions`, `ExecResult`, `OutputChunk`, `PutFileOptions`, `GetFileOptions`, `ByteRangeOption`, etc.)
  - Reverse console and bridging: `ConsoleHub`, `NodeHandle`, `MqttBridge`, `attachToServer`, and related types
  - File transfer utilities: `hashFileStreaming`, `AtomicFileWriter`, `SlidingWindowSender`, `StreamFileReceiver`, plus `FileSource` / `FileTarget` / `FileTransferResult` / `ProgressCallback`
  - Protocol and errors: `protocol` namespace, plus top-level exported constants, `StreamKind`, `ErrorCode`, `errorName`, `OpsletError`, `ProtocolError`, frame/envelope codec functions, and `FrameDecoder`
- **`@opslet/sdk/adapters/nodeHttp`**: Exports `attachToServer`, related types, and default size-limit constants (`DEFAULT_MAX_CTRL_BODY_BYTES`, `DEFAULT_MAX_FRAMES_BODY_BYTES`, `DEFAULT_MAX_WS_MESSAGE_BYTES`).

Minimal runnable examples are located in `examples/direct-client.mjs` and `examples/console-hub.mjs`.

---

## 3. Direct Connection Client: `DirectClient`

Actively connects to an `opslet` agent listening in direct mode (`--listen http(s)://` or `ws(s)://`).

### 3.1 Constructor & Transport Strategy

```ts
new DirectClient(
  url: string,
  token: string,
  options?: {
    transport?: "auto" | "http" | "ws"; // Default: "auto"
    timeoutMs?: number;                 // Default: 30000
    tls?: TlsOptions;                   // Custom CA / mTLS (ca, cert, key, passphrase, rejectUnauthorized, servername)
    logger?: OpsletLogger;              // Optional diagnostic logger hook
    wsPingIntervalMs?: number;          // Optional WS ping keepalive interval in ms (default: 20000, i.e. 20s ping / 20s pong timeout; <= 0 disables)
    onDisconnect?: (reason: string) => void; // Callback on unexpected WS disconnect
    encrypt?: boolean;                  // Enable optional payload encryption (default: false; uses built-in node:crypto)
  },
)
```

- **`url`**: Supports `http://`, `https://`, `ws://`, and `wss://`.
- **`token`**: Node shared secret (SK, required). HTTP automatically performs bidirectional `OPSLET-HMAC-SHA256` signing and clock-skew self-healing; WS automatically performs the 2-step binary handshake and outer secure record-layer framing.
- **`tls`**: Optional `TlsOptions` (`ca`, `cert`, `key`, `passphrase`, `rejectUnauthorized`, `servername`), applied to `https://` and `wss://` connections; `cert` and `key` must be provided as a pair. `rejectUnauthorized: false` takes precedence over `ca`: when both are supplied, server certificate verification is skipped and `ca` is ignored.
- Implements standard async disposal `[Symbol.asyncDispose]()` (supports `await using client = new DirectClient(...)` to automatically invoke `close()`).
- **`transport`**:
  - `"auto"` (default): Uses WebSocket only for `ws://`/`wss://` URLs. For `http://`/`https://` URLs, tries `<ws_base>/v1/ws` first (upgrade timeout `min(timeoutMs, 10000)` ms, binary auth handshake timeout `min(timeoutMs, 5000)` ms). If the post-upgrade binary auth handshake fails authentication (`4401`, `AUTH_RESP` verification failure, non-binary frame, or encryption mode mismatch), throws `OpsletError(ErrorCode.UNAUTHORIZED)` directly; all other connection, upgrade, or handshake transport failures (including handshake timeout, non-`4401` close, socket I/O errors, or HTTP `401` on upgrade against an HTTP-only agent) fall back to HTTP.
  - `"ws"` / `"http"`: Forces the specified transport without fallback.
- Readonly property `activeTransport` returns the currently active `"ws" | "http" | undefined`.

### 3.2 Quick Example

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

  // One-shot command execution
  const res = await client.exec("uname -a");
  console.log("exit:", res.exitCode, "stdout:", res.stdout);

  // Streaming execution
  const task = await client.spawn({
    cmd: "sh -c 'for i in 1 2 3; do echo $i; sleep 0.2; done'",
    timeoutMs: 15_000,
  });
  for await (const chunk of task.output()) {
    process.stdout.write(`[${chunk.stream}] ${chunk.text}`);
  }
  const done = await task.wait();
  console.log("done:", done.exitCode, done.reason);

  // File upload and download
  const up = await client.putFile("./local.bin", "/tmp/remote.bin", { mode: 0o644 });
  console.log("uploaded:", up.size, up.resumeId);
  const down = await client.getFile("/tmp/remote.bin", "./downloaded.bin");
  console.log("downloaded:", down.size);
} finally {
  await client.close();
}
```

### 3.3 Core Method Signatures

| Method | Description |
| :--- | :--- |
| `connect(): Promise<void>` | Establishes the connection and negotiates the transport mode |
| `close(): Promise<void>` | Closes the connection and cleans up in-flight requests and streams |
| `info(): Promise<Record<string, unknown>>` | Invokes `sys.info` |
| `ping(): Promise<Record<string, unknown>>` | Invokes `sys.ping` |
| `reload(options?: ReloadOptions): Promise<ReloadResult>` | Invokes `sys.reload` (`{ force?, confirmTimeoutSec?, timeoutMs? }`; default `force=false`, `confirmTimeoutSec=60`, `0..3600`, `0` disables auto-rollback); also available on `NodeHandle` |
| `confirmReload(options?: { timeoutMs? }): Promise<ConfirmReloadResult>` | Invokes `sys.reload.confirm` to confirm a pending reload and cancel auto-rollback; also available on `NodeHandle` |
| `restart(options?: RestartOptions): Promise<RestartResult>` | Invokes `sys.restart` (`{ force?, timeoutMs? }`; default `force=false`) to run preflight checks and restart the remote agent process; also available on `NodeHandle` |
| `rpc(op, data?, opts?): Promise<Record<string, unknown>>` | Sends a generic control-plane RPC; `opts` supports `{ timeoutMs?, onReply? }` |
| `execLog(taskId, options?): Promise<Record<string, unknown>>` | Fetches a task's combined log buffer (`options` supports `{ offset?, limit? }`; uses `GET /v1/tasks/{taskId}/log` over HTTP, `exec.log` RPC over WS) |
| `exec(cmdOrOpts: string \| ExecOptions): Promise<ExecResult>` | Runs a command or script. Uses synchronous `exec.run` (`stream: false`) in HTTP mode when no callbacks are passed; otherwise uses `spawn` + `wait` |
| `spawn(cmdOrOpts: string \| ExecOptions): Promise<RemoteTask>` | Starts a streaming task (`stream: true`). In HTTP mode, polls `GET /v1/tasks/{task_id}/log` |
| `putFile(localSrc, remotePath, options?): Promise<FileTransferResult>` | Uploads a file. Over HTTP, uses `node:http`/`node:https` segmented streaming writes with backpressure and resumable transfer, default idle timeout `max(timeoutMs, 30000)` ms; over WS, uses sliding-window frames with default ACK timeout `max(timeoutMs, 30000)` ms |
| `getFile(remotePath, localDst, options?): Promise<FileTransferResult>` | Downloads a file and verifies length and per-segment SHA-256. Over HTTP, uses `node:http`/`node:https` streaming reads and supports `options.range` (`"bytes=0-1023"` or `{ start?, end? }`, requires `206`; passing `range` in WS mode throws `NOT_SUPPORTED`); over WS, uses `FILE_CHUNK`/`FILE_ACK` |

`ExecOptions`, `PutFileOptions`, and `GetFileOptions` consistently use `camelCase` field names. `ExecOptions` supports `captureOutput?: boolean` (default `true`) and `maxOutputBytes?: number` to bound in-memory buffering in `ExecResult` (when disabling capture or setting a cap, consume output live via `onStdout`/`onStderr` callbacks to avoid missing early chunks before entering `task.output()`).

---

## 4. Streaming Task Handle: `RemoteTask`

Exposes readonly properties `taskId: string` and `streamId: number`, with the following core methods:

- `output(): AsyncGenerator<OutputChunk, void, void>`: Asynchronously yields `OutputChunk` (`{ stream: "stdout" | "stderr", data: Buffer, readonly text: string }`).
- `writeStdin(data?: string | Uint8Array, eof = false): Promise<void>`: Writes to standard input. Strings and valid UTF-8 bytes are sent via `exec.stdin` RPC; non-UTF-8 bytes fall back to binary `StreamKind.STDIN` frames (unsupported in HTTP-only mode, throwing `OpsletError(ErrorCode.BAD_REQUEST)`).
- `kill(): Promise<Record<string, unknown>>`: Invokes `exec.kill` for process-tree termination.
- `status(): Promise<Record<string, unknown>>`: Invokes `exec.status` to query task state.
- `log(options?: ExecLogOptions): Promise<Record<string, unknown>>`: Invokes `exec.log` to fetch a window of the combined log buffer (`{ offset?, limit? }`).
- `wait(timeoutMs?: number): Promise<ExecResult>`: Waits for task completion and returns `{ taskId, exitCode, reason, stdout, stderr, truncated, durationMs? }`.

---

## 5. Control Hub (SDK): `ConsoleHub` & `NodeHandle`

### 5.1 Constructor & Authentication

```ts
new ConsoleHub({
  token?: string;
  secretProvider?: (nodeId: string) => string | null | undefined | Promise<string | null | undefined>;
  encrypt?: boolean;              // Default payload encryption flag when encryptProvider is unset (default: false)
  encryptProvider?: (nodeId: string) => boolean | Promise<boolean>; // Per-node encryption resolver (fail-closed)
  pollIntervalMs?: number;        // Default: 5000, minimum: 100
  longPollMs?: number;            // Default: 0, range: 0..25000
  rpcTimeoutMs?: number;          // Default: 30000
  xferTimeoutMs?: number;         // Default: 30000
  httpOfflineTimeoutMs?: number;  // Default: max(pollIntervalMs*3, longPollMs+pollIntervalMs*2), 0 disables
  offlineSessionTtlMs?: number;   // Auto-eviction TTL for offline sessions in ms (default: 0, never auto-remove)
  maxSessions?: number;           // Max tracked sessions (default: 0, unlimited; evicts oldest offline session first when full)
  logger?: OpsletLogger;          // Optional diagnostic logger hook
})
```

- Either `secretProvider` or a non-empty `token` must be provided (the constructor throws `OpsletError(ErrorCode.BAD_REQUEST)` if neither is configured). When `secretProvider` is supplied, the shared secret is resolved per `nodeId` (returning `null`/`undefined`/empty string rejects the node); otherwise the static `token` is used. HTTP endpoints perform bidirectional `OPSLET-HMAC-SHA256` verification and bounded-nonce replay protection; WS and MQTT perform the 2-step binary handshake and outer secure record layer.
- Node management methods:
  - `onNodeOnline(cb): () => void` / `offNodeOnline(cb)` and `onNodeOffline(cb): () => void` / `offNodeOffline(cb)` (registration methods return an unsubscribe function)
  - `listNodes(): NodeHandle[]` (returns all known sessions; check `node.online` for liveness)
  - `getNode(nodeId: string): NodeHandle` (throws `OpsletError(ErrorCode.NOT_FOUND)` if missing)
  - `removeNode(nodeId: string): Promise<boolean>` (removes the node session and aborts in-flight operations)
  - `checkHttpTimeouts(): Promise<string[]>` / `pruneOfflineSessions(): string[]` (manually triggers reverse HTTP timeout checks and offline session eviction)
  - `waitForNode(nodeId?: string, timeoutMs = 10000): Promise<NodeHandle>` (throws `OpsletError(ErrorCode.TIMEOUT)` on timeout; waiters receive `OpsletError(ErrorCode.INTERNAL_ERROR)` if `hub.close()` is called)
  - `close(): Promise<void>` (also implements `[Symbol.asyncDispose]()` for `await using`)

> **Offline detection notes**: Reverse WS marks a node offline immediately on socket close. For MQTT, receiving an unsigned `online === false` triggers a rate-limited signed `sys.ping` probe before declaring offline; broker disconnection marks nodes offline immediately. Reverse HTTP supports automatic timeout-based offline detection via `httpOfflineTimeoutMs`.

### 5.2 `NodeHandle` Interface

Readonly properties: `nodeId`, `transportType` (`"http" | "ws" | "mqtt"`), `online`, `lastSeenMs`, `metadata` (shallow copy).

Methods mirror `DirectClient`: `rpc`, `info`, `ping`, `reload`, `confirmReload`, `restart`, `execLog`, `exec`, `spawn`, `putFile`, `getFile` (`exec` always uses streaming execution; over reverse HTTP, `putFile` stages the file as a `StagedFile` for the agent to pull, with a per-node pending outbound queue limit of `256` items).

---

## 6. Node HTTP/WS Adapter: `attachToServer`

Attaches `ConsoleHub` to any existing `http.Server` instance, coexisting cleanly with native `http.createServer`, Express, Fastify, or Koa.

```ts
import http from "node:http";
import { ConsoleHub, attachToServer } from "@opslet/sdk";

const hub = new ConsoleHub({ token: "secret", longPollMs: 10_000 });
const server = http.createServer((req, res) => {
  res.writeHead(200).end("business route");
});

// Can be called before or after the host registers request/upgrade listeners
const attached = attachToServer(server, hub, {
  prefix: "/v1/agent",                    // Default: "/v1/agent"
  maxCtrlBodyBytes: 2 * 1024 * 1024,      // Default: 2 MiB
  maxFramesBodyBytes: 8 * 1024 * 1024,    // Default: 8 MiB
  maxWsMessageBytes: 2 * 1024 * 1024,     // Default: 2 MiB
});

server.listen(8443);

// Detach and clean up
// await attached.detach();
// await hub.close();
```

- **Route interception**: Intercepts only `{prefix}/poll`, `{prefix}/reply`, `{prefix}/frames`, `{prefix}/file/{xfer_id}` (HTTP), and `{prefix}/ws` (WebSocket `upgrade`); all other paths pass through to the original server listeners.
- **WS auth & close codes**: If the binary `AUTH_INIT`/`AUTH_RESP` handshake and first valid signed data record do not complete within 5s after upgrade (or a non-binary frame / invalid record / verification failure occurs during handshake), the socket closes with `4401`. After session establishment, non-binary frames still close with `4401`, while invalid/unverified/replayed secure records and invalid renegotiation `AUTH_INIT` packets are silently dropped. Node identity conflicts (`ErrorCode.FORBIDDEN`) close with `4403`; other protocol errors close with `1002`.
- **`attached.detach()`**: Removes attached listeners, restores original `request`/`upgrade` listeners, and closes the internal `WebSocketServer` (also implements `[Symbol.asyncDispose]()`).
- **Host listener lifecycle**: While attached, existing host `request`/`upgrade` listeners are managed by the adapter's internal dispatcher. Calling `httpServer.off("request", fn)` (or `off("upgrade", fn)`) directly during attachment will not remove already-captured listeners; calling `attached.detach()` automatically restores the original listeners.

---

## 7. MQTT Bridge: `MqttBridge`

Requires the optional dependency `mqtt` (`>= 5.0.0`), dynamically imported on `start()`.

```ts
import { ConsoleHub, MqttBridge } from "@opslet/sdk";

const hub = new ConsoleHub({ token: "secret" });
const bridge = new MqttBridge(hub, "mqtt://127.0.0.1:1883", {
  prefix: "opslet",         // Default: "opslet"; 1..127 visible ASCII, no leading/trailing /, //, +, #
  controllerId: "c-ops-01", // Optional; defaults to "c-" + 24 lowercase hex chars; must match ^[A-Za-z0-9._-]{1,64}$
  username: "ops",
  password: "secret",
  clientId: "hub-01",       // Default: "opslet-hub-<8 random hex chars>"
  qos: 1,                   // 0 or 1, default: 1
  keepalive: 30,            // Seconds, default: 30
  tls: {                    // Optional: custom CA / mTLS options (for mqtts:// or wss://; rejectUnauthorized: false takes precedence over and ignores ca)
    // ca, cert, key, passphrase, rejectUnauthorized, servername
  },
  logger,                   // Optional diagnostic logger hook (defaults to hub.logger)
});

await bridge.start(10_000); // connectTimeoutMs defaults to 10000
const node = await hub.waitForNode(undefined, 30_000);
const res = await node.exec("uptime");
console.log(node.nodeId, res.stdout);

await bridge.stop(); // Also implements [Symbol.asyncDispose]()
await hub.close();
```

- Readonly property `bridge.controllerId` (also configurable via options) is useful for logging and troubleshooting. Multiple `MqttBridge` instances sharing the same broker + `prefix` must use distinct `controllerId` values so they can operate on the same node concurrently without stream crosstalk.
- Internally invokes `mqtt.connect(brokerUrl, { clean: true, protocolVersion: 4, ... })`, supporting any scheme natively supported by `mqtt.js` (`mqtt://`, `mqtts://`, `ws://`, `wss://`, etc.).
- Subscribes to `{prefix}/+/status`, `{prefix}/+/c/{controllerId}/ctrl/up`, and `{prefix}/+/c/{controllerId}/stream/up` (`QoS 1`, strictly verifying `SUBACK` contains no `0x80` rejection codes); publishes downlink traffic to `{prefix}/{node_id}/c/{controllerId}/{ctrl,stream}/down`.
- Handshake is controller-initiated: `AUTH_INIT` (payload carries target `node_id`, retried every `1.5s`, total timeout `5s`) -> `AUTH_RESP` -> initial internal `sys.info` (`seq=1`) to promote the session and sync metadata. `channel_id = mqtt:{prefix}/{node_id}/c/{controllerId}`, with AAD bound to the exact topic.
- When receiving a rate-limited `AUTH_RESET` from an agent, verifies it via `SecSession.verifyReset`, calls `ConsoleHub.resetMqttNodeSession(nodeId)` to fail pending calls on the stale session quickly (without emitting an offline event), and automatically re-handshakes to recover.
- `status` is treated purely as a non-authoritative hint: `online:true` triggers a rate-limited (`>=3s`) signed `sys.ping` probe on existing active sessions without resetting them; `online:false` also probes first (`5s` timeout) and marks the node offline only if the probe fails.
- Dispatches inbound control and data frames serially via an internal Promise chain to preserve per-node message ordering and offline-event consistency; session activation runs as an independent background task and does not block the per-node dispatch queue.

---

## 8. File Transfer & Error Handling

- **`FileSource`**: Accepts a local file path (`string`), `Uint8Array` / `Buffer`, Node `Readable` stream, or `AsyncIterable<Uint8Array | Buffer | string>`.
- **`FileTarget`**: Accepts a local file path (`string`) or Node `Writable` stream. Path targets write to an exclusive temporary file in the same directory (mode `0o600`), verify per-segment SHA-256 and total size, and perform an atomic write via rename; temporary files are automatically removed on failure. `FileTransferResult` returns `size`, `xferId`, and `resumeId`; `sha256` defaults to `undefined` (transfers verify SHA-256 independently per logical segment) and is retained only for field compatibility.
- **Error classes**:
  - `OpsletError`: Exposes `.code` (`number`), `.msg` (`string`), `.op` (`string | undefined`), `.name` (always `"OpsletError"`), and `.errorName` (symbolic name for `ErrorCode`, such as `"TIMEOUT"`).
  - `ProtocolError extends OpsletError`: `.name` is always `"ProtocolError"`, default error code `ErrorCode.BAD_REQUEST` (`4000`).

For error code definitions and protocol specifications, see `docs/reference/api.md` and `docs/reference/protocol.md` in the main `opslet` repository.
