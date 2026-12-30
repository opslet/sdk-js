# Node.js SDK（`@opslet/sdk`）使用文档

[English](nodejs.md) | 简体中文

`@opslet/sdk` 是基于 TypeScript 与原生 ESM 的 Node.js 控制端及中央控制台 SDK，独立仓库位于 `https://github.com/opslet/sdk-js`。

---

## 1. 环境要求与安装

- **Node.js 版本**：`>= 20.4.0`
- **模块格式**：纯 ESM（`"type": "module"`，无 CJS 入口）
- **必选依赖**：`ws`（`^8.18.0`）；HTTP 客户端统一使用 Node.js 内置 `node:http` / `node:https`（零额外 HTTP 依赖，原生支持自定义 TLS/mTLS）
- **可选依赖**：`mqtt`（`>= 5.0.0`，`peerDependencies` 标记为可选，仅使用 `MqttBridge` 时需要）

从 npm 安装：

```bash
npm install @opslet/sdk
# 可选：仅使用 MqttBridge 时需要
npm install mqtt
```

本地构建与测试：

```bash
npm install
npm run build   # 编译 TypeScript 至 dist/
npm test        # 默认跑单元/安全测试；未设置 OPSLET_BIN 时自动跳过 C 端 E2E 测试

# 运行完整 E2E 测试（指向 opslet 二进制文件，可选加 OPSLET_E2E_REQUIRE=1 强制校验）
OPSLET_BIN=/path/to/opslet OPSLET_E2E_REQUIRE=1 npm test
```

---

## 2. 公开导出与入口

`package.json` 定义了两个子路径导出：

- **`@opslet/sdk`**：
  - 客户端与任务：`DirectClient`、`RemoteTask` 及相关类型（`DirectClientOptions`、`TlsOptions`、`OpsletLogger`、`ExecOptions`、`ExecLogOptions`、`ExecResult`、`OutputChunk`、`PutFileOptions`、`GetFileOptions`、`ByteRangeOption` 等）
  - 反向控制台与桥接：`ConsoleHub`、`NodeHandle`、`MqttBridge`、`attachToServer` 及相关类型
  - 文件传输工具：`hashFileStreaming`、`AtomicFileWriter`、`SlidingWindowSender`、`StreamFileReceiver` 及 `FileSource`/`FileTarget`/`FileTransferResult`/`ProgressCallback`
  - 协议与错误：`protocol` 命名空间，以及顶层导出的常量、`StreamKind`、`ErrorCode`、`errorName`、`OpsletError`、`ProtocolError`、帧/信封编解码函数与 `FrameDecoder`
- **`@opslet/sdk/adapters/nodeHttp`**：单独导出 `attachToServer`、相关类型及默认体积上限常量（`DEFAULT_MAX_CTRL_BODY_BYTES`、`DEFAULT_MAX_FRAMES_BODY_BYTES`、`DEFAULT_MAX_WS_MESSAGE_BYTES`）。

仓库内置最小可运行示例位于 `examples/direct-client.mjs` 与 `examples/console-hub.mjs`。

---

## 3. 正向直连客户端：`DirectClient`

用于主动连接启用正向监听（`--listen http(s)://` 或 `ws(s)://`）的 `opslet` 受控端。

### 3.1 构造与传输策略

```ts
new DirectClient(
  url: string,
  token: string,
  options?: {
    transport?: "auto" | "http" | "ws"; // 默认 "auto"
    timeoutMs?: number;                 // 默认 30000
    tls?: TlsOptions;                   // 自定义 CA / mTLS (ca, cert, key, passphrase, rejectUnauthorized, servername)
    logger?: OpsletLogger;              // 可选诊断日志钩子
    wsPingIntervalMs?: number;          // 可选 WS ping 保活间隔（毫秒，默认 20000，即 20s PING / 20s PONG 超时；传 <= 0 关闭）
    onDisconnect?: (reason: string) => void; // WS 意外断开回调
    encrypt?: boolean;                  // 启用可选载荷加密（默认 false；直接基于内置 node:crypto，零新增依赖）
  },
)
```

- **`url`**：支持 `http://`、`https://`、`ws://`、`wss://`。
- **`token`**：节点共享密钥（SK，必填）；HTTP 自动执行 `OPSLET-HMAC-SHA256` 双向签名与时钟偏差自愈，WS 自动执行二进制 2 步握手与外层安全记录层封装。
- **`tls`**：可选 `TlsOptions`（`ca`、`cert`、`key`、`passphrase`、`rejectUnauthorized`、`servername`），作用于 `https://` 与 `wss://` 连接；`cert` 与 `key` 须成对提供。`rejectUnauthorized: false` 优先级高于 `ca`：同时提供时会跳过服务端证书校验并忽略 `ca`。
- 支持标准异步资源释放 `[Symbol.asyncDispose]()`（可配合 `await using client = new DirectClient(...)` 自动调用 `close()`）。
- **`transport`**：
  - `"auto"`（默认）：`ws://`/`wss://` 地址仅使用 WebSocket；`http://`/`https://` 地址优先尝试 `<ws_base>/v1/ws`（升级超时 `min(timeoutMs, 10000)`ms、二进制鉴权握手超时 `min(timeoutMs, 5000)`ms），升级后二进制握手发生鉴权失败（`4401`、`AUTH_RESP` 验签失败、非二进制帧或加密模式不匹配）时直接抛出 `OpsletError(ErrorCode.UNAUTHORIZED)`，其余建连、升级或握手传输失败（含握手超时、非 `4401` 关闭、socket I/O 错误以及对纯 HTTP 受控端升级返回 `401`）自动降级至 HTTP。
  - `"ws"` / `"http"`：强制使用指定模式。
- 只读属性 `activeTransport` 返回当前激活的 `"ws" | "http" | undefined`。

### 3.2 快速示例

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

  // 一次性命令执行
  const res = await client.exec("uname -a");
  console.log("exit:", res.exitCode, "stdout:", res.stdout);

  // 流式执行
  const task = await client.spawn({
    cmd: "sh -c 'for i in 1 2 3; do echo $i; sleep 0.2; done'",
    timeoutMs: 15_000,
  });
  for await (const chunk of task.output()) {
    process.stdout.write(`[${chunk.stream}] ${chunk.text}`);
  }
  const done = await task.wait();
  console.log("done:", done.exitCode, done.reason);

  // 文件上传与下载
  const up = await client.putFile("./local.bin", "/tmp/remote.bin", { mode: 0o644 });
  console.log("uploaded:", up.size, up.resumeId);
  const down = await client.getFile("/tmp/remote.bin", "./downloaded.bin");
  console.log("downloaded:", down.size);
} finally {
  await client.close();
}
```

### 3.3 核心方法签名

| 方法 | 说明 |
| :--- | :--- |
| `connect(): Promise<void>` | 建立连接并协商传输模式 |
| `close(): Promise<void>` | 关闭连接并清理进行中的请求/流 |
| `info(): Promise<Record<string, unknown>>` | 调用 `sys.info` |
| `ping(): Promise<Record<string, unknown>>` | 调用 `sys.ping` |
| `reload(options?: ReloadOptions): Promise<ReloadResult>` | 调用 `sys.reload`（`{ force?, confirmTimeoutSec?, timeoutMs? }`；默认 `force=false`、`confirmTimeoutSec=60`，范围 `0..3600`，`0` 关闭自动回滚）；`NodeHandle` 同名支持 |
| `confirmReload(options?: { timeoutMs? }): Promise<ConfirmReloadResult>` | 调用 `sys.reload.confirm` 显式确认待确认重载并取消回滚；`NodeHandle` 同名支持 |
| `restart(options?: RestartOptions): Promise<RestartResult>` | 调用 `sys.restart`（`{ force?, timeoutMs? }`；默认 `force=false`）在预检通过后远程重启受控端进程；`NodeHandle` 同名支持 |
| `rpc(op, data?, opts?): Promise<Record<string, unknown>>` | 发送通用控制面 RPC，`opts` 支持 `{ timeoutMs?, onReply? }` |
| `execLog(taskId, options?): Promise<Record<string, unknown>>` | 拉取任务合并日志缓冲（`options` 支持 `{ offset?, limit? }`；HTTP 走 `GET /v1/tasks/{taskId}/log`，WS 走 `exec.log` RPC） |
| `exec(cmdOrOpts: string \| ExecOptions): Promise<ExecResult>` | 执行命令或脚本。HTTP 模式且未传回调时使用同步 `exec.run`（`stream: false`）；其余情况走 `spawn` + `wait` |
| `spawn(cmdOrOpts: string \| ExecOptions): Promise<RemoteTask>` | 启动流式任务（`stream: true`）。HTTP 模式轮询 `GET /v1/tasks/{task_id}/log` |
| `putFile(localSrc, remotePath, options?): Promise<FileTransferResult>` | 上传文件。HTTP 使用 `node:http`/`node:https` 分段流式写入并支持背压与续传，默认空闲超时 `max(timeoutMs, 30000)`ms；WS 使用滑动窗口帧，默认 ACK 超时 `max(timeoutMs, 30000)`ms |
| `getFile(remotePath, localDst, options?): Promise<FileTransferResult>` | 下载文件并校验长度与段 SHA-256。HTTP 使用 `node:http`/`node:https` 流式读取，支持 `options.range`（`"bytes=0-1023"` 或 `{ start?, end? }`，要求 `206`，WS 模式传 `range` 抛 `NOT_SUPPORTED`）；WS 使用 `FILE_CHUNK`/`FILE_ACK` |

`ExecOptions`、`PutFileOptions` 与 `GetFileOptions` 统一采用 `camelCase` 字段命名；其中 `ExecOptions` 支持 `captureOutput?: boolean`（默认 `true`）与 `maxOutputBytes?: number` 控制 `ExecResult` 内存缓存上限（关闭捕获或限制上限时，建议通过 `onStdout`/`onStderr` 回调实时消费输出，避免在进入 `task.output()` 前丢失已到达的早期输出）。

---

## 4. 流式任务句柄：`RemoteTask`

包含只读属性 `taskId: string`、`streamId: number`，核心方法如下：

- `output(): AsyncGenerator<OutputChunk, void, void>`：异步生成 `OutputChunk`（`{ stream: "stdout" | "stderr", data: Buffer, readonly text: string }`）。
- `writeStdin(data?: string | Uint8Array, eof = false): Promise<void>`：写入标准输入。字符串或合法 UTF-8 字节走 `exec.stdin` RPC；非 UTF-8 字节回退到二进制 `StreamKind.STDIN` 帧（纯 HTTP 模式不支持非 UTF-8 帧，抛出 `OpsletError(ErrorCode.BAD_REQUEST)`）。
- `kill(): Promise<Record<string, unknown>>`：调用 `exec.kill` 强杀进程树。
- `status(): Promise<Record<string, unknown>>`：调用 `exec.status` 查询状态。
- `log(options?: ExecLogOptions): Promise<Record<string, unknown>>`：调用 `exec.log` 拉取合并日志窗口（`{ offset?, limit? }`）。
- `wait(timeoutMs?: number): Promise<ExecResult>`：等待任务完成并返回 `{ taskId, exitCode, reason, stdout, stderr, truncated, durationMs? }`。

---

## 5. 反向控制台中心：`ConsoleHub` 与 `NodeHandle`

### 5.1 构造与鉴权

```ts
new ConsoleHub({
  token?: string;
  secretProvider?: (nodeId: string) => string | null | undefined | Promise<string | null | undefined>;
  encrypt?: boolean;              // 未提供 encryptProvider 时的默认载荷加密开关（默认 false）
  encryptProvider?: (nodeId: string) => boolean | Promise<boolean>; // 按节点动态解析加密开关（fail-closed）
  pollIntervalMs?: number;        // 默认 5000，最小 100
  longPollMs?: number;            // 默认 0，范围 0..25000
  rpcTimeoutMs?: number;          // 默认 30000
  xferTimeoutMs?: number;         // 默认 30000
  httpOfflineTimeoutMs?: number;  // 默认 max(pollIntervalMs*3, longPollMs+pollIntervalMs*2)，0 关闭
  offlineSessionTtlMs?: number;   // 离线会话自动清理 TTL（毫秒，默认 0 不自动移除）
  maxSessions?: number;           // 最大跟踪会话数上限（默认 0 不限制；满时优先淘汰最旧离线会话）
  logger?: OpsletLogger;          // 可选诊断日志钩子
})
```

- 必须提供 `secretProvider` 或非空 `token`（均未配置时构造函数直接抛出 `OpsletError(ErrorCode.BAD_REQUEST)`）。提供 `secretProvider` 时按 `nodeId` 解析节点共享密钥（返回 `null`/`undefined`/空串表示拒绝）；否则使用静态 `token`。HTTP 端点执行 `OPSLET-HMAC-SHA256` 双向验签与有界 Nonce 防重放；WS 与 MQTT 执行二进制 2 步握手与外层安全记录层。
- 节点管理方法：
  - `onNodeOnline(cb): () => void` / `offNodeOnline(cb)` 与 `onNodeOffline(cb): () => void` / `offNodeOffline(cb)`（注册方法均返回取消订阅函数）
  - `listNodes(): NodeHandle[]`（返回所有已知会话，需结合 `node.online` 判断在线状态）
  - `getNode(nodeId: string): NodeHandle`（不存在抛 `OpsletError(ErrorCode.NOT_FOUND)`）
  - `removeNode(nodeId: string): Promise<boolean>`（移除节点会话并中止其进行中操作）
  - `checkHttpTimeouts(): Promise<string[]>` / `pruneOfflineSessions(): string[]`（手动触发反向 HTTP 超时判定与离线会话淘汰）
  - `waitForNode(nodeId?: string, timeoutMs = 10000): Promise<NodeHandle>`（超时抛 `OpsletError(ErrorCode.TIMEOUT)`；调用 `hub.close()` 时等待者抛 `OpsletError(ErrorCode.INTERNAL_ERROR)`）
  - `close(): Promise<void>`（同时实现 `[Symbol.asyncDispose]()`，支持 `await using`）

> **离线判定说明**：反向 WS 在连接关闭时立即离线；MQTT 收到未签名 `online === false` 会先触发限频签名 `sys.ping` 探活确认，Broker 断线立即离线；反向 HTTP 支持按 `httpOfflineTimeoutMs` 自动超时离线检测。

### 5.2 `NodeHandle` 接口

只读属性：`nodeId`、`transportType`（`"http" | "ws" | "mqtt"`）、`online`、`lastSeenMs`、`metadata`（浅拷贝）。

方法与 `DirectClient` 对称：`rpc`、`info`、`ping`、`reload`、`confirmReload`、`restart`、`execLog`、`exec`、`spawn`、`putFile`、`getFile`（`exec` 统一走流式执行；反向 HTTP 下 `putFile` 将文件暂存为 `StagedFile` 供受控端拉取，单节点待下发队列上限 `256` 条）。

---

## 6. Node HTTP/WS 适配器：`attachToServer`

将 `ConsoleHub` 挂载到任意已有 `http.Server` 实例上，可与原生 `http.createServer`、Express、Fastify、Koa 共存。

```ts
import http from "node:http";
import { ConsoleHub, attachToServer } from "@opslet/sdk";

const hub = new ConsoleHub({ token: "secret", longPollMs: 10_000 });
const server = http.createServer((req, res) => {
  res.writeHead(200).end("business route");
});

// 可在宿主注册 request/upgrade 监听器之前或之后调用
const attached = attachToServer(server, hub, {
  prefix: "/v1/agent",                    // 默认 "/v1/agent"
  maxCtrlBodyBytes: 2 * 1024 * 1024,      // 默认 2 MiB
  maxFramesBodyBytes: 8 * 1024 * 1024,    // 默认 8 MiB
  maxWsMessageBytes: 2 * 1024 * 1024,     // 默认 2 MiB
});

server.listen(8443);

// 卸载与清理
// await attached.detach();
// await hub.close();
```

- **路由拦截**：仅拦截 `{prefix}/poll`、`{prefix}/reply`、`{prefix}/frames`、`{prefix}/file/{xfer_id}`（HTTP）以及 `{prefix}/ws`（WebSocket `upgrade`），其余路径透传给原服务器监听器。
- **WS 鉴权与关闭码**：升级后 5s 内未完成二进制 `AUTH_INIT`/`AUTH_RESP` 握手并收到首条合法验签数据记录（或握手阶段收到非二进制帧/非法记录/验签失败）以 `4401` 关闭；会话建立后收到非二进制帧仍以 `4401` 关闭，非法或验签/重放失败的安全记录及无效重协商 `AUTH_INIT` 会静默丢弃；节点身份冲突（`ErrorCode.FORBIDDEN`）以 `4403` 关闭，其他协议错误以 `1002` 关闭。
- **`attached.detach()`**：移除挂载的监听器、恢复原有 `request`/`upgrade` 监听器并关闭内部 `WebSocketServer`（同时实现 `[Symbol.asyncDispose]()`）。
- **宿主监听器生命周期**：挂载期间，宿主已有的 `request`/`upgrade` 监听器由适配器内部分发器托管，期间直接调用 `httpServer.off("request", fn)`（或 `off("upgrade", fn)`）不会移除已被接管的监听器；调用 `attached.detach()` 后原有监听器会自动还原。

---

## 7. MQTT 桥接器：`MqttBridge`

需要安装可选依赖 `mqtt`（`>= 5.0.0`），`start()` 时按需动态导入。

```ts
import { ConsoleHub, MqttBridge } from "@opslet/sdk";

const hub = new ConsoleHub({ token: "secret" });
const bridge = new MqttBridge(hub, "mqtt://127.0.0.1:1883", {
  prefix: "opslet",       // 默认 "opslet"；1..127 可见 ASCII，禁止首尾 /、//、+、#
  controllerId: "c-ops-01", // 可选，默认自动生成 "c-" + 24位小写hex；校验 ^[A-Za-z0-9._-]{1,64}$
  username: "ops",
  password: "secret",
  clientId: "hub-01",     // 默认 "opslet-hub-<8位随机hex>"
  qos: 1,                 // 0 或 1，默认 1
  keepalive: 30,          // 秒，默认 30
  tls: {                  // 可选：自定义 CA / mTLS 配置（用于 mqtts:// 或 wss://；rejectUnauthorized: false 优先级高于 ca，同时提供时忽略 ca）
    // ca, cert, key, passphrase, rejectUnauthorized, servername
  },
  logger,                 // 可选诊断日志钩子（默认复用 hub.logger）
});

await bridge.start(10_000); // connectTimeoutMs 默认 10000
const node = await hub.waitForNode(undefined, 30_000);
const res = await node.exec("uptime");
console.log(node.nodeId, res.stdout);

await bridge.stop(); // 同时实现 [Symbol.asyncDispose]()
await hub.close();
```

- 只读属性 `bridge.controllerId`（也可通过选项显式指定）用于日志与排障。同一 Broker + `prefix` 下同时运行的多个 `MqttBridge` 实例须使用不同的 `controllerId`，即可并发操作同一节点且互不串流。
- 底层调用 `mqtt.connect(brokerUrl, { clean: true, protocolVersion: 4, ... })`，支持 `mqtt.js` 原生支持的协议（`mqtt://`、`mqtts://`、`ws://`、`wss://` 等）。
- 订阅 `{prefix}/+/status`、`{prefix}/+/c/{controllerId}/ctrl/up`、`{prefix}/+/c/{controllerId}/stream/up`（`QoS 1`，严格校验 `SUBACK` 无 `0x80` 拒绝码）；下行发布到 `{prefix}/{node_id}/c/{controllerId}/{ctrl,stream}/down`。
- 握手由控制端主动发起：`AUTH_INIT`（载荷携带目标 `node_id`，每 `1.5s` 重试、总超时 `5s`）→ `AUTH_RESP` → 首条内部 `sys.info`（`seq=1`）完成会话转正并同步元数据；`channel_id = mqtt:{prefix}/{node_id}/c/{controllerId}`，AAD 精确绑定完整 Topic。
- 收到受控端限速下发的 `AUTH_RESET` 时，通过 `SecSession.verifyReset` 验签后调用 `ConsoleHub.resetMqttNodeSession(nodeId)` 快速失败旧会话挂起调用（不触发离线事件）并自动重握手恢复。
- `status` 仅作非权威触发信号：`online:true` 对已有活跃会话触发限速（`>=3s`）签名 `sys.ping` 探活而不重置会话；`online:false` 同样先探活（`5s` 超时），仅探活失败才置离线。
- 通过内部 Promise 链串行派发入站控制与数据帧，保证同一节点消息顺序与离线事件一致性；激活流程作为独立后台任务运行，不在节点派发队列内等待。

---

## 8. 文件传输与错误处理

- **`FileSource`**：支持本地文件路径（`string`）、`Uint8Array` / `Buffer`、Node `Readable` 流或 `AsyncIterable<Uint8Array | Buffer | string>`。
- **`FileTarget`**：支持本地文件路径（`string`）或 Node `Writable` 流。路径目标写入同目录独占临时文件（权限 `0o600`），校验各段 SHA-256 与长度通过后原子重命名，失败自动删除临时文件。`FileTransferResult` 返回 `size`、`xferId`、`resumeId`；`sha256` 默认为 `undefined`（当前传输按逻辑段独立校验 SHA-256），仅作字段兼容保留。
- **错误类**：
  - `OpsletError`：属性包括 `.code`（`number`）、`.msg`（`string`）、`.op`（`string | undefined`）、`.name`（固定 `"OpsletError"`）与 `.errorName`（`ErrorCode` 对应符号名，如 `"TIMEOUT"`）。
  - `ProtocolError extends OpsletError`：`.name` 固定为 `"ProtocolError"`，默认错误码 `ErrorCode.BAD_REQUEST`（`4000`）。

错误码定义与协议规范详见主仓 `opslet` 的 `docs/reference/api.zh-CN.md` 与 `docs/reference/protocol.zh-CN.md`。
