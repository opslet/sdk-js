<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">@opslet/sdk</h1>

<p align="center"><a href="README.md">English</a> | 简体中文</p>

`opslet` 官方 Node.js TypeScript 客户端与中央控制台 SDK（纯 ESM），统一封装线协议编解码、正向直连客户端（`DirectClient`）、反向控制台（`ConsoleHub`）、`node:http` 服务端适配器与 MQTT 桥接器。

## 核心特性

- **支持三种接入方式**：
  - `DirectClient`：主动连接正向监听（`--listen http(s)://` / `ws(s)://`）的受控端（默认 `auto` 优先 WebSocket，非鉴权错误自动降级 HTTP）。
  - `ConsoleHub` + `attachToServer`：承接 `--console http(s)://` / `ws(s)://` 反向回连节点，可挂载至原生 `http.Server`、Express、Fastify 或 Koa。
  - `ConsoleHub` + `MqttBridge`：通过 MQTT Broker 管控接入 `--mqtt` 的受控端；支持多实例并发挂载同一 Broker，每实例以独立 `controllerId`（`c/<ctrl_id>` Topic 隔离）运行。
- **统一的控制面与文件传输 API**：正向、反向与 MQTT 链路均提供一致的 `info` / `ping` / `rpc` / `exec` / `spawn` / `execLog` / `putFile` / `getFile` 接口。
- **内建安全与可靠传输**：自动处理 HTTP 双向 `OPSLET-HMAC-SHA256` 签名与时钟校准、WS / MQTT 二进制握手与安全记录层，支持自定义 TLS / mTLS、流式 SHA-256 校验与原子落盘。
- **现代运行时体验**：基于内置 `node:http` / `node:https`（零额外 HTTP 依赖），提供完整 TypeScript 类型定义与 `Symbol.asyncDispose`（`await using`）支持。

## 环境要求

- **opslet 协议**：线协议 v1（`PROTO_VER = 1`，基础明文能力兼容 `opslet >= 0.1.0`，可选端到端载荷加密需要 `opslet >= 0.4.0`，`reload`、`confirmReload` 与 `restart` 需要 `opslet >= 0.5.0`）
- **Node.js**：`>= 20.4.0`（纯 ESM，不支持 CommonJS `require`）
- **必选依赖**：`ws`（`^8.18.0`）
- **可选依赖**：`mqtt`（`>= 5.0.0`，可选 `peerDependencies`，仅使用 `MqttBridge` 时需要）

## 安装

```bash
npm install @opslet/sdk
```

如需启用 MQTT 桥接能力，同时安装 `mqtt`：

```bash
npm install mqtt
```

从本地仓库源码开发与构建：

```bash
npm install
npm run build   # 编译 TypeScript 至 dist/
```

## 快速上手

### 正向直连（`DirectClient`）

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

### 反向控制台（`ConsoleHub` + `attachToServer`）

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

### MQTT 接入（`ConsoleHub` + `MqttBridge`）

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

仓库自带可运行最小示例（构建后执行）：

```bash
OPSLET_URL=http://127.0.0.1:8380 OPSLET_TOKEN=secret node examples/direct-client.mjs
OPSLET_TOKEN=secret node examples/console-hub.mjs
```

## 运行测试

```bash
# 运行单元与弹性测试（零外部基础设施依赖）
npm test
```

对接真实 `opslet`、Nginx 与 Mosquitto 容器的端到端互通测试位于 [`docker-integration`](https://github.com/opslet/docker-integration) 仓库（`tests/test_sdk_js_interop.py`）。

## 目录结构

```text
.
├── src/
│   ├── index.ts              # 主入口导出
│   ├── client.ts             # DirectClient
│   ├── remoteTask.ts         # RemoteTask 与执行/传输选项类型
│   ├── httpTransport.ts      # 正向 HTTP 签名、分段上传与 Range 下载
│   ├── console.ts            # ConsoleHub 与 NodeHandle
│   ├── adapters/nodeHttp.ts  # node:http / WebSocket 服务端适配器
│   ├── mqttBridge.ts         # MQTT 桥接器
│   ├── protocol.ts / sec.ts  # 线协议编解码与安全层
│   └── mux.ts / xfer.ts / tls.ts / logger.ts
├── examples/                 # 最小可运行示例脚本
├── test/                     # 协议、安全与弹性单元测试
├── docs/                     # 详细使用文档
├── package.json
├── LICENSE
├── NOTICE
└── SECURITY.md
```

## 详细文档

完整 API 签名、流式任务交互、MQTT 桥接、TLS / mTLS 与错误处理说明见 [docs/nodejs.zh-CN.md](docs/nodejs.zh-CN.md)。

## 许可证与安全

- Copyright (C) 2026 ZhangTianJie `<ztj1993@gmail.com>`，详见 [NOTICE](NOTICE)。
- 本项目遵循 `Apache-2.0` 开源许可证，详见 [LICENSE](LICENSE)。
- 如发现安全漏洞，请勿通过公开 Issue 披露，请按 [SECURITY.md](SECURITY.md) 指引私密报告。
