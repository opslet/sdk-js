// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

export * as protocol from "./protocol.js";
export {
  PROTO_VER,
  FRAME_MAGIC,
  FRAME_HDR_SIZE,
  MAX_FRAME_PAYLOAD,
  FLAG_EOF,
  FLAG_ACK,
  FLAG_ERR,
  FLAG_MASK,
  StreamKind,
  ErrorCode,
  errorName,
  OpsletError,
  ProtocolError,
  isValidId,
  isValidOp,
  isBinaryFrame,
  isJsonEnvelope,
  newMsgId,
  encodeFrameHeader,
  encodeFrame,
  decodeFrameOne,
  FrameDecoder,
  validateEnvelope,
  parseEnvelope,
  serializeEnvelope,
  makeReqEnvelope,
  makeRespOkEnvelope,
  makeRespErrEnvelope,
  makeEventEnvelope,
  type Frame,
  type Envelope,
  type EnvelopeError,
  type EnvelopeType,
} from "./protocol.js";

export {
  hashFileStreaming,
  AtomicFileWriter,
  SlidingWindowSender,
  StreamFileReceiver,
  type FileSource,
  type FileTarget,
  type FileTransferResult,
  type ProgressCallback,
} from "./xfer.js";

export {
  DirectClient,
  RemoteTask,
  type ByteRangeOption,
  type ConfirmReloadResult,
  type DirectClientOptions,
  type DirectTransportMode,
  type ExecLogOptions,
  type ExecOptions,
  type ExecResult,
  type OutputCallback,
  type OutputChunk,
  type PutFileOptions,
  type GetFileOptions,
  type ReloadOptions,
  type ReloadResult,
  type RestartMode,
  type RestartOptions,
  type RestartResult,
} from "./client.js";
export { type TlsOptions } from "./tls.js";
export { type OpsletLogger } from "./logger.js";

export {
  ConsoleHub,
  NodeHandle,
  type SecretProvider,
  type EncryptProvider,
  type ConsoleHubOptions,
  type NodeEventCallback,
  type StagedFile,
  type TransportType,
} from "./console.js";

export * as sec from "./sec.js";

export { MqttBridge, type MqttBridgeOptions } from "./mqttBridge.js";
export {
  attachToServer,
  type AttachOptions,
  type AttachedConsoleServer,
} from "./adapters/nodeHttp.js";
