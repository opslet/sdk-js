// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import crypto from "node:crypto";
import type http from "node:http";
import type { Duplex } from "node:stream";
import { WebSocketServer, type WebSocket, type RawData } from "ws";

import type { ConsoleHub } from "../console.js";
import { logError, logWarn } from "../logger.js";
import {
  ErrorCode,
  makeRespErrEnvelope,
  OpsletError,
  ProtocolError,
  serializeEnvelope,
} from "../protocol.js";
import {
  buildHttpRespHeaders,
  ChaCha20Stream,
  chacha20Xor,
  ctEqual,
  deriveHttpReqKey,
  deriveHttpRespKey,
  EMPTY_SHA256_HEX,
  genNonceHex,
  HANDSHAKE_TIMEOUT_MS,
  type HttpReqContext,
  HttpVerifyStatus,
  isValidNodeId,
  parseAuthSigEx,
  peekRecord,
  RecType,
  SecSession,
  sha256Hex,
  verifyHttpReq,
  verifyRecordMac,
} from "../sec.js";

export const DEFAULT_MAX_CTRL_BODY_BYTES = 2 * 1024 * 1024;
export const DEFAULT_MAX_FRAMES_BODY_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MAX_WS_MESSAGE_BYTES = 2 * 1024 * 1024;

const WS_MSG_HIGH_WATER = 64;
const WS_MSG_LOW_WATER = 16;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

type RequestListenerFn = (req: http.IncomingMessage, res: http.ServerResponse) => void;
type UpgradeListenerFn = (req: http.IncomingMessage, socket: Duplex, head: Buffer) => void;

type RawListenerFn = ((...args: any[]) => void) & {
  listener?: (...args: any[]) => void;
};

interface WrappedListener<T extends (...args: any[]) => void> {
  fn: T;
  once: boolean;
}

interface AttachedMount {
  detached: boolean;
  tryHandleRequest(req: http.IncomingMessage, res: http.ServerResponse): boolean;
  tryHandleUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): boolean;
}

interface ServerDispatcher {
  readonly mounts: AttachedMount[];
  readonly hostRequestListeners: Array<WrappedListener<RequestListenerFn>>;
  readonly hostUpgradeListeners: Array<WrappedListener<UpgradeListenerFn>>;
  readonly dispatchRequest: RequestListenerFn;
  readonly dispatchUpgrade: UpgradeListenerFn;
  readonly onNewListener: (event: string | symbol, listener: RawListenerFn) => void;
  tearingDown: boolean;
}

const serverDispatchers = new WeakMap<http.Server, ServerDispatcher>();

function captureRawListeners<T extends (...args: any[]) => void>(
  httpServer: http.Server,
  event: "request" | "upgrade",
): Array<WrappedListener<T>> {
  const raw = httpServer.rawListeners(event) as RawListenerFn[];
  return raw.map((entry) => {
    if (typeof entry.listener === "function") {
      return { fn: entry.listener as T, once: true };
    }
    return { fn: entry as T, once: false };
  });
}

function getOrCreateDispatcher(httpServer: http.Server): ServerDispatcher {
  const existing = serverDispatchers.get(httpServer);
  if (existing && !existing.tearingDown) {
    return existing;
  }

  const hostRequestListeners = captureRawListeners<RequestListenerFn>(httpServer, "request");
  httpServer.removeAllListeners("request");

  const hostUpgradeListeners = captureRawListeners<UpgradeListenerFn>(httpServer, "upgrade");
  httpServer.removeAllListeners("upgrade");

  const mounts: AttachedMount[] = [];

  const dispatchRequest: RequestListenerFn = (req, res) => {
    const mountSnapshot = mounts.slice();
    for (let i = mountSnapshot.length - 1; i >= 0; i -= 1) {
      const mount = mountSnapshot[i];
      if (!mount.detached && mount.tryHandleRequest(req, res)) {
        return;
      }
    }

    if (hostRequestListeners.length > 0) {
      const snapshot = hostRequestListeners.slice();
      for (const item of snapshot) {
        if (item.once) {
          const idx = hostRequestListeners.indexOf(item);
          if (idx >= 0) hostRequestListeners.splice(idx, 1);
        }
        item.fn.call(httpServer, req, res);
      }
      return;
    }

    const raw = httpServer.rawListeners("request");
    const hasOtherHostListeners = raw.some((fn) => fn !== dispatchRequest);
    if (
      !hasOtherHostListeners &&
      raw.includes(dispatchRequest) &&
      !res.headersSent &&
      !res.writableEnded &&
      !res.destroyed
    ) {
      sendErr(res, 404, ErrorCode.NOT_FOUND, "not found");
    }
  };

  const dispatchUpgrade: UpgradeListenerFn = (req, socket, head) => {
    const mountSnapshot = mounts.slice();
    for (let i = mountSnapshot.length - 1; i >= 0; i -= 1) {
      const mount = mountSnapshot[i];
      if (!mount.detached && mount.tryHandleUpgrade(req, socket, head)) {
        return;
      }
    }

    if (hostUpgradeListeners.length > 0) {
      const snapshot = hostUpgradeListeners.slice();
      for (const item of snapshot) {
        if (item.once) {
          const idx = hostUpgradeListeners.indexOf(item);
          if (idx >= 0) hostUpgradeListeners.splice(idx, 1);
        }
        item.fn.call(httpServer, req, socket, head);
      }
      return;
    }

    const raw = httpServer.rawListeners("upgrade");
    const hasOtherHostListeners = raw.some((fn) => fn !== dispatchUpgrade);
    if (!hasOtherHostListeners && raw.includes(dispatchUpgrade)) {
      try {
        socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      } catch {
        // ignore write error on closing socket
      }
      socket.destroy();
    }
  };

  const onNewListener = (event: string | symbol, listener: RawListenerFn): void => {
    if (state.tearingDown) return;
    if (event === "request" && listener !== dispatchRequest) {
      queueMicrotask(() => {
        if (state.tearingDown || !httpServer.rawListeners("request").includes(dispatchRequest)) {
          return;
        }
        const raw = httpServer.rawListeners("request") as RawListenerFn[];
        let match: RawListenerFn | undefined;
        for (let i = raw.length - 1; i >= 0; i -= 1) {
          const entry = raw[i];
          if (entry === listener || entry.listener === listener) {
            match = entry;
            break;
          }
        }
        if (!match) return;
        const isOnce = match !== listener && match.listener === listener;
        httpServer.off("request", listener);
        hostRequestListeners.push({
          fn: listener as RequestListenerFn,
          once: isOnce,
        });
      });
    } else if (event === "upgrade" && listener !== dispatchUpgrade) {
      queueMicrotask(() => {
        if (state.tearingDown || !httpServer.rawListeners("upgrade").includes(dispatchUpgrade)) {
          return;
        }
        const raw = httpServer.rawListeners("upgrade") as RawListenerFn[];
        let match: RawListenerFn | undefined;
        for (let i = raw.length - 1; i >= 0; i -= 1) {
          const entry = raw[i];
          if (entry === listener || entry.listener === listener) {
            match = entry;
            break;
          }
        }
        if (!match) return;
        const isOnce = match !== listener && match.listener === listener;
        httpServer.off("upgrade", listener);
        hostUpgradeListeners.push({
          fn: listener as UpgradeListenerFn,
          once: isOnce,
        });
      });
    }
  };

  const state: ServerDispatcher = {
    mounts,
    hostRequestListeners,
    hostUpgradeListeners,
    dispatchRequest,
    dispatchUpgrade,
    onNewListener,
    tearingDown: false,
  };

  httpServer.on("request", dispatchRequest);
  httpServer.on("upgrade", dispatchUpgrade);
  httpServer.on("newListener", onNewListener);
  serverDispatchers.set(httpServer, state);
  return state;
}

function detachMount(
  httpServer: http.Server,
  state: ServerDispatcher,
  mount: AttachedMount,
): void {
  const idx = state.mounts.indexOf(mount);
  if (idx >= 0) {
    state.mounts.splice(idx, 1);
  }
  if (state.mounts.length > 0 || state.tearingDown) {
    return;
  }

  state.tearingDown = true;
  if (serverDispatchers.get(httpServer) === state) {
    serverDispatchers.delete(httpServer);
  }

  httpServer.off("newListener", state.onNewListener);
  httpServer.off("request", state.dispatchRequest);
  httpServer.off("upgrade", state.dispatchUpgrade);

  const remainingReq = captureRawListeners<RequestListenerFn>(httpServer, "request");
  const restoredReq = state.hostRequestListeners.splice(0);
  if (restoredReq.length > 0) {
    httpServer.removeAllListeners("request");
    for (const item of restoredReq) {
      if (item.once) httpServer.once("request", item.fn);
      else httpServer.on("request", item.fn);
    }
    for (const item of remainingReq) {
      if (item.once) httpServer.once("request", item.fn);
      else httpServer.on("request", item.fn);
    }
  }

  const remainingUpg = captureRawListeners<UpgradeListenerFn>(httpServer, "upgrade");
  const restoredUpg = state.hostUpgradeListeners.splice(0);
  if (restoredUpg.length > 0) {
    httpServer.removeAllListeners("upgrade");
    for (const item of restoredUpg) {
      if (item.once) httpServer.once("upgrade", item.fn);
      else httpServer.on("upgrade", item.fn);
    }
    for (const item of remainingUpg) {
      if (item.once) httpServer.once("upgrade", item.fn);
      else httpServer.on("upgrade", item.fn);
    }
  }
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("payload too large");
    this.name = "PayloadTooLargeError";
  }
}

export interface AttachOptions {
  prefix?: string;
  maxCtrlBodyBytes?: number;
  maxFramesBodyBytes?: number;
  maxWsMessageBytes?: number;
}

export interface AttachedConsoleServer {
  readonly prefix: string;
  detach(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

function getSingleHeader(req: http.IncomingMessage, name: string): string | undefined {
  const v = req.headers[name.toLowerCase()];
  if (Array.isArray(v)) return v[0];
  return v;
}

function sigHeaders(
  reqCtx: HttpReqContext | null,
  status: number,
  contentSha256Hex: string,
  includeServerTs = false,
  respNonceHex?: string,
): Record<string, string> {
  if (!reqCtx) return {};
  return buildHttpRespHeaders(reqCtx, status, contentSha256Hex, { includeServerTs, respNonceHex });
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
  reqCtx: HttpReqContext | null = null,
  includeServerTs = false,
): void {
  const plain = Buffer.from(JSON.stringify(payload), "utf8");
  let wireBody: Buffer = plain;
  let contentType = "application/json";
  let respNonce: string | undefined;
  if (reqCtx && reqCtx.encrypt && plain.length > 0) {
    respNonce = genNonceHex();
    const { key, nonce } = deriveHttpRespKey(reqCtx.sk, reqCtx.nodeId, reqCtx.reqNonce, respNonce);
    try {
      wireBody = chacha20Xor(key, nonce, plain);
    } finally {
      key.fill(0);
      nonce.fill(0);
    }
    contentType = "application/octet-stream";
  }
  res.writeHead(status, {
    "Content-Type": contentType,
    "Content-Length": String(wireBody.length),
    ...sigHeaders(reqCtx, status, sha256Hex(wireBody), includeServerTs, respNonce),
  });
  res.end(wireBody);
}

function sendErr(
  res: http.ServerResponse,
  status: number,
  code: number,
  msg: string,
  op = "http.route",
  closeConn = false,
  reqCtx: HttpReqContext | null = null,
  includeServerTs = false,
): void {
  const plain = Buffer.from(serializeEnvelope(makeRespErrEnvelope("-", op, code, msg)), "utf8");
  let wireBody: Buffer = plain;
  let contentType = "application/json";
  let respNonce: string | undefined;
  if (reqCtx && reqCtx.encrypt && plain.length > 0) {
    respNonce = genNonceHex();
    const { key, nonce } = deriveHttpRespKey(reqCtx.sk, reqCtx.nodeId, reqCtx.reqNonce, respNonce);
    try {
      wireBody = chacha20Xor(key, nonce, plain);
    } finally {
      key.fill(0);
      nonce.fill(0);
    }
    contentType = "application/octet-stream";
  }
  const headers: Record<string, string> = {
    "Content-Type": contentType,
    "Content-Length": String(wireBody.length),
    ...sigHeaders(reqCtx, status, sha256Hex(wireBody), includeServerTs, respNonce),
  };
  if (closeConn) {
    headers.Connection = "close";
  }
  res.writeHead(status, headers);
  res.end(wireBody);
}

function httpStatusForErrorCode(code: number): number {
  if (code === ErrorCode.FORBIDDEN) return 403;
  if (code === ErrorCode.BUSY) return 503;
  if (code === ErrorCode.INTERNAL_ERROR) return 500;
  return 400;
}

async function readBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  const clHdr = getSingleHeader(req, "content-length");
  if (clHdr && /^\d+$/.test(clHdr.trim()) && Number(clHdr.trim()) > maxBytes) {
    throw new PayloadTooLargeError();
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function parseRangeHeader(
  rangeHdr: string,
  totalSize: number,
): { start: number; end: number } | undefined {
  const raw = rangeHdr.trim();
  if (!raw.toLowerCase().startsWith("bytes=") || totalSize <= 0) {
    return undefined;
  }
  const spec = raw.slice(6).trim();
  if (spec.includes(",")) {
    return undefined;
  }
  const parts = spec.split("-");
  if (parts.length !== 2) {
    return undefined;
  }
  const [leftRaw, rightRaw] = parts;
  const left = leftRaw.trim();
  const right = rightRaw.trim();

  if (left === "") {
    if (!/^\d+$/.test(right)) return undefined;
    const suffix = Number(right);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return undefined;
    return { start: Math.max(0, totalSize - suffix), end: totalSize - 1 };
  }
  if (!/^\d+$/.test(left)) return undefined;
  const start = Number(left);
  if (!Number.isSafeInteger(start) || start < 0 || start >= totalSize) return undefined;

  let end = totalSize - 1;
  if (right !== "") {
    if (!/^\d+$/.test(right)) return undefined;
    const parsedEnd = Number(right);
    if (!Number.isSafeInteger(parsedEnd) || parsedEnd < start) return undefined;
    end = Math.min(parsedEnd, totalSize - 1);
  }
  return { start, end };
}

function rawDataToBuffer(data: RawData): Buffer {
  if (Buffer.isBuffer(data)) return data;
  if (Array.isArray(data)) return Buffer.concat(data);
  return Buffer.from(data);
}

function isResponseClosed(res: http.ServerResponse): boolean {
  return (
    res.destroyed ||
    res.closed ||
    res.writableEnded ||
    res.writableAborted ||
    Boolean(res.socket?.destroyed)
  );
}

/**
 * Attach a {@link ConsoleHub} to an existing Node.js `http.Server` without
 * replacing host routes or WebSocket upgrade handlers.
 *
 * Note: While attached, existing host `request` and `upgrade` listeners are
 * managed by the adapter's internal dispatcher. Calling
 * `httpServer.off("request", fn)` or `httpServer.off("upgrade", fn)` directly
 * while attached will not remove listeners that were already captured; calling
 * `detach()` automatically restores the original host listeners.
 */
export function attachToServer(
  httpServer: http.Server,
  hub: ConsoleHub,
  options: AttachOptions = {},
): AttachedConsoleServer {
  const prefix = (options.prefix ?? "/v1/agent").replace(/\/+$/, "");
  const maxCtrlBodyBytes = options.maxCtrlBodyBytes ?? DEFAULT_MAX_CTRL_BODY_BYTES;
  const maxFramesBodyBytes = options.maxFramesBodyBytes ?? DEFAULT_MAX_FRAMES_BODY_BYTES;
  const maxWsMessageBytes = options.maxWsMessageBytes ?? DEFAULT_MAX_WS_MESSAGE_BYTES;
  const wss = new WebSocketServer({ noServer: true, maxPayload: maxWsMessageBytes });

  const extractSubpath = (
    rawUrl?: string,
  ): { subpath?: string; fullPath: string; rawQuery: string } => {
    const raw = rawUrl ?? "/";
    let fullPath: string;
    let rawQuery: string;
    if (raw.startsWith("/")) {
      const qIdx = raw.indexOf("?");
      fullPath = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
      rawQuery = qIdx >= 0 ? raw.slice(qIdx + 1) : "";
    } else {
      const m = /^https?:\/\//i.exec(raw);
      if (!m) {
        return { subpath: undefined, fullPath: "/", rawQuery: "" };
      }
      const rest = raw.slice(m[0].length);
      const slashIdx = rest.indexOf("/");
      const qIdx = rest.indexOf("?");
      const authEnd =
        slashIdx >= 0 && qIdx >= 0
          ? Math.min(slashIdx, qIdx)
          : slashIdx >= 0
            ? slashIdx
            : qIdx >= 0
              ? qIdx
              : rest.length;
      const authority = rest.slice(0, authEnd);
      if (!authority || /[\s#\\]/.test(authority)) {
        return { subpath: undefined, fullPath: "/", rawQuery: "" };
      }
      if (slashIdx >= 0 && (qIdx < 0 || slashIdx < qIdx)) {
        fullPath = qIdx >= 0 ? rest.slice(slashIdx, qIdx) : rest.slice(slashIdx);
        rawQuery = qIdx >= 0 ? rest.slice(qIdx + 1) : "";
      } else {
        fullPath = "/";
        rawQuery = qIdx >= 0 ? rest.slice(qIdx + 1) : "";
      }
    }
    if (!prefix) {
      return { subpath: fullPath, fullPath, rawQuery };
    }
    if (fullPath === prefix || fullPath.startsWith(`${prefix}/`)) {
      return { subpath: fullPath.slice(prefix.length) || "/", fullPath, rawQuery };
    }
    return { subpath: undefined, fullPath, rawQuery };
  };

  const handleHttpRequest = async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    subpath: string,
    fullPath: string,
    rawQuery: string,
  ): Promise<void> => {
    const method = (req.method ?? "GET").toUpperCase();
    const nodeId = (getSingleHeader(req, "x-node-id") ?? "").trim();

    if (!nodeId || !isValidNodeId(nodeId)) {
      sendErr(res, 401, ErrorCode.UNAUTHORIZED, "unauthorized", "sys.auth");
      return;
    }
    let sk: string | null;
    try {
      sk = await hub.resolveSecret(nodeId);
    } catch {
      sendErr(res, 500, ErrorCode.INTERNAL_ERROR, "internal error", "sys.auth");
      return;
    }
    if (!sk) {
      sendErr(res, 401, ErrorCode.UNAUTHORIZED, "unauthorized", "sys.auth");
      return;
    }

    const hdrAuth = getSingleHeader(req, "authorization");
    const hdrTs = getSingleHeader(req, "x-opslet-ts");
    const hdrNonce = getSingleHeader(req, "x-opslet-nonce");
    const hdrContentSha256 = getSingleHeader(req, "x-opslet-content-sha256");

    // Pre-verify auth header format and HMAC before resolveEncrypt so
    // unauthenticated callers cannot trigger encryptProvider or probe encryption config.
    const parsedAuth = parseAuthSigEx(hdrAuth);
    if (!parsedAuth) {
      sendErr(res, 401, ErrorCode.UNAUTHORIZED, "unauthorized", "sys.auth");
      return;
    }
    const preVr = verifyHttpReq(
      sk,
      method,
      fullPath,
      rawQuery,
      nodeId,
      hdrAuth,
      hdrTs,
      hdrNonce,
      hdrContentSha256,
      {
        expectedEncrypt: parsedAuth.encrypt,
        actualBodySha256Hex: undefined,
        nonceCache: undefined,
        scopeKey: nodeId,
      },
    );
    if (preVr.status !== HttpVerifyStatus.OK && preVr.status !== HttpVerifyStatus.ERR_SKEW) {
      sendErr(res, 401, ErrorCode.UNAUTHORIZED, "unauthorized", "sys.auth");
      return;
    }

    let expectEncrypt: boolean;
    try {
      expectEncrypt = await hub.resolveEncrypt(nodeId);
    } catch (err) {
      logError(hub.logger, "resolveEncrypt failed for reverse HTTP request", {
        nodeId,
        error: err instanceof Error ? err.message : String(err),
      });
      sendErr(res, 500, ErrorCode.INTERNAL_ERROR, "internal error", "sys.auth");
      return;
    }

    // Strict spec order: verify format, HMAC, window, and nonce BEFORE buffering POST body
    const vr = verifyHttpReq(
      sk,
      method,
      fullPath,
      rawQuery,
      nodeId,
      hdrAuth,
      hdrTs,
      hdrNonce,
      hdrContentSha256,
      {
        actualBodySha256Hex: method === "POST" ? undefined : EMPTY_SHA256_HEX,
        nonceCache: hub.httpNonceCache,
        scopeKey: nodeId,
        expectedEncrypt: expectEncrypt,
      },
    );
    if (vr.status !== HttpVerifyStatus.OK) {
      if (vr.status === HttpVerifyStatus.ERR_SKEW) {
        sendErr(res, 401, ErrorCode.UNAUTHORIZED, "clock skew", "sys.auth", false, vr.ctx, true);
      } else if (vr.status === HttpVerifyStatus.ERR_REPLAY) {
        sendErr(res, 401, ErrorCode.UNAUTHORIZED, "replayed nonce", "sys.auth", false, vr.ctx);
      } else if (vr.status === HttpVerifyStatus.ERR_BODY_HASH) {
        sendErr(
          res,
          401,
          ErrorCode.UNAUTHORIZED,
          "content sha256 mismatch",
          "sys.auth",
          false,
          vr.ctx,
        );
      } else {
        if (vr.status === HttpVerifyStatus.ERR_MODE) {
          logWarn(hub.logger, "reverse HTTP encryption mode mismatch", {
            nodeId,
            path: subpath,
            expectedEncrypt: expectEncrypt,
          });
        }
        sendErr(res, 401, ErrorCode.UNAUTHORIZED, "unauthorized", "sys.auth");
      }
      return;
    }
    const reqCtx: HttpReqContext = vr.ctx!;
    let preReadBody: Buffer | undefined;

    if (method === "POST") {
      const maxSz = subpath === "/frames" ? maxFramesBodyBytes : maxCtrlBodyBytes;
      try {
        preReadBody = await readBody(req, maxSz);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendErr(
            res,
            413,
            ErrorCode.BAD_REQUEST,
            "payload too large",
            "http.route",
            true,
            reqCtx,
          );
          return;
        }
        throw err;
      }
      if (!ctEqual(sha256Hex(preReadBody), reqCtx.reqContentSha256)) {
        sendErr(
          res,
          401,
          ErrorCode.UNAUTHORIZED,
          "content sha256 mismatch",
          "sys.auth",
          false,
          reqCtx,
        );
        return;
      }
      if (reqCtx.encrypt && preReadBody.length > 0) {
        const { key, nonce } = deriveHttpReqKey(reqCtx.sk, reqCtx.nodeId, reqCtx.reqNonce);
        try {
          preReadBody = chacha20Xor(key, nonce, preReadBody);
        } finally {
          key.fill(0);
          nonce.fill(0);
        }
      }
    }

    if (method === "POST" && subpath === "/poll") {
      const pollAbort = new AbortController();
      const onConnClose = () => {
        if (!res.writableFinished) {
          pollAbort.abort();
        }
      };
      if (res.destroyed || res.closed || res.writableEnded || req.socket?.destroyed) {
        pollAbort.abort();
      } else {
        res.once("close", onConnClose);
      }
      try {
        const raw = preReadBody!;
        if (pollAbort.signal.aborted) {
          return;
        }
        let parsed: unknown;
        try {
          parsed = raw.length > 0 ? JSON.parse(utf8Decoder.decode(raw)) : {};
        } catch (err) {
          if (err instanceof TypeError) {
            throw new ProtocolError("invalid UTF-8 in JSON payload");
          }
          if (err instanceof SyntaxError) {
            throw new ProtocolError("invalid JSON");
          }
          throw err;
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new ProtocolError("poll body must be a JSON object");
        }
        const obj = parsed as Record<string, unknown>;
        if (pollAbort.signal.aborted) {
          return;
        }
        const out = await hub.handleHttpPoll(nodeId, obj, pollAbort.signal);
        if (!pollAbort.signal.aborted && !res.writableEnded && !res.destroyed) {
          sendJson(res, 200, out, reqCtx);
        }
      } catch (err) {
        if (pollAbort.signal.aborted || res.writableEnded || res.destroyed) {
          return;
        }
        if (err instanceof OpsletError) {
          sendErr(
            res,
            httpStatusForErrorCode(err.code),
            err.code,
            err.msg,
            "agent.poll",
            false,
            reqCtx,
          );
        } else {
          logWarn(hub.logger, "reverse HTTP /poll handler failed", {
            nodeId,
            error: err instanceof Error ? err.message : String(err),
          });
          sendErr(res, 500, ErrorCode.INTERNAL_ERROR, "internal error", "agent.poll", false, reqCtx);
        }
      } finally {
        res.off("close", onConnClose);
      }
      return;
    }

    if (method === "POST" && subpath === "/reply") {
      try {
        const raw = preReadBody!;
        let parsed: unknown;
        try {
          parsed = raw.length > 0 ? JSON.parse(utf8Decoder.decode(raw)) : {};
        } catch (err) {
          if (err instanceof TypeError) {
            throw new ProtocolError("invalid UTF-8 in JSON payload");
          }
          if (err instanceof SyntaxError) {
            throw new ProtocolError("invalid JSON");
          }
          throw err;
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new ProtocolError("reply body must be a JSON object");
        }
        const obj = parsed as Record<string, unknown>;
        const out = await hub.handleHttpReply(nodeId, obj);
        sendJson(res, 200, out, reqCtx);
      } catch (err) {
        if (err instanceof OpsletError) {
          sendErr(
            res,
            httpStatusForErrorCode(err.code),
            err.code,
            err.msg,
            "agent.reply",
            false,
            reqCtx,
          );
        } else {
          logWarn(hub.logger, "reverse HTTP /reply handler failed", {
            nodeId,
            error: err instanceof Error ? err.message : String(err),
          });
          sendErr(res, 500, ErrorCode.INTERNAL_ERROR, "internal error", "agent.reply", false, reqCtx);
        }
      }
      return;
    }

    if (method === "POST" && subpath === "/frames") {
      try {
        await hub.handleHttpFrames(nodeId, preReadBody!);
        sendJson(res, 200, { ok: true }, reqCtx);
      } catch (err) {
        if (err instanceof OpsletError) {
          sendErr(
            res,
            httpStatusForErrorCode(err.code),
            err.code,
            err.msg,
            "agent.frames",
            false,
            reqCtx,
          );
        } else {
          logWarn(hub.logger, "reverse HTTP /frames handler failed", {
            nodeId,
            error: err instanceof Error ? err.message : String(err),
          });
          sendErr(res, 500, ErrorCode.INTERNAL_ERROR, "internal error", "agent.frames", false, reqCtx);
        }
      }
      return;
    }

    if (method === "GET" && subpath.startsWith("/file/")) {
      const xferId = subpath.slice("/file/".length);
      if (!xferId || xferId.includes("/")) {
        sendErr(res, 404, ErrorCode.NOT_FOUND, "invalid xfer_id", "file.put", false, reqCtx);
        return;
      }
      let staged;
      try {
        staged = hub.getStagedFile(nodeId, xferId);
      } catch (err) {
        if (err instanceof OpsletError) {
          const st = err.code === ErrorCode.FORBIDDEN ? 403 : 404;
          sendErr(res, st, err.code, err.msg, "file.put", false, reqCtx);
          return;
        }
        throw err;
      }
      if (!staged || !staged.acquireDownload()) {
        sendErr(res, 404, ErrorCode.NOT_FOUND, "transfer not found", "file.put", false, reqCtx);
        return;
      }

      let respKey: Buffer | undefined;
      let respIv: Buffer | undefined;
      try {
        staged.onActivity?.();
        const freshPre = await staged.checkSourceFresh();
        if (!freshPre.ok) {
          sendErr(res, 409, ErrorCode.CONFLICT, "source file modified during transfer", "file.put", false, reqCtx);
          return;
        }
        const liveMtimeMs = freshPre.mtimeMs > 0 ? freshPre.mtimeMs : staged.mtimeMs;
        const total = staged.totalSize;
        const rangeHdr = getSingleHeader(req, "range");
        if (total === 0) {
          if (rangeHdr) {
            res.writeHead(416, {
              "Content-Range": "bytes */0",
              "Content-Length": "0",
              ...sigHeaders(reqCtx, 416, EMPTY_SHA256_HEX),
            });
            res.end();
            return;
          }
          res.writeHead(200, {
            "Content-Type": "application/octet-stream",
            "Accept-Ranges": "bytes",
            "Content-Length": "0",
            ...(liveMtimeMs > 0 ? { "X-File-Mtime": String(liveMtimeMs) } : {}),
            ...sigHeaders(reqCtx, 200, EMPTY_SHA256_HEX),
          });
          res.end();
          await hub.notifyStagedProgress(staged, 0);
          return;
        }

        let start = 0;
        let end = total - 1;
        let respStatus = 200;
        const baseHeaders: Record<string, string> = {
          "Content-Type": "application/octet-stream",
          "Accept-Ranges": "bytes",
        };
        if (liveMtimeMs > 0) {
          baseHeaders["X-File-Mtime"] = String(liveMtimeMs);
        }
        if (rangeHdr) {
          const parsed = parseRangeHeader(rangeHdr, total);
          if (!parsed) {
            res.writeHead(416, {
              "Content-Range": `bytes */${total}`,
              "Content-Length": "0",
              ...sigHeaders(reqCtx, 416, EMPTY_SHA256_HEX),
            });
            res.end();
            return;
          }
          start = parsed.start;
          end = parsed.end;
          respStatus = 206;
          baseHeaders["Content-Range"] = `bytes ${start}-${end}/${total}`;
        }
        const length = end - start + 1;
        baseHeaders["Content-Length"] = String(length);

        let bufferedChunk: Buffer | undefined;
        let chunkSha: string;
        let respNonce: string | undefined;
        if (reqCtx.encrypt) {
          respNonce = genNonceHex();
          const derived = deriveHttpRespKey(reqCtx.sk, reqCtx.nodeId, reqCtx.reqNonce, respNonce);
          respKey = derived.key;
          respIv = derived.nonce;
        }
        if (length <= 1024 * 1024) {
          const parts: Buffer[] = [];
          const readBytes = await staged.streamRange(start, end, async (c) => {
            parts.push(c);
            return true;
          });
          if (readBytes < length) {
            sendErr(res, 409, ErrorCode.CONFLICT, "staged file truncated", "file.put", false, reqCtx);
            return;
          }
          const plainChunk = Buffer.concat(parts);
          bufferedChunk =
            reqCtx.encrypt && respKey && respIv
              ? chacha20Xor(respKey, respIv, plainChunk)
              : plainChunk;
          chunkSha = sha256Hex(bufferedChunk);
        } else {
          const h = crypto.createHash("sha256");
          const hashCipher =
            reqCtx.encrypt && respKey && respIv ? new ChaCha20Stream(respKey, respIv) : undefined;
          const hashedBytes = await staged.streamRange(start, end, async (c) => {
            staged.onActivity?.();
            h.update(hashCipher ? hashCipher.process(c) : c);
            return true;
          });
          if (hashedBytes < length) {
            sendErr(res, 409, ErrorCode.CONFLICT, "staged file truncated", "file.put", false, reqCtx);
            return;
          }
          chunkSha = h.digest("hex");
        }
        const freshPost = await staged.checkSourceFresh();
        if (!freshPost.ok) {
          sendErr(res, 409, ErrorCode.CONFLICT, "source file modified during transfer", "file.put", false, reqCtx);
          return;
        }
        if (freshPost.mtimeMs > 0) {
          baseHeaders["X-File-Mtime"] = String(freshPost.mtimeMs);
        }
        Object.assign(baseHeaders, sigHeaders(reqCtx, respStatus, chunkSha, false, respNonce));

        res.writeHead(respStatus, baseHeaders);

        let sentBytes = 0;
        if (bufferedChunk !== undefined) {
          sentBytes = bufferedChunk.length;
          if (sentBytes < length) {
            res.destroy();
            return;
          }
          if (!res.destroyed && !res.writableEnded) {
            res.end(bufferedChunk);
            await hub.notifyStagedProgress(staged, start + sentBytes);
          }
        } else {
          const txCipher =
            reqCtx.encrypt && respKey && respIv ? new ChaCha20Stream(respKey, respIv) : undefined;
          let streamAborted = false;
          sentBytes = await staged.streamRange(start, end, async (chunk) => {
            if (isResponseClosed(res)) {
              streamAborted = true;
              return false;
            }
            if (chunk.length === 0) {
              return true;
            }
            staged.onActivity?.();
            const outChunk = txCipher ? txCipher.process(chunk) : chunk;
            const ok = res.write(outChunk);
            if (!ok) {
              if (isResponseClosed(res)) {
                streamAborted = true;
                return false;
              }
              const canContinue = await new Promise<boolean>((resolve) => {
                const sock = res.socket;
                const onDrain = () => {
                  cleanup();
                  resolve(true);
                };
                const onAbort = () => {
                  cleanup();
                  resolve(false);
                };
                const cleanup = () => {
                  res.off("drain", onDrain);
                  res.off("close", onAbort);
                  res.off("error", onAbort);
                  sock?.off("close", onAbort);
                };
                res.once("drain", onDrain);
                res.once("close", onAbort);
                res.once("error", onAbort);
                sock?.once("close", onAbort);
              });
              if (!canContinue) {
                streamAborted = true;
                return false;
              }
              staged.onActivity?.();
            }
            return true;
          });
          if (streamAborted || sentBytes < length) {
            if (!res.destroyed) {
              res.destroy();
            }
            return;
          }
          if (!isResponseClosed(res)) {
            res.end();
            await hub.notifyStagedProgress(staged, start + sentBytes);
          }
        }
      } finally {
        respKey?.fill(0);
        respIv?.fill(0);
        await staged.releaseDownload();
      }
      return;
    }

    sendErr(res, 404, ErrorCode.NOT_FOUND, "not found", "http.route", false, reqCtx);
  };

  // Register this mount on a shared per-server dispatcher so stacked
  // attachToServer instances can attach/detach in any order without corrupting
  // sibling mounts or host 'request'/'upgrade' listeners.
  const dispatcher = getOrCreateDispatcher(httpServer);
  const mount: AttachedMount = {
    detached: false,
    tryHandleRequest(req: http.IncomingMessage, res: http.ServerResponse): boolean {
      const { subpath, fullPath, rawQuery } = extractSubpath(req.url);
      if (
        subpath === undefined ||
        (subpath !== "/poll" &&
          subpath !== "/reply" &&
          subpath !== "/frames" &&
          !subpath.startsWith("/file/"))
      ) {
        return false;
      }
      handleHttpRequest(req, res, subpath, fullPath, rawQuery).catch((err) => {
        logWarn(hub.logger, "reverse HTTP request handler failed", {
          subpath,
          error: err instanceof Error ? err.message : String(err),
        });
        if (res.destroyed || res.writableEnded) {
          return;
        }
        if (!res.headersSent) {
          try {
            sendErr(res, 500, ErrorCode.INTERNAL_ERROR, "internal error");
          } catch {
            res.destroy();
          }
        } else {
          res.destroy();
        }
      });
      return true;
    },
    tryHandleUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): boolean {
      const { subpath } = extractSubpath(req.url);
      if (subpath !== "/ws") {
        return false;
      }
      const headerNodeId = (getSingleHeader(req, "x-node-id") ?? "").trim();
      wss.handleUpgrade(req, socket, head, (ws: WebSocket) => {
        handleWsClient(ws, headerNodeId).catch((err) => {
          logWarn(hub.logger, "reverse WS handler failed", {
            error: err instanceof Error ? err.message : String(err),
          });
          ws.terminate();
        });
      });
      return true;
    },
  };
  dispatcher.mounts.push(mount);

  const handleWsClient = async (ws: WebSocket, headerNodeId: string): Promise<void> => {
    const sendBinary = (buf: Buffer): Promise<void> =>
      new Promise<void>((resolve, reject) => {
        if (ws.readyState !== ws.OPEN) {
          reject(new Error("websocket not open"));
          return;
        }
        ws.send(buf, { binary: true }, (err) => (err ? reject(err) : resolve()));
      });

    // Authenticated reverse WS: Binary-only 2-step handshake + outer security record layer
    let sec: SecSession | undefined;
    let authedNodeId = "";
    let rxAad = "";
    let txAad = "";
    let session: Awaited<ReturnType<ConsoleHub["registerWsConnection"]>>["session"] | undefined;
    let token: symbol | undefined;
    let closed = false;

    const hsTimer = setTimeout(() => {
      if (!session && !closed) {
        closed = true;
        ws.close(4401, "handshake timeout");
      }
    }, HANDSHAKE_TIMEOUT_MS);

    const closeWs = (reason?: string, code = 1000) => {
      if (closed) return;
      closed = true;
      clearTimeout(hsTimer);
      try {
        if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
          const safeReason = reason ? reason.slice(0, 123) : undefined;
          ws.close(code, safeReason);
        }
      } catch {
        // ignore close errors on closing/closed socket
      }
    };

    let sendChain: Promise<void> = Promise.resolve();
    const enqueueSendBinary = (buf: Buffer): Promise<void> => {
      const next = sendChain.then(() => sendBinary(buf));
      sendChain = next.catch(() => {});
      return next;
    };

    const sendSecText = (text: string): Promise<void> => {
      const next = sendChain.then(() => {
        if (!sec) throw new Error("security session not initialized");
        const { pkt } = sec.wrapData(RecType.DATA_CTRL, txAad, Buffer.from(text, "utf8"));
        return sendBinary(pkt);
      });
      sendChain = next.catch(() => {});
      return next;
    };

    const sendSecBinary = (buf: Buffer): Promise<void> => {
      const next = sendChain.then(() => {
        if (!sec) throw new Error("security session not initialized");
        const { pkt } = sec.wrapData(RecType.DATA_FRAME, txAad, buf);
        return sendBinary(pkt);
      });
      sendChain = next.catch(() => {});
      return next;
    };

    let chain: Promise<void> = Promise.resolve();
    let pendingMsgs = 0;
    let wsPaused = false;
    const maybeResumeWs = () => {
      if (wsPaused && pendingMsgs <= WS_MSG_LOW_WATER && !closed && ws.readyState === ws.OPEN) {
        wsPaused = false;
        ws.resume();
      }
    };
    ws.on("message", (data: RawData, isBinary: boolean) => {
      const buf = rawDataToBuffer(data);
      pendingMsgs += 1;
      if (!wsPaused && pendingMsgs >= WS_MSG_HIGH_WATER) {
        wsPaused = true;
        ws.pause();
      }
      chain = chain
        .then(async () => {
          if (closed) return;
          try {
            if (!isBinary) {
              closed = true;
              clearTimeout(hsTimer);
              ws.close(4401, "binary required");
              return;
            }
            const rec = peekRecord(buf);
            if (!rec || rec.flags === RecType.STATUS) {
              if (!session) {
                closed = true;
                clearTimeout(hsTimer);
                ws.close(4401, "invalid security record");
              }
              return;
            }

            if (rec.flags === RecType.AUTH_INIT) {
              if (sec && rec.sid === 0n && rec.seq === 0n && rec.verAlg !== sec.expectedVerAlg) {
                logWarn(hub.logger, "reverse WS protocol mode mismatch", {
                  nodeId: authedNodeId ?? headerNodeId,
                  got: rec.verAlg,
                  expected: sec.expectedVerAlg,
                });
                closed = true;
                clearTimeout(hsTimer);
                ws.close(4401);
                return;
              }
              const nid = SecSession.parseInitNodeId(buf);
              if (!nid || (headerNodeId && nid !== headerNodeId)) {
                if (!session) {
                  closed = true;
                  clearTimeout(hsTimer);
                  ws.close(4401, "invalid node_id");
                }
                return;
              }
              if (authedNodeId && nid !== authedNodeId) {
                if (!session) {
                  closed = true;
                  clearTimeout(hsTimer);
                  ws.close(4401, "node_id mismatch");
                }
                return;
              }
              let sk: string | null;
              try {
                sk = await hub.resolveSecret(nid);
              } catch (err) {
                logWarn(hub.logger, "resolveSecret failed for reverse WS", {
                  nodeId: nid,
                  rekey: Boolean(session),
                  error: err instanceof Error ? err.message : String(err),
                });
                if (!session) {
                  closeWs("internal error", 1011);
                }
                return;
              }
              if (closed) return;
              if (!sk) {
                if (!session) {
                  closed = true;
                  clearTimeout(hsTimer);
                  ws.close(4401, "unauthorized");
                }
                return;
              }
              const candidateRx = `ws-rev:a2c:${nid}`;
              const candidateTx = `ws-rev:c2a:${nid}`;
              const candidateCh = `ws-rev:${nid}`;
              if (!sec) {
                // Pre-verify AUTH_INIT MAC before resolveEncrypt so unauthenticated
                // callers cannot trigger encryptProvider or probe encryption config.
                const skBytes = Buffer.from(sk, "utf8");
                let macOk: boolean;
                try {
                  macOk = verifyRecordMac(buf, skBytes, candidateRx);
                } finally {
                  skBytes.fill(0);
                }
                if (!macOk) {
                  closed = true;
                  clearTimeout(hsTimer);
                  ws.close(4401, "unauthorized");
                  return;
                }
                let expectEncrypt: boolean;
                try {
                  expectEncrypt = await hub.resolveEncrypt(nid);
                } catch (err) {
                  logError(hub.logger, "resolveEncrypt failed for reverse WS", {
                    nodeId: nid,
                    error: err instanceof Error ? err.message : String(err),
                  });
                  closeWs("internal error", 1011);
                  return;
                }
                if (closed) return;
                sec = new SecSession({ isAgent: false, encrypt: expectEncrypt });
                if (rec.verAlg !== sec.expectedVerAlg) {
                  logWarn(hub.logger, "reverse WS protocol mode mismatch", {
                    nodeId: nid,
                    got: rec.verAlg,
                    expected: sec.expectedVerAlg,
                  });
                  closed = true;
                  clearTimeout(hsTimer);
                  ws.close(4401);
                  return;
                }
              }
              const hsRes = sec.handleInit(sk, candidateRx, candidateTx, candidateCh, buf, {
                expectedNodeId: nid,
                activateIfIdle: false,
              });
              if (!hsRes) {
                if (!session) {
                  closed = true;
                  clearTimeout(hsTimer);
                  ws.close(4401, "unauthorized");
                }
                return;
              }
              authedNodeId = nid;
              rxAad = candidateRx;
              txAad = candidateTx;
              try {
                await enqueueSendBinary(hsRes.respPkt);
              } catch {
                // ignore send failure on closing socket
              }
              return;
            }

            if (!authedNodeId || !sec) {
              closed = true;
              clearTimeout(hsTimer);
              ws.close(4401, "handshake required");
              return;
            }

            const unwrapped = sec.unwrapData(rxAad, buf);
            if (unwrapped.status === "ver_mismatch") {
              logWarn(hub.logger, "reverse WS protocol mode mismatch", {
                nodeId: authedNodeId,
                expected: sec.expectedVerAlg,
              });
              closed = true;
              clearTimeout(hsTimer);
              ws.close(4401);
              return;
            }
            if (unwrapped.status !== "ok") {
              if (!session) {
                closed = true;
                clearTimeout(hsTimer);
                ws.close(4401, "unauthorized");
              }
              return;
            }

            let newlyRegistered = false;
            if (!session) {
              clearTimeout(hsTimer);
              const reg = await hub.registerWsConnection(authedNodeId, sendSecText, sendSecBinary, {
                authNodeId: authedNodeId,
                deferOnlineNotify: true,
                closeWs: (reason) => closeWs(reason, 1000),
              });
              session = reg.session;
              token = reg.token;
              newlyRegistered = true;
              if (closed) return;
            }

            if (unwrapped.flags === RecType.DATA_CTRL) {
              let ctrlText: string;
              try {
                ctrlText = utf8Decoder.decode(unwrapped.payload);
              } catch {
                throw new ProtocolError("invalid UTF-8 in WS control payload");
              }
              const accepted = await hub.handleWsText(
                session,
                ctrlText,
                token,
              );
              if (!accepted) {
                closeWs("stale websocket connection", 1000);
                return;
              }
            } else if (unwrapped.flags === RecType.DATA_FRAME) {
              const accepted = await hub.handleWsBinary(session, unwrapped.payload, token);
              if (!accepted) {
                closeWs("stale websocket connection", 1000);
                return;
              }
            }
            if (newlyRegistered && !closed) {
              const accepted = await hub.ensureWsOnlineNotified(session, token);
              if (!accepted) {
                closeWs("stale websocket connection", 1000);
                return;
              }
            }
          } catch (err) {
            if (err instanceof OpsletError && err.code === ErrorCode.FORBIDDEN) {
              closeWs("forbidden", 4403);
            } else if (err instanceof OpsletError && err.code === ErrorCode.UNAUTHORIZED) {
              closeWs("unauthorized", 4401);
            } else if (err instanceof OpsletError && err.code === ErrorCode.BUSY) {
              closeWs("try again later", 1013);
            } else if (err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR) {
              closeWs("internal error", 1011);
            } else if (!session) {
              closeWs("unauthorized", 4401);
            } else {
              closeWs("protocol error", 1002);
            }
          }
        })
        .finally(() => {
          pendingMsgs -= 1;
          maybeResumeWs();
        });
    });

    const onEnd = () => {
      closed = true;
      clearTimeout(hsTimer);
      void chain.catch(() => {}).finally(() => {
        if (session && token) {
          void hub.unregisterWsConnection(session, token);
        }
        void sendChain.catch(() => {}).finally(() => {
          sec?.reset();
          sec = undefined;
        });
      });
    };
    ws.on("close", onEnd);
    ws.on("error", onEnd);
  };

  let detachPromise: Promise<void> | undefined;
  const detach = (): Promise<void> => {
    if (detachPromise) return detachPromise;
    mount.detached = true;
    detachMount(httpServer, dispatcher, mount);
    detachPromise = (async () => {
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    })();
    return detachPromise;
  };

  return {
    prefix,
    detach,
    async [Symbol.asyncDispose](): Promise<void> {
      await detach();
    },
  };
}
