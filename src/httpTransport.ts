// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import crypto from "node:crypto";
import fsp from "node:fs/promises";
import http from "node:http";
import https from "node:https";

import {
  ErrorCode,
  isValidId,
  MAX_ID_LEN,
  OpsletError,
  parseEnvelope,
  type Envelope,
} from "./protocol.js";
import {
  adjustedWallMs,
  buildHttpReqHeaders,
  ChaCha20Stream,
  chacha20Xor,
  ctEqual,
  deriveHttpReqKey,
  deriveHttpRespKey,
  EMPTY_SHA256_HEX,
  genNonceHex,
  parseU64Strict,
  sha256Hex,
  verifyHttpResp,
  wallMs,
} from "./sec.js";
import {
  AtomicFileWriter,
  type FileSource,
  type FileTarget,
  type FileTransferResult,
  type ProgressCallback,
  statLocalSource,
  TRANSIENT_NET_ERROR_CODES,
} from "./xfer.js";

const HTTP_UPLOAD_SEG_BYTES = 16 * 1024 * 1024;
const HTTP_GET_RANGE_BYTES = 16 * 1024 * 1024;
const HTTP_SEG_MAX_RETRIES = 3;

const MAX_ERR_BODY_BYTES = 65536;
const MAX_PUT_RESP_BODY_BYTES = 2 * 1024 * 1024;
const SAFE_UPLOAD_ID_RE = /^[A-Za-z0-9_-]+$/;
const SAFE_TASK_ID_RE = /^[A-Za-z0-9._-]+$/;

function validateUploadId(raw: unknown): string {
  if (
    typeof raw !== "string" ||
    raw.length < 1 ||
    raw.length > MAX_ID_LEN ||
    raw === "init" ||
    !SAFE_UPLOAD_ID_RE.test(raw)
  ) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, "invalid upload_id from server", "file.put");
  }
  return raw;
}

export function validateTaskId(taskId: unknown, op = "exec.log"): string {
  if (typeof taskId !== "string" || taskId.length === 0) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, "taskId is required", op);
  }
  if (!isValidId(taskId) || taskId === "." || taskId === ".." || !SAFE_TASK_ID_RE.test(taskId)) {
    throw new OpsletError(ErrorCode.BAD_REQUEST, "invalid taskId", op);
  }
  return taskId;
}

function isRetryableHttpError(err: unknown): boolean {
  if (err instanceof OpsletError) {
    return (
      err.code === ErrorCode.TIMEOUT ||
      err.code === ErrorCode.CHECKSUM_MISMATCH ||
      err.code === ErrorCode.INTERNAL_ERROR
    );
  }
  if (!(err instanceof Error)) {
    return false;
  }
  const code = (err as NodeJS.ErrnoException).code;
  if (typeof code === "string") {
    return TRANSIENT_NET_ERROR_CODES.has(code) || code.startsWith("HPE_");
  }
  return false;
}

function getRespHeader(headers: http.IncomingHttpHeaders, name: string): string | undefined {
  const v = headers[name.toLowerCase()];
  if (Array.isArray(v)) return v[0];
  return v;
}

export function buildHttpBase(baseUrl: string): string {
  const u = new URL(baseUrl);
  if (u.protocol === "ws:") u.protocol = "http:";
  else if (u.protocol === "wss:") u.protocol = "https:";
  else if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(`unsupported URL scheme: ${baseUrl}`);
  }
  let p = u.pathname.replace(/\/+$/, "");
  if (p.endsWith("/v1/ws")) {
    p = p.slice(0, -"/v1/ws".length);
  }
  u.pathname = p || "/";
  u.search = "";
  u.hash = "";
  return u.toString().replace(/\/+$/, "");
}

/**
 * Internal direct HTTP transport handling HMAC signing, clock calibration,
 * keep-alive agent lifecycle, segmented uploads, and ranged downloads.
 */
export class DirectHttpTransport {
  private readonly getToken: () => string;
  private readonly defaultTimeoutMs: number;
  private readonly tlsOpts: Record<string, unknown>;
  private readonly encrypt: boolean;
  private httpBase = "";
  private httpAgent?: http.Agent;
  private httpsAgent?: https.Agent;
  private clockOffsetMs = 0;
  private closed = false;
  private closeGen = 0;

  constructor(opts: {
    getToken: () => string;
    defaultTimeoutMs: number;
    tlsOpts: Record<string, unknown>;
    encrypt?: boolean;
  }) {
    this.getToken = opts.getToken;
    this.defaultTimeoutMs = opts.defaultTimeoutMs;
    this.tlsOpts = opts.tlsOpts;
    this.encrypt = Boolean(opts.encrypt);
  }

  setBaseUrl(baseUrl: string): void {
    this.httpBase = buildHttpBase(baseUrl);
    this.closed = false;
  }

  get baseUrl(): string {
    return this.httpBase;
  }

  close(): void {
    this.closed = true;
    this.closeGen += 1;
    if (this.httpAgent) {
      this.httpAgent.destroy();
      this.httpAgent = undefined;
    }
    if (this.httpsAgent) {
      this.httpsAgent.destroy();
      this.httpsAgent = undefined;
    }
  }

  private getHttpAgent(op?: string): http.Agent {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op);
    }
    if (!this.httpAgent) {
      this.httpAgent = new http.Agent({ keepAlive: true });
    }
    return this.httpAgent;
  }

  private getHttpsAgent(op?: string): https.Agent {
    if (this.closed) {
      throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op);
    }
    if (!this.httpsAgent) {
      this.httpsAgent = new https.Agent({
        keepAlive: true,
        ...(this.tlsOpts as https.AgentOptions),
      });
    }
    return this.httpsAgent;
  }

  private getTransportRequestOpts(
    isHttps: boolean,
    op?: string,
  ): http.RequestOptions | https.RequestOptions {
    if (!isHttps) {
      return { agent: this.getHttpAgent(op) };
    }
    const opts: https.RequestOptions = { agent: this.getHttpsAgent(op) };
    if (typeof this.tlsOpts.servername === "string") {
      opts.servername = this.tlsOpts.servername;
    }
    return opts;
  }

  private encryptReqBody(body: Buffer, reqNonce: string): Buffer {
    if (!this.encrypt || body.length === 0) return body;
    const { key, nonce } = deriveHttpReqKey(this.getToken(), "", reqNonce);
    try {
      return chacha20Xor(key, nonce, body);
    } finally {
      key.fill(0);
      nonce.fill(0);
    }
  }

  private decryptRespBody(body: Buffer, reqNonce: string, respNonce: string | null, op: string): Buffer {
    if (!this.encrypt || body.length === 0) return body;
    if (!respNonce) {
      throw new OpsletError(ErrorCode.UNAUTHORIZED, "missing HTTP response nonce", op);
    }
    const { key, nonce } = deriveHttpRespKey(this.getToken(), "", reqNonce, respNonce);
    try {
      return chacha20Xor(key, nonce, body);
    } finally {
      key.fill(0);
      nonce.fill(0);
    }
  }

  private signHttpReqHeaders(
    method: string,
    u: URL,
    contentSha256Hex: string,
    reqNonceHex?: string,
  ): { headers: Record<string, string>; reqNonce: string; reqPath: string; rawQuery: string } {
    const reqPath = u.pathname || "/";
    const rawQuery = u.search ? u.search.slice(1) : "";
    const { headers, nonce } = buildHttpReqHeaders(
      this.getToken(),
      method,
      reqPath,
      rawQuery,
      "",
      contentSha256Hex,
      adjustedWallMs(this.clockOffsetMs),
      reqNonceHex,
      this.encrypt,
    );
    return { headers, reqNonce: nonce, reqPath, rawQuery };
  }

  private checkSignedHttpResponse(
    status: number,
    method: string,
    reqPath: string,
    rawQuery: string,
    reqNonce: string,
    respHeaders: http.IncomingHttpHeaders,
    actualBodySha256Hex: string | undefined,
    op: string,
    allowRetry: boolean,
  ): { retrySkew: boolean; contentSha256: string | null; respNonce: string | null } {
    const vr = verifyHttpResp(
      this.getToken(),
      status,
      method,
      reqPath,
      rawQuery,
      "",
      reqNonce,
      getRespHeader(respHeaders, "x-opslet-sig"),
      getRespHeader(respHeaders, "x-opslet-ts"),
      getRespHeader(respHeaders, "x-opslet-nonce"),
      getRespHeader(respHeaders, "x-opslet-content-sha256"),
      { actualBodySha256Hex, expectedEncrypt: this.encrypt },
    );
    if (status === 401) {
      if (vr.ok && allowRetry) {
        const srvTs = parseU64Strict(getRespHeader(respHeaders, "x-opslet-server-ts"));
        if (srvTs !== null && vr.respTs !== null && srvTs === vr.respTs) {
          this.clockOffsetMs = srvTs - wallMs();
          return { retrySkew: true, contentSha256: vr.contentSha256, respNonce: vr.respNonce };
        }
      }
      throw new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op);
    }
    if (!vr.ok) {
      throw new OpsletError(ErrorCode.UNAUTHORIZED, "invalid HTTP response signature", op);
    }
    return { retrySkew: false, contentSha256: vr.contentSha256, respNonce: vr.respNonce };
  }

  async requestText(
    urlStr: string,
    opts: {
      method: "GET" | "POST";
      headers?: Record<string, string>;
      body?: string;
      timeoutMs: number;
      signal?: AbortSignal;
      timeoutMsg: string;
      op: string;
    },
  ): Promise<{ status: number; text: string }> {
    const u = new URL(urlStr);
    const isHttps = u.protocol === "https:";
    const clientMod = isHttps ? https : http;
    const bodyBuf = opts.body !== undefined ? Buffer.from(opts.body, "utf8") : undefined;
    const closeGen = this.closeGen;

    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (this.closed || this.closeGen !== closeGen) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", opts.op);
      }
      const reqNonce = genNonceHex();
      const wireBody = bodyBuf !== undefined ? this.encryptReqBody(bodyBuf, reqNonce) : undefined;
      const contentSha = wireBody ? sha256Hex(wireBody) : EMPTY_SHA256_HEX;
      const signed = this.signHttpReqHeaders(opts.method, u, contentSha, reqNonce);
      const reqHeaders: Record<string, string> = {
        ...(opts.headers ?? {}),
        ...signed.headers,
      };
      if (wireBody !== undefined) {
        if (this.encrypt && wireBody.length > 0) {
          reqHeaders["Content-Type"] = "application/octet-stream";
        }
        reqHeaders["Content-Length"] = String(wireBody.length);
      }

      const rawResp = await new Promise<{
        status: number;
        headers: http.IncomingHttpHeaders;
        body: Buffer;
      }>((resolve, reject) => {
        if (opts.signal?.aborted) {
          reject(new OpsletError(ErrorCode.TIMEOUT, opts.timeoutMsg, opts.op));
          return;
        }
        let settled = false;
        const doneResolve = (val: {
          status: number;
          headers: http.IncomingHttpHeaders;
          body: Buffer;
        }) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          opts.signal?.removeEventListener("abort", onAbort);
          resolve(val);
        };
        const doneReject = (err: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          opts.signal?.removeEventListener("abort", onAbort);
          if (
            (this.closed || this.closeGen !== closeGen) &&
            !(err instanceof OpsletError && err.code === ErrorCode.TIMEOUT)
          ) {
            reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", opts.op));
            return;
          }
          reject(err);
        };

        const req = clientMod.request(
          u,
          {
            method: opts.method,
            headers: reqHeaders,
            ...this.getTransportRequestOpts(isHttps, opts.op),
          },
          (res) => {
            const maxBodyBytes = 8 * 1024 * 1024;
            const chunks: Buffer[] = [];
            let totalBytes = 0;
            res.on("data", (c: Buffer) => {
              const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
              totalBytes += buf.length;
              if (totalBytes > maxBodyBytes) {
                res.destroy();
                doneReject(
                  new OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    `HTTP response exceeds max size (${maxBodyBytes} bytes)`,
                    opts.op,
                  ),
                );
                return;
              }
              chunks.push(buf);
            });
            res.on("end", () => {
              if (!res.complete) {
                doneReject(
                  new OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    "truncated HTTP response: premature stream close",
                    opts.op,
                  ),
                );
                return;
              }
              doneResolve({
                status: res.statusCode ?? 0,
                headers: res.headers,
                body: Buffer.concat(chunks),
              });
            });
            res.on("close", () => {
              if (settled) return;
              if (!res.complete) {
                doneReject(
                  new OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    "truncated HTTP response: premature stream close",
                    opts.op,
                  ),
                );
              } else {
                setImmediate(() => {
                  if (!settled) {
                    doneReject(
                      new OpsletError(
                        ErrorCode.INTERNAL_ERROR,
                        "HTTP response stream closed before end",
                        opts.op,
                      ),
                    );
                  }
                });
              }
            });
            res.on("error", (err) => doneReject(err));
          },
        );

        const onAbort = () => {
          req.destroy();
          doneReject(new OpsletError(ErrorCode.TIMEOUT, opts.timeoutMsg, opts.op));
        };
        const timer = setTimeout(onAbort, opts.timeoutMs);
        opts.signal?.addEventListener("abort", onAbort, { once: true });

        req.on("error", (err) => doneReject(err));
        if (wireBody !== undefined) {
          req.write(wireBody);
        }
        req.end();
      });

      const respCheck = this.checkSignedHttpResponse(
        rawResp.status,
        opts.method,
        signed.reqPath,
        signed.rawQuery,
        signed.reqNonce,
        rawResp.headers,
        sha256Hex(rawResp.body),
        opts.op,
        attempt === 0,
      );
      if (respCheck.retrySkew) {
        continue;
      }
      const plainResp = this.decryptRespBody(
        rawResp.body,
        signed.reqNonce,
        respCheck.respNonce,
        opts.op,
      );
      return {
        status: rawResp.status,
        text: plainResp.toString("utf8"),
      };
    }

    throw new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", opts.op);
  }

  async fetchLog(
    taskId: string,
    offset: number,
    limit: number,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const validTaskId = validateTaskId(taskId, "exec.log");
    const resp = await this.requestText(
      `${this.httpBase}/v1/tasks/${encodeURIComponent(validTaskId)}/log?offset=${offset}&limit=${limit}`,
      {
        method: "GET",
        timeoutMs: this.defaultTimeoutMs,
        signal,
        timeoutMsg: "exec.log request aborted or timed out",
        op: "exec.log",
      },
    );
    let env: Envelope;
    try {
      env = parseEnvelope(resp.text);
    } catch {
      if (resp.status === 401) {
        throw new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", "exec.log");
      }
      throw new OpsletError(
        ErrorCode.INTERNAL_ERROR,
        `HTTP ${resp.status}: ${resp.text.slice(0, 200)}`,
        "exec.log",
      );
    }
    if (env.err) {
      throw new OpsletError(env.err.code, env.err.msg, env.op);
    }
    return env.data ?? {};
  }

  private async httpJsonCall(
    method: "POST" | "DELETE",
    url: URL,
    payload: Record<string, unknown> | undefined,
    timeoutMs: number,
    op: string,
    expectedCloseGen?: number,
  ): Promise<{ statusCode: number; parsed: Record<string, unknown>; rawText: string }> {
    const isHttps = url.protocol === "https:";
    const clientMod = isHttps ? https : http;
    const bodyBuf =
      payload !== undefined ? Buffer.from(JSON.stringify(payload), "utf8") : Buffer.alloc(0);
    const closeGen = expectedCloseGen ?? this.closeGen;

    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (this.closed || this.closeGen !== closeGen) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op);
      }
      const reqNonce = genNonceHex();
      const wireBody = this.encryptReqBody(bodyBuf, reqNonce);
      const bodySha = wireBody.length > 0 ? sha256Hex(wireBody) : EMPTY_SHA256_HEX;
      const signed = this.signHttpReqHeaders(method, url, bodySha, reqNonce);
      const reqHeaders: Record<string, string> = { ...signed.headers };
      if (payload !== undefined) {
        reqHeaders["Content-Type"] =
          this.encrypt && wireBody.length > 0 ? "application/octet-stream" : "application/json";
        reqHeaders["Content-Length"] = String(wireBody.length);
      }

      const { statusCode, respHeaders, respBuf } = await new Promise<{
        statusCode: number;
        respHeaders: http.IncomingHttpHeaders;
        respBuf: Buffer;
      }>((resolve, reject) => {
        let settled = false;
        let resRef: http.IncomingMessage | undefined;
        const finishResolve = (val: {
          statusCode: number;
          respHeaders: http.IncomingHttpHeaders;
          respBuf: Buffer;
        }) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(val);
        };
        const finishReject = (err: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resRef?.destroy();
          if (!req.destroyed) req.destroy();
          if (
            (this.closed || this.closeGen !== closeGen) &&
            !(err instanceof OpsletError && err.code === ErrorCode.TIMEOUT)
          ) {
            reject(new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", op));
            return;
          }
          reject(err);
        };
        const req = clientMod.request(
          url,
          {
            method,
            headers: reqHeaders,
            ...this.getTransportRequestOpts(isHttps, op),
          },
          (res) => {
            resRef = res;
            const chunks: Buffer[] = [];
            let total = 0;
            res.on("data", (c: Buffer) => {
              const b = Buffer.isBuffer(c) ? c : Buffer.from(c);
              total += b.length;
              if (total > MAX_PUT_RESP_BODY_BYTES) {
                res.destroy();
                finishReject(
                  new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP response too large", op),
                );
                return;
              }
              chunks.push(b);
            });
            res.on("end", () => {
              if (!res.complete) {
                finishReject(
                  new OpsletError(ErrorCode.INTERNAL_ERROR, "truncated HTTP response", op),
                );
                return;
              }
              finishResolve({
                statusCode: res.statusCode ?? 0,
                respHeaders: res.headers,
                respBuf: Buffer.concat(chunks),
              });
            });
            res.on("close", () => {
              if (!settled) {
                finishReject(
                  new OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    "HTTP connection closed prematurely",
                    op,
                  ),
                );
              }
            });
            res.on("error", finishReject);
          },
        );
        const timer = setTimeout(() => {
          finishReject(
            new OpsletError(ErrorCode.TIMEOUT, `${method} ${url.pathname} timed out`, op),
          );
        }, timeoutMs);
        req.on("error", finishReject);
        if (wireBody.length > 0) {
          req.end(wireBody);
        } else {
          req.end();
        }
      });

      const respCheck = this.checkSignedHttpResponse(
        statusCode,
        method,
        signed.reqPath,
        signed.rawQuery,
        signed.reqNonce,
        respHeaders,
        sha256Hex(respBuf),
        op,
        attempt === 0,
      );
      if (respCheck.retrySkew) {
        continue;
      }

      const plainResp = this.decryptRespBody(respBuf, signed.reqNonce, respCheck.respNonce, op);
      const rawText = plainResp.toString("utf8");
      let parsed: Record<string, unknown> = {};
      try {
        const j = JSON.parse(rawText);
        if (j && typeof j === "object" && !Array.isArray(j)) {
          parsed = j as Record<string, unknown>;
        }
      } catch {
        // leave empty
      }
      return { statusCode, parsed, rawText };
    }
    throw new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", op);
  }

  private async putHttpSegment(
    url: URL,
    segLen: number,
    segSha: string,
    writeBody: (
      writeChunk: (buf: Buffer) => Promise<void>,
      isStopped: () => boolean,
    ) => Promise<void>,
    idleTimeoutMs: number,
    computeEncryptedSha?: (cipher: ChaCha20Stream) => Promise<string>,
    expectedCloseGen?: number,
  ): Promise<{ statusCode: number; parsed: Record<string, unknown>; rawText: string }> {
    const isHttps = url.protocol === "https:";
    const clientMod = isHttps ? https : http;
    const closeGen = expectedCloseGen ?? this.closeGen;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (this.closed || this.closeGen !== closeGen) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.put");
      }
      const reqNonce = genNonceHex();
      let wireSha = segSha;
      let txCipher: ChaCha20Stream | undefined;
      if (this.encrypt && segLen > 0) {
        if (!computeEncryptedSha) {
          throw new OpsletError(
            ErrorCode.INTERNAL_ERROR,
            "missing encrypted SHA-256 computer for PUT segment",
            "file.put",
          );
        }
        const { key, nonce } = deriveHttpReqKey(this.getToken(), "", reqNonce);
        try {
          wireSha = await computeEncryptedSha(new ChaCha20Stream(key, nonce));
          txCipher = new ChaCha20Stream(key, nonce);
        } finally {
          key.fill(0);
          nonce.fill(0);
        }
      }
      if (this.closed || this.closeGen !== closeGen) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.put");
      }
      const signed = this.signHttpReqHeaders("PUT", url, wireSha, reqNonce);
      const reqHeaders: Record<string, string> = {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(segLen),
        ...signed.headers,
      };

      let pumpPromise: Promise<void> = Promise.resolve();
      const { statusCode, respHeaders, bodyBuf } = await new Promise<{
        statusCode: number;
        respHeaders: http.IncomingHttpHeaders;
        bodyBuf: Buffer;
      }>((resolve, reject) => {
        let settled = false;
        let responseStarted = false;
        let stopPump = false;
        let pumpAborted = false;
        let hasPumpErr = false;
        let pumpErr: unknown;
        let writtenBytes = 0;
        let reqErr: Error | undefined;
        let resRef: http.IncomingMessage | undefined;
        let timer: ReturnType<typeof setTimeout> | undefined;

        const resetIdle = () => {
          if (timer) clearTimeout(timer);
          if (settled) return;
          timer = setTimeout(() => {
            finishReject(
              new OpsletError(ErrorCode.TIMEOUT, "HTTP segment upload timed out", "file.put"),
            );
          }, idleTimeoutMs);
        };
        const finishResolve = (val: {
          statusCode: number;
          respHeaders: http.IncomingHttpHeaders;
          bodyBuf: Buffer;
        }) => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          if (val.statusCode !== 200) {
            pumpAborted = true;
          }
          stopPump = true;
          if (pumpAborted && !req.writableEnded && !req.destroyed) {
            req.destroy();
          }
          void pumpPromise.finally(() => {
            if (!req.writableEnded && !req.destroyed) {
              req.destroy();
            }
            if (hasPumpErr) {
              reject(pumpErr);
              return;
            }
            resolve(val);
          });
        };
        const finishReject = (err: Error) => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          stopPump = true;
          pumpAborted = true;
          if (resRef && !resRef.destroyed) resRef.destroy();
          if (!req.destroyed) req.destroy();
          const finalErr =
            (this.closed || this.closeGen !== closeGen) &&
            !(err instanceof OpsletError && err.code === ErrorCode.TIMEOUT)
              ? new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.put")
              : err;
          void pumpPromise.finally(() => reject(finalErr));
        };

        const req = clientMod.request(
          url,
          {
            method: "PUT",
            headers: reqHeaders,
            ...this.getTransportRequestOpts(isHttps, "file.put"),
          },
          (res) => {
            resRef = res;
            responseStarted = true;
            resetIdle();
            if ((res.statusCode ?? 0) !== 200) {
              stopPump = true;
              pumpAborted = true;
            }
            const chunks: Buffer[] = [];
            let totalResp = 0;
            res.on("data", (c: Buffer) => {
              resetIdle();
              const b = Buffer.isBuffer(c) ? c : Buffer.from(c);
              totalResp += b.length;
              if (totalResp > MAX_PUT_RESP_BODY_BYTES) {
                res.destroy();
                finishReject(
                  new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP response too large", "file.put"),
                );
                return;
              }
              chunks.push(b);
            });
            res.on("end", () => {
              if (!res.complete) {
                finishReject(
                  new OpsletError(ErrorCode.INTERNAL_ERROR, "truncated HTTP response", "file.put"),
                );
                return;
              }
              finishResolve({
                statusCode: res.statusCode ?? 0,
                respHeaders: res.headers,
                bodyBuf: Buffer.concat(chunks),
              });
            });
            res.on("close", () => {
              if (!settled) {
                finishReject(
                  new OpsletError(
                    ErrorCode.INTERNAL_ERROR,
                    "HTTP PUT connection closed prematurely",
                    "file.put",
                  ),
                );
              }
            });
            res.on("error", finishReject);
          },
        );
        resetIdle();
        req.on("error", (err) => {
          reqErr = err;
          stopPump = true;
          pumpAborted = true;
          if (!responseStarted) {
            finishReject(err);
          }
        });

        const waitDrain = (): Promise<void> =>
          new Promise<void>((resDrain, rejDrain) => {
            if (stopPump || req.destroyed) {
              if (reqErr && !responseStarted) rejDrain(reqErr);
              else resDrain();
              return;
            }
            const onDrain = () => {
              cleanup();
              resDrain();
            };
            const onErr = (err: Error) => {
              cleanup();
              if (!responseStarted) rejDrain(err);
              else resDrain();
            };
            const onClose = () => {
              cleanup();
              if (reqErr && !responseStarted) rejDrain(reqErr);
              else resDrain();
            };
            const cleanup = () => {
              req.off("drain", onDrain);
              req.off("error", onErr);
              req.off("close", onClose);
            };
            req.once("drain", onDrain);
            req.once("error", onErr);
            req.once("close", onClose);
          });

        const writeChunk = async (buf: Buffer): Promise<void> => {
          if (buf.length === 0 || stopPump || req.destroyed) return;
          resetIdle();
          const wireBuf = txCipher ? txCipher.process(buf) : buf;
          writtenBytes += buf.length;
          const ok = req.write(wireBuf);
          if (!ok) {
            await waitDrain();
          }
          resetIdle();
        };

        pumpPromise = (async () => {
          try {
            await writeBody(writeChunk, () => stopPump || req.destroyed);
            if (!pumpAborted && writtenBytes === segLen && !req.destroyed && !req.writableEnded) {
              req.end();
            } else if (!req.writableEnded && !req.destroyed) {
              req.destroy();
            }
          } catch (err) {
            if (err === reqErr && responseStarted) {
              if (!req.writableEnded && !req.destroyed) {
                req.destroy();
              }
              return;
            }
            hasPumpErr = true;
            pumpErr = err;
            pumpAborted = true;
            stopPump = true;
            if (!req.destroyed) {
              req.destroy();
            }
            if (!settled) {
              finishReject(err as Error);
            }
          }
        })();
      });

      const respCheck = this.checkSignedHttpResponse(
        statusCode,
        "PUT",
        signed.reqPath,
        signed.rawQuery,
        signed.reqNonce,
        respHeaders,
        sha256Hex(bodyBuf),
        "file.put",
        attempt === 0,
      );
      if (respCheck.retrySkew) {
        continue;
      }

      const plainResp = this.decryptRespBody(
        bodyBuf,
        signed.reqNonce,
        respCheck.respNonce,
        "file.put",
      );
      const rawText = plainResp.toString("utf8");
      let parsed: Record<string, unknown> = {};
      try {
        const j = JSON.parse(rawText);
        if (j && typeof j === "object" && !Array.isArray(j)) {
          parsed = j as Record<string, unknown>;
        }
      } catch {
        // leave empty
      }
      return { statusCode, parsed, rawText };
    }
    throw new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", "file.put");
  }

  async putFile(
    localSrc: FileSource,
    remotePath: string,
    opts: {
      mode?: number;
      overwrite: boolean;
      segmentSize?: number;
      resumeId?: string;
      timeoutMs?: number;
      onProgress?: ProgressCallback;
    },
  ): Promise<FileTransferResult> {
    const closeGen = this.closeGen;
    const idleTimeoutMs = opts.timeoutMs ?? Math.max(this.defaultTimeoutMs, 30000);
    const isSeekable = typeof localSrc === "string" || localSrc instanceof Uint8Array;
    if (!isSeekable && opts.resumeId) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "resumeId is not supported for non-seekable stream uploads",
        "file.put",
      );
    }
    if (
      opts.segmentSize !== undefined &&
      (typeof opts.segmentSize !== "number" ||
        !Number.isSafeInteger(opts.segmentSize) ||
        opts.segmentSize <= 0)
    ) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "invalid segmentSize: expected finite positive integer",
        "file.put",
      );
    }
    const rawReqSegSize = opts.segmentSize ?? HTTP_UPLOAD_SEG_BYTES;
    const reqSegSize = isSeekable
      ? rawReqSegSize
      : Math.min(rawReqSegSize, HTTP_UPLOAD_SEG_BYTES);
    const { totalSize, mtimeMs } = await statLocalSource(localSrc);

    const initBody: Record<string, unknown> = {
      path: remotePath,
      overwrite: opts.overwrite,
      segment_size: reqSegSize,
    };
    if (totalSize !== undefined) initBody.size = totalSize;
    if (mtimeMs > 0) initBody.mtime_ms = mtimeMs;
    if (opts.mode !== undefined) initBody.mode = opts.mode;
    if (opts.resumeId) initBody.resume_id = opts.resumeId;

    const initUrl = new URL(`${this.httpBase}/v1/file/upload/init`);
    const initResp = await this.httpJsonCall(
      "POST",
      initUrl,
      initBody,
      idleTimeoutMs,
      "file.put",
      closeGen,
    );
    if (initResp.statusCode !== 200 || initResp.parsed.err) {
      const errObj = (initResp.parsed.err ?? {}) as Record<string, unknown>;
      throw new OpsletError(
        typeof errObj.code === "number"
          ? errObj.code
          : initResp.statusCode === 401
            ? ErrorCode.UNAUTHORIZED
            : ErrorCode.INTERNAL_ERROR,
        typeof errObj.msg === "string"
          ? errObj.msg
          : initResp.statusCode === 401
            ? "unauthorized (check token and encrypt mode)"
            : `HTTP ${initResp.statusCode}`,
        "file.put",
      );
    }

    const uploadId = validateUploadId(initResp.parsed.upload_id);
    const rawResumeId = initResp.parsed.resume_id;
    const resumeId =
      typeof rawResumeId === "string" && rawResumeId.length > 0 ? rawResumeId : uploadId;
    const rawOffset = initResp.parsed.offset;
    let offset: number;
    if (rawOffset === undefined) {
      offset = 0;
    } else if (
      typeof rawOffset !== "number" ||
      !Number.isSafeInteger(rawOffset) ||
      rawOffset < 0
    ) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        `invalid initial upload offset from server: ${String(rawOffset)}`,
        "file.put",
      );
    } else {
      offset = rawOffset;
    }
    if (totalSize !== undefined && offset > totalSize) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        `invalid initial upload offset from server: ${offset}`,
        "file.put",
      );
    }
    const rawSrvSegSize = initResp.parsed.segment_size;
    let srvSegSize: number;
    if (rawSrvSegSize === undefined) {
      srvSegSize = reqSegSize;
    } else if (
      typeof rawSrvSegSize !== "number" ||
      !Number.isSafeInteger(rawSrvSegSize) ||
      rawSrvSegSize <= 0
    ) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        `invalid segment_size from server: ${String(rawSrvSegSize)}`,
        "file.put",
      );
    } else {
      srvSegSize = rawSrvSegSize;
    }
    const segSize = isSeekable ? srvSegSize : Math.min(srvSegSize, HTTP_UPLOAD_SEG_BYTES);
    if (!isSeekable && offset > 0) {
      throw new OpsletError(
        ErrorCode.BAD_REQUEST,
        "non-seekable stream upload cannot resume at non-zero offset",
        "file.put",
      );
    }

    const abortUploadBestEffort = async () => {
      if (!uploadId || this.closed || this.closeGen !== closeGen) return;
      try {
        await this.httpJsonCall(
          "DELETE",
          new URL(`${this.httpBase}/v1/file/upload/${encodeURIComponent(uploadId)}`),
          undefined,
          5000,
          "file.put",
          closeGen,
        );
      } catch {
        // best effort
      }
    };

    let nonRetryableSegErr = false;
    let capturedNonRetryableErr: unknown;
    const runNonRetryable = async <T>(fn: () => Promise<T>): Promise<T> => {
      try {
        return await fn();
      } catch (err) {
        nonRetryableSegErr = true;
        capturedNonRetryableErr = err;
        throw err;
      }
    };

    const uploadSegWithRetry = async (
      segOffset: number,
      segLen: number,
      segSha: string,
      writeBody: (
        writeChunk: (buf: Buffer) => Promise<void>,
        isStopped: () => boolean,
      ) => Promise<void>,
      seekableSource: boolean,
      maxTotal?: number,
      computeEncryptedSha?: (cipher: ChaCha20Stream) => Promise<string>,
    ): Promise<number> => {
      const segUrl = new URL(
        `${this.httpBase}/v1/file/upload/${encodeURIComponent(uploadId)}?offset=${segOffset}`,
      );
      let lastErr: unknown;
      for (let attempt = 0; attempt < HTTP_SEG_MAX_RETRIES; attempt += 1) {
        if (this.closed || this.closeGen !== closeGen) {
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.put");
        }
        if (attempt > 0) {
          await new Promise((r) => setTimeout(r, 500 * (1 << (attempt - 1))));
        }
        if (this.closed || this.closeGen !== closeGen) {
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.put");
        }
        nonRetryableSegErr = false;
        capturedNonRetryableErr = undefined;
        let resp: { statusCode: number; parsed: Record<string, unknown>; rawText: string };
        try {
          resp = await this.putHttpSegment(
            segUrl,
            segLen,
            segSha,
            writeBody,
            idleTimeoutMs,
            computeEncryptedSha,
            closeGen,
          );
        } catch (err) {
          lastErr = err;
          if (this.closed || this.closeGen !== closeGen) {
            throw err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR
              ? err
              : new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.put");
          }
          if (nonRetryableSegErr || !isRetryableHttpError(err)) {
            throw err;
          }
          if (attempt + 1 >= HTTP_SEG_MAX_RETRIES) {
            throw err;
          }
          continue;
        }
        if (nonRetryableSegErr) {
          throw capturedNonRetryableErr;
        }
        if (resp.statusCode === 200 && !resp.parsed.err) {
          const rawNewOff = resp.parsed.offset;
          if (
            rawNewOff !== undefined &&
            (typeof rawNewOff !== "number" || !Number.isSafeInteger(rawNewOff))
          ) {
            throw new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              `unexpected upload offset: expected ${segOffset + segLen}, got ${String(rawNewOff)}`,
              "file.put",
            );
          }
          const newOff = rawNewOff ?? segOffset + segLen;
          if (newOff !== segOffset + segLen) {
            throw new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              `unexpected upload offset: expected ${segOffset + segLen}, got ${newOff}`,
              "file.put",
            );
          }
          return newOff;
        }
        if (
          resp.statusCode === 409 &&
          typeof resp.parsed.offset === "number" &&
          Number.isSafeInteger(resp.parsed.offset)
        ) {
          const srvOff = resp.parsed.offset;
          if (srvOff === segOffset + segLen) {
            return srvOff;
          }
          if (
            seekableSource &&
            srvOff > segOffset &&
            (maxTotal === undefined || srvOff <= maxTotal)
          ) {
            return srvOff;
          }
          const errObj409 = (resp.parsed.err ?? {}) as Record<string, unknown>;
          const msg409 =
            typeof errObj409.msg === "string" ? errObj409.msg : "HTTP 409 segment busy";
          const oerr409 = new OpsletError(ErrorCode.CONFLICT, msg409, "file.put");
          if (attempt + 1 < HTTP_SEG_MAX_RETRIES) {
            lastErr = oerr409;
            continue;
          }
          throw oerr409;
        }
        const errObj = (resp.parsed.err ?? {}) as Record<string, unknown>;
        const code =
          typeof errObj.code === "number"
            ? errObj.code
            : resp.statusCode === 422
              ? ErrorCode.CHECKSUM_MISMATCH
              : resp.statusCode === 401
                ? ErrorCode.UNAUTHORIZED
                : ErrorCode.INTERNAL_ERROR;
        const msg =
          typeof errObj.msg === "string"
            ? errObj.msg
            : resp.statusCode === 401
              ? "unauthorized (check token and encrypt mode)"
              : `HTTP ${resp.statusCode}`;
        const oerr = new OpsletError(code, msg, "file.put");
        if (
          (resp.statusCode === 422 ||
            resp.statusCode === 408 ||
            resp.statusCode === 429 ||
            resp.statusCode >= 500) &&
          attempt + 1 < HTTP_SEG_MAX_RETRIES
        ) {
          lastErr = oerr;
          continue;
        }
        throw oerr;
      }
      throw lastErr;
    };

    let finalSize = 0;
    try {
      if (typeof localSrc === "string") {
        const fh = await fsp.open(localSrc, "r");
        try {
          const expectedSize = totalSize ?? (await fh.stat()).size;
          const ioBuf = Buffer.allocUnsafe(65536);
          while (offset < expectedSize) {
            const segLen = Math.min(segSize, expectedSize - offset);
            const curStart = offset;
            let segSha = "";
            if (!this.encrypt) {
              const h = crypto.createHash("sha256");
              let rem = segLen;
              let pos = curStart;
              while (rem > 0) {
                const { bytesRead } = await fh.read(ioBuf, 0, Math.min(ioBuf.length, rem), pos);
                if (bytesRead <= 0) {
                  throw new OpsletError(
                    ErrorCode.CONFLICT,
                    "local source file truncated during upload",
                    "file.put",
                  );
                }
                h.update(ioBuf.subarray(0, bytesRead));
                pos += bytesRead;
                rem -= bytesRead;
              }
              segSha = h.digest("hex");
            }
            const computeFileEncSha = this.encrypt
              ? async (cipher: ChaCha20Stream): Promise<string> => {
                  const h = crypto.createHash("sha256");
                  let rem = segLen;
                  let pos = curStart;
                  while (rem > 0) {
                    const { bytesRead } = await runNonRetryable(() =>
                      fh.read(ioBuf, 0, Math.min(ioBuf.length, rem), pos),
                    );
                    if (bytesRead <= 0) {
                      throw new OpsletError(
                        ErrorCode.CONFLICT,
                        "local source file truncated during upload",
                        "file.put",
                      );
                    }
                    h.update(cipher.process(ioBuf.subarray(0, bytesRead)));
                    pos += bytesRead;
                    rem -= bytesRead;
                  }
                  return h.digest("hex");
                }
              : undefined;
            offset = await uploadSegWithRetry(
              curStart,
              segLen,
              segSha,
              async (writeChunk, isStopped) => {
                let r = segLen;
                let p = curStart;
                let sent = 0;
                while (r > 0 && !isStopped()) {
                  const { bytesRead } = await runNonRetryable(() =>
                    fh.read(ioBuf, 0, Math.min(ioBuf.length, r), p),
                  );
                  if (bytesRead <= 0) {
                    throw new OpsletError(
                      ErrorCode.CONFLICT,
                      "local source file truncated during upload",
                      "file.put",
                    );
                  }
                  await writeChunk(Buffer.from(ioBuf.subarray(0, bytesRead)));
                  p += bytesRead;
                  r -= bytesRead;
                  sent += bytesRead;
                  if (opts.onProgress && !isStopped()) {
                    await runNonRetryable(async () => {
                      await opts.onProgress!(curStart + sent, expectedSize);
                    });
                  }
                }
              },
              true,
              expectedSize,
              computeFileEncSha,
            );
          }
          const stEnd = await fh.stat();
          if (
            stEnd.size !== expectedSize ||
            (mtimeMs > 0 && Math.trunc(stEnd.mtimeMs) !== mtimeMs)
          ) {
            throw new OpsletError(
              ErrorCode.CONFLICT,
              "local source file modified during upload",
              "file.put",
            );
          }
          finalSize = expectedSize;
          if (expectedSize === 0 && opts.onProgress) {
            await opts.onProgress(0, 0);
          }
        } finally {
          await fh.close();
        }
      } else if (localSrc instanceof Uint8Array) {
        const full = Buffer.isBuffer(localSrc)
          ? localSrc
          : Buffer.from(localSrc.buffer, localSrc.byteOffset, localSrc.byteLength);
        const expectedSize = full.length;
        while (offset < expectedSize) {
          const segLen = Math.min(segSize, expectedSize - offset);
          const slice = full.subarray(offset, offset + segLen);
          const segSha = this.encrypt ? "" : sha256Hex(slice);
          const curStart = offset;
          const computeMemEncSha = this.encrypt
            ? async (cipher: ChaCha20Stream): Promise<string> => {
                const h = crypto.createHash("sha256");
                for (let p = 0; p < slice.length; p += 65536) {
                  const end = Math.min(p + 65536, slice.length);
                  h.update(cipher.process(slice.subarray(p, end)));
                }
                return h.digest("hex");
              }
            : undefined;
          offset = await uploadSegWithRetry(
            curStart,
            segLen,
            segSha,
            async (writeChunk, isStopped) => {
              for (let p = 0; p < slice.length && !isStopped(); p += 65536) {
                const end = Math.min(p + 65536, slice.length);
                await writeChunk(slice.subarray(p, end));
                if (opts.onProgress && !isStopped()) {
                  await runNonRetryable(async () => {
                    await opts.onProgress!(curStart + end, expectedSize);
                  });
                }
              }
            },
            true,
            expectedSize,
            computeMemEncSha,
          );
        }
        finalSize = expectedSize;
        if (expectedSize === 0 && opts.onProgress) {
          await opts.onProgress(0, 0);
        }
      } else {
        let chunks: Buffer[] = [];
        let accLen = 0;
        const flushStreamSeg = async (buf: Buffer): Promise<void> => {
          const segSha = this.encrypt ? "" : sha256Hex(buf);
          const curStart = offset;
          const computeStreamEncSha = this.encrypt
            ? async (cipher: ChaCha20Stream): Promise<string> => {
                const h = crypto.createHash("sha256");
                for (let p = 0; p < buf.length; p += 65536) {
                  const end = Math.min(p + 65536, buf.length);
                  h.update(cipher.process(buf.subarray(p, end)));
                }
                return h.digest("hex");
              }
            : undefined;
          offset = await uploadSegWithRetry(
            curStart,
            buf.length,
            segSha,
            async (writeChunk, isStopped) => {
              for (let p = 0; p < buf.length && !isStopped(); p += 65536) {
                const end = Math.min(p + 65536, buf.length);
                await writeChunk(buf.subarray(p, end));
                if (opts.onProgress && !isStopped()) {
                  await runNonRetryable(async () => {
                    await opts.onProgress!(curStart + end, totalSize);
                  });
                }
              }
            },
            false,
            totalSize,
            computeStreamEncSha,
          );
        };
        for await (const rawChunk of localSrc) {
          const buf = Buffer.isBuffer(rawChunk)
            ? rawChunk
            : rawChunk instanceof Uint8Array
              ? Buffer.from(rawChunk.buffer, rawChunk.byteOffset, rawChunk.byteLength)
              : Buffer.from(rawChunk);
          if (buf.length === 0) continue;
          chunks.push(buf);
          accLen += buf.length;
          while (accLen >= segSize) {
            const merged = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, accLen);
            const segBuf = merged.subarray(0, segSize);
            const rest = merged.subarray(segSize);
            chunks = rest.length > 0 ? [Buffer.from(rest)] : [];
            accLen = rest.length;
            await flushStreamSeg(segBuf);
          }
        }
        if (accLen > 0) {
          const merged = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, accLen);
          await flushStreamSeg(merged);
        } else if (offset === 0 && opts.onProgress) {
          await opts.onProgress(0, 0);
        }
        finalSize = offset;
      }

      const commitBody: Record<string, unknown> = { size: finalSize };
      if (mtimeMs > 0) commitBody.mtime_ms = mtimeMs;
      const commitUrl = new URL(
        `${this.httpBase}/v1/file/upload/${encodeURIComponent(uploadId)}/commit`,
      );
      const commitResp = await this.httpJsonCall(
        "POST",
        commitUrl,
        commitBody,
        idleTimeoutMs,
        "file.put",
        closeGen,
      );
      if (commitResp.statusCode !== 200 || commitResp.parsed.err) {
        const errObj = (commitResp.parsed.err ?? {}) as Record<string, unknown>;
        throw new OpsletError(
          typeof errObj.code === "number" ? errObj.code : ErrorCode.INTERNAL_ERROR,
          typeof errObj.msg === "string" ? errObj.msg : `HTTP ${commitResp.statusCode}`,
          "file.put",
        );
      }

      const commitSize =
        typeof commitResp.parsed.size === "number" &&
        Number.isSafeInteger(commitResp.parsed.size) &&
        commitResp.parsed.size >= 0
          ? commitResp.parsed.size
          : finalSize;
      return {
        size: commitSize,
        resumeId,
      };
    } catch (err) {
      if (!opts.resumeId || (err instanceof OpsletError && err.code === ErrorCode.CONFLICT)) {
        await abortUploadBestEffort();
      }
      throw err;
    }
  }

  private async fetchHttpGetOnce(
    u: URL,
    writer: AtomicFileWriter,
    opts: {
      rangeHeader?: string;
      expectedRangeStart?: number;
      expectedTotalSize?: number;
      expectedMtimeMs?: number;
      progressBase: number;
      progressTotal?: number;
      idleTimeoutMs: number;
      onProgress?: ProgressCallback;
      closeGen?: number;
      nonRetryableState?: { value: boolean };
    },
  ): Promise<{
    status: number;
    bytesWritten: number;
    totalSize?: number;
    fileMtimeMs?: number;
  }> {
    const isHttps = u.protocol === "https:";
    const clientMod = isHttps ? https : http;
    const expectedStatus = opts.rangeHeader !== undefined ? 206 : 200;
    const closeGen = opts.closeGen ?? this.closeGen;

    if (!(opts.idleTimeoutMs > 0)) {
      throw new OpsletError(ErrorCode.TIMEOUT, "GET /v1/file timed out", "file.get");
    }

    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (this.closed || this.closeGen !== closeGen) {
        throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.get");
      }
      const signed = this.signHttpReqHeaders("GET", u, EMPTY_SHA256_HEX);
      const reqHeaders: Record<string, string> = {
        ...signed.headers,
        ...(opts.rangeHeader !== undefined ? { Range: opts.rangeHeader } : {}),
      };

      let req: http.ClientRequest | undefined;
      let resRef: http.IncomingMessage | undefined;
      let timedOut = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let rejectHeaderWait: ((err: Error) => void) | undefined;
      const resetIdle = () => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          timedOut = true;
          const err = new OpsletError(ErrorCode.TIMEOUT, "GET /v1/file timed out", "file.get");
          rejectHeaderWait?.(err);
          resRef?.destroy(err);
          req?.destroy(err);
        }, opts.idleTimeoutMs);
      };

      let earlyResErr: Error | undefined;
      let localOrCallbackErr = false;
      try {
        const res = await new Promise<http.IncomingMessage>((resolve, reject) => {
          let headerSettled = false;
          const settleResolve = (incoming: http.IncomingMessage) => {
            if (headerSettled) return;
            headerSettled = true;
            rejectHeaderWait = undefined;
            resolve(incoming);
          };
          const settleReject = (err: Error) => {
            if (headerSettled) return;
            headerSettled = true;
            rejectHeaderWait = undefined;
            reject(err);
          };
          rejectHeaderWait = settleReject;
          resetIdle();
          req = clientMod.request(
            u,
            {
              method: "GET",
              headers: reqHeaders,
              ...this.getTransportRequestOpts(isHttps, "file.get"),
            },
            (incoming) => {
              if (timedOut || headerSettled) {
                incoming.on("error", () => {});
                incoming.destroy();
                return;
              }
              resRef = incoming;
              resetIdle();
              incoming.on("error", (err) => {
                earlyResErr = err;
              });
              settleResolve(incoming);
            },
          );
          req.on("error", settleReject);
          req.end();
        });
        if (timedOut) {
          throw new OpsletError(ErrorCode.TIMEOUT, "GET /v1/file timed out", "file.get");
        }
        if (earlyResErr) {
          throw earlyResErr;
        }

        const status = res.statusCode ?? 0;
        if (status !== expectedStatus) {
          const errChunks: Buffer[] = [];
          let errLen = 0;
          let errTruncated = false;
          for await (const chunk of res) {
            resetIdle();
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            const take = Math.min(buf.length, MAX_ERR_BODY_BYTES - errLen);
            if (take > 0) {
              errChunks.push(take === buf.length ? buf : buf.subarray(0, take));
              errLen += take;
            }
            if (errLen >= MAX_ERR_BODY_BYTES && buf.length > take) {
              errTruncated = true;
              res.destroy();
              break;
            }
          }
          if (timedOut) {
            throw new OpsletError(ErrorCode.TIMEOUT, "GET /v1/file timed out", "file.get");
          }
          if (errTruncated) {
            throw new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              `GET /v1/file error response exceeds max size (HTTP ${status})`,
              "file.get",
            );
          }
          if (!res.complete) {
            throw new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              `truncated HTTP error response (HTTP ${status})`,
              "file.get",
            );
          }
          const errBuf = Buffer.concat(errChunks);
          const respCheck = this.checkSignedHttpResponse(
            status,
            "GET",
            signed.reqPath,
            signed.rawQuery,
            signed.reqNonce,
            res.headers,
            sha256Hex(errBuf),
            "file.get",
            attempt === 0,
          );
          if (respCheck.retrySkew) {
            continue;
          }
          if (status === 413 && opts.rangeHeader === undefined) {
            return { status: 413, bytesWritten: 0 };
          }
          if (opts.rangeHeader !== undefined && status === 416) {
            throw new OpsletError(ErrorCode.BAD_REQUEST, "range not satisfiable", "file.get");
          }
          const plainErr = this.decryptRespBody(
            errBuf,
            signed.reqNonce,
            respCheck.respNonce,
            "file.get",
          );
          const text = plainErr.toString("utf8");
          try {
            const parsed = JSON.parse(text) as Record<string, unknown>;
            const errObj = (parsed.err ?? {}) as Record<string, unknown>;
            throw new OpsletError(
              typeof errObj.code === "number"
                ? errObj.code
                : status === 401
                  ? ErrorCode.UNAUTHORIZED
                  : ErrorCode.INTERNAL_ERROR,
              typeof errObj.msg === "string"
                ? errObj.msg
                : status === 401
                  ? "unauthorized (check token and encrypt mode)"
                  : `HTTP ${status}`,
              "file.get",
            );
          } catch (err) {
            if (err instanceof OpsletError) throw err;
            if (status === 401) {
              throw new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", "file.get");
            }
            throw new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              `GET /v1/file HTTP ${status}`,
              "file.get",
            );
          }
        }

        const headerCheck = this.checkSignedHttpResponse(
          status,
          "GET",
          signed.reqPath,
          signed.rawQuery,
          signed.reqNonce,
          res.headers,
          undefined,
          "file.get",
          false,
        );

        const rawCl = res.headers["content-length"];
        const cl = Array.isArray(rawCl) ? rawCl[0] : rawCl;
        const expectedLen = cl && /^\d+$/.test(cl) ? Number(cl) : undefined;

        let totalSize: number | undefined = expectedLen;
        let expectedRangeLen: number | undefined;
        if (opts.rangeHeader !== undefined) {
          const rawCr = res.headers["content-range"];
          const cr = Array.isArray(rawCr) ? rawCr[0] : rawCr;
          const m = cr ? /^bytes\s+(\d+)-(\d+)\/(\d+)$/i.exec(cr.trim()) : null;
          if (!m) {
            res.destroy();
            throw new OpsletError(
              ErrorCode.INTERNAL_ERROR,
              "invalid Content-Range in HTTP 206 response",
              "file.get",
            );
          }
          const crStart = Number(m[1]);
          const crEnd = Number(m[2]);
          const crTotal = Number(m[3]);
          if (
            !Number.isSafeInteger(crStart) ||
            !Number.isSafeInteger(crEnd) ||
            !Number.isSafeInteger(crTotal) ||
            crStart > crEnd ||
            crEnd >= crTotal ||
            (opts.expectedRangeStart !== undefined && crStart !== opts.expectedRangeStart)
          ) {
            res.destroy();
            throw new OpsletError(
              ErrorCode.CHECKSUM_MISMATCH,
              `unexpected Content-Range in HTTP 206 response: ${cr}`,
              "file.get",
            );
          }
          if (opts.expectedTotalSize !== undefined && crTotal !== opts.expectedTotalSize) {
            res.destroy();
            throw new OpsletError(
              ErrorCode.CONFLICT,
              "remote file size changed during ranged download",
              "file.get",
            );
          }
          totalSize = crTotal;
          expectedRangeLen = crEnd - crStart + 1;
          if (expectedLen !== undefined && expectedLen !== expectedRangeLen) {
            res.destroy();
            throw new OpsletError(
              ErrorCode.CHECKSUM_MISMATCH,
              `Content-Length (${expectedLen}) does not match Content-Range (${expectedRangeLen})`,
              "file.get",
            );
          }
        }

        const rawMtime = res.headers["x-file-mtime"];
        const mtimeStr = Array.isArray(rawMtime) ? rawMtime[0] : rawMtime;
        const fileMtimeMs =
          mtimeStr && /^\d+$/.test(mtimeStr.trim()) ? Number(mtimeStr.trim()) : undefined;
        if (
          opts.expectedMtimeMs !== undefined &&
          fileMtimeMs !== undefined &&
          fileMtimeMs !== opts.expectedMtimeMs
        ) {
          res.destroy();
          throw new OpsletError(
            ErrorCode.CONFLICT,
            "remote file modified during ranged download",
            "file.get",
          );
        }

        const expectedChunkSha = headerCheck.contentSha256;
        const bodyHash = expectedChunkSha ? crypto.createHash("sha256") : undefined;
        let rxCipher: ChaCha20Stream | undefined;
        if (this.encrypt) {
          if (!headerCheck.respNonce) {
            res.destroy();
            throw new OpsletError(ErrorCode.UNAUTHORIZED, "missing HTTP response nonce", "file.get");
          }
          const { key, nonce } = deriveHttpRespKey(
            this.getToken(),
            "",
            signed.reqNonce,
            headerCheck.respNonce,
          );
          try {
            rxCipher = new ChaCha20Stream(key, nonce);
          } finally {
            key.fill(0);
            nonce.fill(0);
          }
        }
        const maxExpectedLen = expectedLen ?? expectedRangeLen;
        let received = 0;

        for await (const chunk of res) {
          resetIdle();
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (buf.length > 0) {
            if (maxExpectedLen !== undefined && received + buf.length > maxExpectedLen) {
              res.destroy();
              throw new OpsletError(
                ErrorCode.CHECKSUM_MISMATCH,
                `HTTP download exceeded expected length (${maxExpectedLen} bytes)`,
                "file.get",
              );
            }
            bodyHash?.update(buf);
            const plainBuf = rxCipher ? rxCipher.process(buf) : buf;
            try {
              await writer.write(plainBuf);
            } catch (writeErr) {
              localOrCallbackErr = true;
              throw writeErr;
            }
            received += buf.length;
            if (opts.onProgress) {
              try {
                await opts.onProgress(opts.progressBase + received, opts.progressTotal ?? totalSize);
              } catch (cbErr) {
                localOrCallbackErr = true;
                throw cbErr;
              }
            }
          }
        }
        if (timedOut) {
          throw new OpsletError(ErrorCode.TIMEOUT, "GET /v1/file timed out", "file.get");
        }
        if (!res.complete) {
          throw new OpsletError(
            ErrorCode.CHECKSUM_MISMATCH,
            "truncated HTTP download: premature stream close",
            "file.get",
          );
        }
        if (expectedLen !== undefined && received !== expectedLen) {
          throw new OpsletError(
            ErrorCode.CHECKSUM_MISMATCH,
            `truncated HTTP download: expected ${expectedLen} bytes, got ${received}`,
            "file.get",
          );
        }
        if (expectedRangeLen !== undefined && received !== expectedRangeLen) {
          throw new OpsletError(
            ErrorCode.CHECKSUM_MISMATCH,
            `ranged HTTP download length mismatch: expected ${expectedRangeLen} bytes, got ${received}`,
            "file.get",
          );
        }
        if (bodyHash && expectedChunkSha) {
          const actualSha = bodyHash.digest("hex");
          if (!ctEqual(actualSha, expectedChunkSha)) {
            throw new OpsletError(
              ErrorCode.CHECKSUM_MISMATCH,
              "GET /v1/file chunk SHA-256 mismatch",
              "file.get",
            );
          }
        }
        return { status, bytesWritten: received, totalSize, fileMtimeMs };
      } catch (err) {
        resRef?.destroy();
        req?.destroy();
        if (localOrCallbackErr) {
          if (opts.nonRetryableState) {
            opts.nonRetryableState.value = true;
          }
          throw err;
        }
        if (timedOut) {
          throw new OpsletError(ErrorCode.TIMEOUT, "GET /v1/file timed out", "file.get");
        }
        if (this.closed || this.closeGen !== closeGen) {
          throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.get");
        }
        if (err instanceof OpsletError) {
          throw err;
        }
        const msg = (err as Error).message || String(err);
        if (
          msg.toLowerCase().includes("terminated") ||
          msg.toLowerCase().includes("premature") ||
          msg.toLowerCase().includes("aborted")
        ) {
          throw new OpsletError(
            ErrorCode.CHECKSUM_MISMATCH,
            `truncated HTTP download: ${msg}`,
            "file.get",
          );
        }
        throw err;
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
    throw new OpsletError(ErrorCode.UNAUTHORIZED, "unauthorized (check token and encrypt mode)", "file.get");
  }

  async getFile(
    remotePath: string,
    localDst: FileTarget,
    onProgress?: ProgressCallback,
    timeoutMs?: number,
    rangeHeader?: string,
  ): Promise<FileTransferResult> {
    const closeGen = this.closeGen;
    const u = new URL(`${this.httpBase}/v1/file?path=${encodeURIComponent(remotePath)}`);
    const idleTimeoutMs = timeoutMs ?? Math.max(this.defaultTimeoutMs, 30000);
    const writer = AtomicFileWriter.deferred(localDst);

    try {
      const first = await this.fetchHttpGetOnce(u, writer, {
        rangeHeader,
        progressBase: 0,
        idleTimeoutMs,
        onProgress,
        closeGen,
      });
      if (first.status !== 413) {
        if (first.bytesWritten === 0 && onProgress) {
          await onProgress(0, first.totalSize ?? 0);
        }
        return await writer.commit();
      }

      let offset = 0;
      let totalSize: number | undefined;
      let expectedMtimeMs: number | undefined;
      while (totalSize === undefined || offset < totalSize) {
        const reqEnd =
          totalSize !== undefined
            ? Math.min(offset + HTTP_GET_RANGE_BYTES - 1, totalSize - 1)
            : offset + HTTP_GET_RANGE_BYTES - 1;
        const rngHdr = `bytes=${offset}-${reqEnd}`;
        let got:
          | { status: number; bytesWritten: number; totalSize?: number; fileMtimeMs?: number }
          | undefined;
        let lastErr: unknown;
        const maxRangeAttempts = writer.isSeekable ? HTTP_SEG_MAX_RETRIES : 1;
        for (let attempt = 0; attempt < maxRangeAttempts; attempt += 1) {
          if (this.closed || this.closeGen !== closeGen) {
            throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.get");
          }
          if (attempt > 0) {
            await new Promise((r) => setTimeout(r, 500 * (1 << (attempt - 1))));
            if (this.closed || this.closeGen !== closeGen) {
              throw new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.get");
            }
            if (writer.isSeekable) {
              await writer.truncateAndSeek(offset);
            }
          }
          const nonRetryableState = { value: false };
          try {
            got = await this.fetchHttpGetOnce(u, writer, {
              rangeHeader: rngHdr,
              expectedRangeStart: offset,
              expectedTotalSize: totalSize,
              expectedMtimeMs,
              progressBase: offset,
              progressTotal: totalSize,
              idleTimeoutMs,
              onProgress,
              closeGen,
              nonRetryableState,
            });
            break;
          } catch (err) {
            lastErr = err;
            if (this.closed || this.closeGen !== closeGen) {
              throw err instanceof OpsletError && err.code === ErrorCode.INTERNAL_ERROR
                ? err
                : new OpsletError(ErrorCode.INTERNAL_ERROR, "HTTP transport closed", "file.get");
            }
            if (
              attempt + 1 >= maxRangeAttempts ||
              writer.isClosed ||
              nonRetryableState.value ||
              !isRetryableHttpError(err)
            ) {
              throw err;
            }
          }
        }
        if (!got) {
          throw lastErr;
        }
        if (totalSize === undefined) {
          totalSize = got.totalSize;
        }
        if (expectedMtimeMs === undefined && got.fileMtimeMs !== undefined) {
          expectedMtimeMs = got.fileMtimeMs;
        }
        if (got.bytesWritten === 0) {
          if (totalSize !== undefined && offset < totalSize) {
            throw new OpsletError(
              ErrorCode.CHECKSUM_MISMATCH,
              `ranged download stopped prematurely at ${offset}/${totalSize}`,
              "file.get",
            );
          }
          break;
        }
        offset += got.bytesWritten;
      }
      return await writer.commit();
    } catch (err) {
      await writer.abort();
      throw err;
    }
  }
}
