// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

export const SEC_MAGIC = Buffer.from("OS", "ascii");
export const SEC_VER_ALG = 0x11;
export const SEC_HDR_SIZE = 20;
export const SEC_MAC_SIZE = 16;
export const SEC_OVERHEAD = SEC_HDR_SIZE + SEC_MAC_SIZE; // 36
export const SEC_NONCE_SIZE = 16;
export const SEC_KEY_SIZE = 32;
export const SEC_MAX_NODE_ID_LEN = 127;

export const EMPTY_SHA256_HEX =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
export const HTTP_SCHEME = "OPSLET-HMAC-SHA256";

export const HTTP_WINDOW_MS = 300_000;
export const NONCE_TTL_MS = 600_000;
export const PENDING_TTL_MS = 15_000;
export const HANDSHAKE_TIMEOUT_MS = 5_000;
export const REKEY_SEQ = 1n << 63n;

export enum RecType {
  AUTH_INIT = 0x01,
  AUTH_RESP = 0x02,
  AUTH_RESET = 0x03,
  DATA_CTRL = 0x04,
  DATA_FRAME = 0x05,
}

export enum HttpVerifyStatus {
  OK = 0,
  ERR_FORMAT = -1,
  ERR_SIG = -2,
  ERR_SKEW = -3,
  ERR_REPLAY = -4,
  ERR_BODY_HASH = -5,
}

export function wallMs(): number {
  return Date.now();
}

export function monoMs(): number {
  return Math.floor(performance.now());
}

export function adjustedWallMs(clockOffsetMs: number): number {
  const val = wallMs() + Math.trunc(clockOffsetMs);
  return val > 0 ? val : 0;
}

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  if (typeof data === "string") {
    if (!data) return EMPTY_SHA256_HEX;
    return crypto.createHash("sha256").update(data, "utf8").digest("hex");
  }
  if (data.byteLength === 0) return EMPTY_SHA256_HEX;
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function hmacSha256(key: Buffer | Uint8Array, msg: Buffer | Uint8Array): Buffer {
  return crypto.createHmac("sha256", key).update(msg).digest();
}

export function ctEqual(a: Buffer | Uint8Array | string, b: Buffer | Uint8Array | string): boolean {
  const ba = typeof a === "string" ? Buffer.from(a, "utf8") : Buffer.from(a.buffer, a.byteOffset, a.byteLength);
  const bb = typeof b === "string" ? Buffer.from(b, "utf8") : Buffer.from(b.buffer, b.byteOffset, b.byteLength);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function hkdfExtract(salt: Buffer, ikm: Buffer): Buffer {
  const s = salt.length > 0 ? salt : Buffer.alloc(32, 0);
  return hmacSha256(s, ikm);
}

export function hkdfExpand(prk: Buffer, info: Buffer, length: number): Buffer {
  if (length < 0 || length > 255 * 32) {
    throw new Error("invalid HKDF output length");
  }
  const chunks: Buffer[] = [];
  let produced = 0;
  let t: Buffer = Buffer.alloc(0);
  let counter = 1;
  while (produced < length) {
    const input = Buffer.concat([t, info, Buffer.from([counter])]);
    t = hmacSha256(prk, input);
    chunks.push(t);
    produced += t.length;
    counter += 1;
  }
  return Buffer.concat(chunks, produced).subarray(0, length);
}

export function deriveSessionKeys(
  sk: string | Buffer,
  nonceInit: Buffer,
  nonceResp: Buffer,
  channelId: string,
): { sid: bigint; kC2a: Buffer; kA2c: Buffer } {
  if (nonceInit.length !== SEC_NONCE_SIZE || nonceResp.length !== SEC_NONCE_SIZE) {
    throw new Error("invalid handshake nonce length");
  }
  const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
  if (skBytes.length === 0) {
    throw new Error("empty secret key");
  }
  const prk = hkdfExtract(Buffer.concat([nonceInit, nonceResp]), skBytes);
  const info = Buffer.from(`opslet-sec-v1|${channelId}`, "utf8");
  const okm = hkdfExpand(prk, info, 72);
  let sid = okm.readBigUInt64BE(0);
  if (sid === 0n) sid = 1n;
  return {
    sid,
    kC2a: Buffer.from(okm.subarray(8, 40)),
    kA2c: Buffer.from(okm.subarray(40, 72)),
  };
}

export function isValidNodeId(id: string): boolean {
  if (typeof id !== "string" || id.length < 1 || id.length > SEC_MAX_NODE_ID_LEN) {
    return false;
  }
  for (let i = 0; i < id.length; i += 1) {
    const c = id.charCodeAt(i);
    const ok =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 ||
      c === 95 ||
      c === 46 ||
      c === 58;
    if (!ok) return false;
  }
  return true;
}

export const MAX_CTRL_ID_LEN = 64;
export const MAX_MQTT_PREFIX_LEN = 127;

/**
 * Validate a controller instance identifier: 1..64 bytes of `[A-Za-z0-9._-]`.
 * This charset is safe as a single MQTT topic level (no `/`, `+`, `#`, `:` or spaces).
 */
export function isValidCtrlId(id: string): boolean {
  if (typeof id !== "string" || id.length < 1 || id.length > MAX_CTRL_ID_LEN) {
    return false;
  }
  for (let i = 0; i < id.length; i += 1) {
    const c = id.charCodeAt(i);
    const ok =
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 ||
      c === 95 ||
      c === 46;
    if (!ok) return false;
  }
  return true;
}

/**
 * Validate an MQTT topic prefix: 1..127 visible ASCII bytes, no leading/trailing
 * slash, no `//`, and no `+` / `#` wildcards. Internal single slashes are allowed.
 */
export function isValidMqttPrefix(prefix: string): boolean {
  if (typeof prefix !== "string" || prefix.length < 1 || prefix.length > MAX_MQTT_PREFIX_LEN) {
    return false;
  }
  for (let i = 0; i < prefix.length; i += 1) {
    const c = prefix.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
    if (c === 43 || c === 35) return false; // '+' / '#'
  }
  if (prefix.startsWith("/") || prefix.endsWith("/") || prefix.includes("//")) {
    return false;
  }
  return true;
}

export function isLowerHex(s: string, expectedLen: number): boolean {
  if (s.length !== expectedLen) return false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    const isDigit = c >= 48 && c <= 57;
    const isLowerAF = c >= 97 && c <= 102;
    if (!isDigit && !isLowerAF) return false;
  }
  return true;
}

export function parseU64Strict(s: string | null | undefined): number | null {
  if (!s || s.length > 20) return null;
  if (s.length > 1 && s.charCodeAt(0) === 48) return null;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return null;
  }
  const big = BigInt(s);
  if (big < 0n || big > 0xffffffffffffffffn) return null;
  const num = Number(big);
  if (!Number.isSafeInteger(num)) {
    // Timestamps in ms fit safely in IEEE 754 doubles (< 2^53)
    return null;
  }
  return num;
}

export function parseAuthSig(hdrVal: string | null | undefined): string | null {
  if (!hdrVal) return null;
  const prefix = `${HTTP_SCHEME} `;
  if (!hdrVal.startsWith(prefix)) return null;
  const sig = hdrVal.slice(prefix.length);
  return isLowerHex(sig, 64) ? sig : null;
}

export function genNonceHex(): string {
  return crypto.randomBytes(SEC_NONCE_SIZE).toString("hex");
}

// =========================================================================
// HTTP Bidirectional Signing & Nonce Cache
// =========================================================================

function assertCanonicalField(name: string, val: string): void {
  if (/[\r\n\0]/.test(val)) {
    throw new Error(`invalid ${name}: contains CR/LF/NUL`);
  }
}

export function signHttpReq(
  sk: string | Buffer,
  method: string,
  path: string,
  rawQuery: string,
  nodeId: string,
  reqTs: number,
  reqNonceHex: string,
  contentSha256Hex: string,
): string {
  const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
  if (skBytes.length === 0) {
    throw new Error("sk must be non-empty");
  }
  if (!method) {
    throw new Error("method must be non-empty");
  }
  if (!path) {
    throw new Error("path must be non-empty");
  }
  assertCanonicalField("method", method);
  assertCanonicalField("path", path);
  assertCanonicalField("rawQuery", rawQuery);
  assertCanonicalField("nodeId", nodeId);
  if (!Number.isFinite(reqTs) || reqTs < 0 || !Number.isSafeInteger(Math.trunc(reqTs))) {
    throw new Error("invalid reqTs");
  }
  if (!isLowerHex(reqNonceHex, 32)) {
    throw new Error("invalid reqNonceHex: expected 32 lowercase hex chars");
  }
  if (!isLowerHex(contentSha256Hex, 64)) {
    throw new Error("invalid contentSha256Hex: expected 64 lowercase hex chars");
  }
  const canonical = Buffer.from(
    [
      "opslet-http-req-v1",
      method.toUpperCase(),
      path,
      rawQuery,
      nodeId,
      String(Math.trunc(reqTs)),
      reqNonceHex,
      contentSha256Hex,
    ].join("\n"),
    "utf8",
  );
  return hmacSha256(skBytes, canonical).toString("hex");
}

export function signHttpResp(
  sk: string | Buffer,
  httpStatus: number,
  method: string,
  path: string,
  rawQuery: string,
  nodeId: string,
  reqNonceHex: string,
  respTs: number,
  respNonceHex: string,
  contentSha256Hex: string,
): string {
  const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
  if (skBytes.length === 0) {
    throw new Error("sk must be non-empty");
  }
  if (!Number.isInteger(httpStatus) || httpStatus < 100 || httpStatus > 999) {
    throw new Error("httpStatus must be an integer between 100 and 999");
  }
  if (!method) {
    throw new Error("method must be non-empty");
  }
  if (!path) {
    throw new Error("path must be non-empty");
  }
  assertCanonicalField("method", method);
  assertCanonicalField("path", path);
  assertCanonicalField("rawQuery", rawQuery);
  assertCanonicalField("nodeId", nodeId);
  if (!isLowerHex(reqNonceHex, 32)) {
    throw new Error("invalid reqNonceHex: expected 32 lowercase hex chars");
  }
  if (!Number.isFinite(respTs) || respTs < 0 || !Number.isSafeInteger(Math.trunc(respTs))) {
    throw new Error("invalid respTs");
  }
  if (!isLowerHex(respNonceHex, 32)) {
    throw new Error("invalid respNonceHex: expected 32 lowercase hex chars");
  }
  if (!isLowerHex(contentSha256Hex, 64)) {
    throw new Error("invalid contentSha256Hex: expected 64 lowercase hex chars");
  }
  const canonical = Buffer.from(
    [
      "opslet-http-resp-v1",
      String(Math.trunc(httpStatus)),
      method.toUpperCase(),
      path,
      rawQuery,
      nodeId,
      reqNonceHex,
      String(Math.trunc(respTs)),
      respNonceHex,
      contentSha256Hex,
    ].join("\n"),
    "utf8",
  );
  return hmacSha256(skBytes, canonical).toString("hex");
}

export interface HttpReqContext {
  method: string;
  path: string;
  rawQuery: string;
  nodeId: string;
  reqNonce: string;
  reqContentSha256: string;
  reqTs: number;
  sk: string;
}

interface NonceEntry {
  reqTsMs: number;
  expiresMs: number;
}

interface NonceFloor {
  minReqTsMs: number;
  floorExpiresMs: number;
}

export class HttpNonceCache {
  private readonly maxEntries: number;
  private readonly maxPerScope: number;
  private readonly maxFloors: number;
  private readonly ttlMs: number;
  private readonly scopes = new Map<string, Map<string, NonceEntry>>();
  private readonly floors = new Map<string, NonceFloor>();
  private totalEntries = 0;

  constructor(maxEntries = 16384, ttlMs = NONCE_TTL_MS, maxPerScope = 1024, maxFloors?: number) {
    this.maxEntries = Math.max(64, Math.trunc(maxEntries));
    this.maxPerScope = Math.max(64, Math.min(this.maxEntries, Math.trunc(maxPerScope)));
    this.ttlMs = Math.max(1000, Math.trunc(ttlMs));
    this.maxFloors =
      maxFloors === undefined ? this.maxEntries : Math.max(1, Math.trunc(maxFloors));
  }

  private pruneExpiredFloors(now: number): void {
    for (const [sk, fl] of this.floors) {
      if (now >= fl.floorExpiresMs) {
        this.floors.delete(sk);
      }
    }
  }

  private pruneScopeEntries(scopeKey: string, entries: Map<string, NonceEntry>, now: number): void {
    for (const [k, entry] of entries) {
      if (entry.expiresMs <= now) {
        entries.delete(k);
        this.totalEntries--;
      } else {
        break;
      }
    }
    if (entries.size === 0) {
      this.scopes.delete(scopeKey);
    }
  }

  private findOldestEntry(entries: Map<string, NonceEntry>): { key: string; entry: NonceEntry } | null {
    let victimKey: string | undefined;
    let victimEntry: NonceEntry | undefined;
    for (const [k, entry] of entries) {
      if (
        !victimEntry ||
        entry.reqTsMs < victimEntry.reqTsMs ||
        (entry.reqTsMs === victimEntry.reqTsMs && entry.expiresMs < victimEntry.expiresMs)
      ) {
        victimKey = k;
        victimEntry = entry;
      }
    }
    return victimKey !== undefined && victimEntry ? { key: victimKey, entry: victimEntry } : null;
  }

  private canEvictVictim(
    victimScope: string,
    victimEntry: NonceEntry,
    incomingScope: string,
    incomingReqTs: number,
    serverWallMs: number,
    floorsFull: boolean,
  ): boolean {
    if (serverWallMs > 0 && victimEntry.reqTsMs >= serverWallMs) {
      return false;
    }
    if (victimScope === incomingScope && incomingReqTs <= victimEntry.reqTsMs) {
      return false;
    }
    if (floorsFull && !this.floors.has(victimScope)) {
      return false;
    }
    return true;
  }

  private evictEntryAndUpdateFloor(
    victimScope: string,
    entries: Map<string, NonceEntry>,
    victimKey: string,
    victimEntry: NonceEntry,
  ): void {
    entries.delete(victimKey);
    this.totalEntries--;
    if (entries.size === 0) {
      this.scopes.delete(victimScope);
    }

    const newFloor = victimEntry.reqTsMs + 1;
    const existing = this.floors.get(victimScope);
    if (existing) {
      if (newFloor > existing.minReqTsMs) {
        existing.minReqTsMs = newFloor;
      }
      if (victimEntry.expiresMs > existing.floorExpiresMs) {
        existing.floorExpiresMs = victimEntry.expiresMs;
      }
    } else {
      this.floors.set(victimScope, {
        minReqTsMs: newFloor,
        floorExpiresMs: victimEntry.expiresMs,
      });
    }
  }

  checkAndAdd(
    scopeKey: string,
    nonceHex: string,
    reqTsMs?: number,
    nowMonoMs?: number,
    serverWallMs?: number,
  ): boolean {
    const now = nowMonoMs ?? monoMs();
    const wall = serverWallMs !== undefined ? Math.trunc(serverWallMs) : wallMs();
    const reqTs = reqTsMs !== undefined ? Math.trunc(reqTsMs) : wall;

    const fl = this.floors.get(scopeKey);
    if (fl) {
      if (now >= fl.floorExpiresMs) {
        this.floors.delete(scopeKey);
      } else if (reqTs < fl.minReqTsMs) {
        return false;
      }
    }

    let entries = this.scopes.get(scopeKey);
    if (entries) {
      this.pruneScopeEntries(scopeKey, entries, now);
      entries = this.scopes.get(scopeKey);
    }
    if (entries) {
      const existing = entries.get(nonceHex);
      if (existing !== undefined) {
        if (existing.expiresMs > now) {
          return false;
        }
        entries.delete(nonceHex);
        this.totalEntries--;
        if (entries.size === 0) {
          this.scopes.delete(scopeKey);
          entries = undefined;
        }
      }
    }

    if (entries && entries.size >= this.maxPerScope) {
      if (this.floors.size >= this.maxFloors) {
        this.pruneExpiredFloors(now);
      }
      const floorsFull = this.floors.size >= this.maxFloors;
      const oldest = this.findOldestEntry(entries);
      if (
        !oldest ||
        !this.canEvictVictim(scopeKey, oldest.entry, scopeKey, reqTs, wall, floorsFull)
      ) {
        return false;
      }
      this.evictEntryAndUpdateFloor(scopeKey, entries, oldest.key, oldest.entry);
      entries = this.scopes.get(scopeKey);
    }

    if (this.totalEntries >= this.maxEntries) {
      // First purge expired entries across other scopes
      for (const [sk, st] of Array.from(this.scopes.entries())) {
        if (sk === scopeKey) continue;
        this.pruneScopeEntries(sk, st, now);
      }
      if (this.totalEntries >= this.maxEntries) {
        if (this.floors.size >= this.maxFloors) {
          this.pruneExpiredFloors(now);
        }
        const floorsFull = this.floors.size >= this.maxFloors;
        let bestScope: string | undefined;
        let bestEntries: Map<string, NonceEntry> | undefined;
        let bestVictim: { key: string; entry: NonceEntry } | undefined;
        for (const [sk, st] of this.scopes) {
          if (st.size === 0) continue;
          if (floorsFull && !this.floors.has(sk)) continue;
          const oldest = this.findOldestEntry(st);
          if (!oldest) continue;
          if (!this.canEvictVictim(sk, oldest.entry, scopeKey, reqTs, wall, floorsFull)) {
            continue;
          }
          if (
            !bestEntries ||
            !bestVictim ||
            st.size > bestEntries.size ||
            (st.size === bestEntries.size &&
              (oldest.entry.reqTsMs < bestVictim.entry.reqTsMs ||
                (oldest.entry.reqTsMs === bestVictim.entry.reqTsMs &&
                  oldest.entry.expiresMs < bestVictim.entry.expiresMs)))
          ) {
            bestScope = sk;
            bestEntries = st;
            bestVictim = oldest;
          }
        }
        if (!bestScope || !bestEntries || !bestVictim) {
          return false;
        }
        this.evictEntryAndUpdateFloor(bestScope, bestEntries, bestVictim.key, bestVictim.entry);
        entries = this.scopes.get(scopeKey);
      }
    }

    if (!entries) {
      entries = new Map<string, NonceEntry>();
      this.scopes.set(scopeKey, entries);
    }
    entries.set(nonceHex, { reqTsMs: reqTs, expiresMs: now + this.ttlMs });
    this.totalEntries++;
    return true;
  }
}

export function buildHttpReqHeaders(
  sk: string,
  method: string,
  path: string,
  rawQuery: string,
  nodeId: string,
  contentSha256Hex: string,
  reqTs: number,
  reqNonceHex?: string,
): { headers: Record<string, string>; nonce: string } {
  const nonce = reqNonceHex ?? genNonceHex();
  const sig = signHttpReq(sk, method, path, rawQuery, nodeId, reqTs, nonce, contentSha256Hex);
  const headers: Record<string, string> = {
    Authorization: `${HTTP_SCHEME} ${sig}`,
    "X-Opslet-Ts": String(Math.trunc(reqTs)),
    "X-Opslet-Nonce": nonce,
    "X-Opslet-Content-Sha256": contentSha256Hex,
  };
  if (nodeId) {
    headers["X-Node-Id"] = nodeId;
  }
  return { headers, nonce };
}

export function buildHttpRespHeaders(
  reqCtx: HttpReqContext,
  httpStatus: number,
  contentSha256Hex: string,
  opts: { respTs?: number; includeServerTs?: boolean } = {},
): Record<string, string> {
  const ts = opts.respTs !== undefined ? Math.trunc(opts.respTs) : wallMs();
  const nonce = genNonceHex();
  const sig = signHttpResp(
    reqCtx.sk,
    httpStatus,
    reqCtx.method,
    reqCtx.path,
    reqCtx.rawQuery,
    reqCtx.nodeId,
    reqCtx.reqNonce,
    ts,
    nonce,
    contentSha256Hex,
  );
  const headers: Record<string, string> = {
    "X-Opslet-Ts": String(ts),
    "X-Opslet-Nonce": nonce,
    "X-Opslet-Content-Sha256": contentSha256Hex,
    "X-Opslet-Sig": `${HTTP_SCHEME} ${sig}`,
  };
  if (opts.includeServerTs) {
    headers["X-Opslet-Server-Ts"] = String(ts);
  }
  return headers;
}

export function verifyHttpReq(
  sk: string,
  method: string,
  path: string,
  rawQuery: string,
  nodeId: string,
  hdrAuth: string | null | undefined,
  hdrTs: string | null | undefined,
  hdrNonce: string | null | undefined,
  hdrContentSha256: string | null | undefined,
  opts: {
    actualBodySha256Hex?: string;
    serverWallMs?: number;
    serverMonoMs?: number;
    nonceCache?: HttpNonceCache;
    scopeKey?: string;
  } = {},
): { status: HttpVerifyStatus; ctx: HttpReqContext | null } {
  if (!sk) {
    return { status: HttpVerifyStatus.ERR_FORMAT, ctx: null };
  }
  const providedSig = parseAuthSig(hdrAuth);
  const reqTs = parseU64Strict(hdrTs);
  if (
    providedSig === null ||
    reqTs === null ||
    !hdrNonce ||
    !isLowerHex(hdrNonce, 32) ||
    !hdrContentSha256 ||
    !isLowerHex(hdrContentSha256, 64)
  ) {
    return { status: HttpVerifyStatus.ERR_FORMAT, ctx: null };
  }

  let expectedSig: string;
  try {
    expectedSig = signHttpReq(
      sk,
      method,
      path,
      rawQuery,
      nodeId,
      reqTs,
      hdrNonce,
      hdrContentSha256,
    );
  } catch {
    return { status: HttpVerifyStatus.ERR_FORMAT, ctx: null };
  }
  if (!ctEqual(providedSig, expectedSig)) {
    return { status: HttpVerifyStatus.ERR_SIG, ctx: null };
  }

  const ctx: HttpReqContext = {
    method: method.toUpperCase(),
    path,
    rawQuery,
    nodeId,
    reqNonce: hdrNonce,
    reqContentSha256: hdrContentSha256,
    reqTs,
    sk,
  };

  const nowW = opts.serverWallMs !== undefined ? Math.trunc(opts.serverWallMs) : wallMs();
  if (Math.abs(nowW - reqTs) > HTTP_WINDOW_MS) {
    return { status: HttpVerifyStatus.ERR_SKEW, ctx };
  }

  if (opts.nonceCache) {
    const scope = opts.scopeKey || nodeId;
    if (!opts.nonceCache.checkAndAdd(scope, hdrNonce, reqTs, opts.serverMonoMs, nowW)) {
      return { status: HttpVerifyStatus.ERR_REPLAY, ctx };
    }
  }

  if (opts.actualBodySha256Hex !== undefined) {
    if (
      !isLowerHex(opts.actualBodySha256Hex, 64) ||
      !ctEqual(opts.actualBodySha256Hex, hdrContentSha256)
    ) {
      return { status: HttpVerifyStatus.ERR_BODY_HASH, ctx };
    }
  }

  return { status: HttpVerifyStatus.OK, ctx };
}

export function verifyHttpResp(
  sk: string,
  httpStatus: number,
  method: string,
  path: string,
  rawQuery: string,
  nodeId: string,
  reqNonceHex: string,
  hdrSig: string | null | undefined,
  hdrTs: string | null | undefined,
  hdrNonce: string | null | undefined,
  hdrContentSha256: string | null | undefined,
  opts: { actualBodySha256Hex?: string } = {},
): { ok: boolean; respTs: number | null; contentSha256: string | null } {
  const providedSig = parseAuthSig(hdrSig);
  const respTs = parseU64Strict(hdrTs);
  if (
    !sk ||
    providedSig === null ||
    respTs === null ||
    !hdrNonce ||
    !isLowerHex(hdrNonce, 32) ||
    !hdrContentSha256 ||
    !isLowerHex(hdrContentSha256, 64)
  ) {
    return { ok: false, respTs: null, contentSha256: null };
  }

  let expectedSig: string;
  try {
    expectedSig = signHttpResp(
      sk,
      httpStatus,
      method,
      path,
      rawQuery,
      nodeId,
      reqNonceHex,
      respTs,
      hdrNonce,
      hdrContentSha256,
    );
  } catch {
    return { ok: false, respTs: null, contentSha256: null };
  }
  if (!ctEqual(providedSig, expectedSig)) {
    return { ok: false, respTs: null, contentSha256: null };
  }

  if (opts.actualBodySha256Hex !== undefined) {
    if (
      !isLowerHex(opts.actualBodySha256Hex, 64) ||
      !ctEqual(opts.actualBodySha256Hex, hdrContentSha256)
    ) {
      return { ok: false, respTs: null, contentSha256: null };
    }
  }

  return { ok: true, respTs, contentSha256: hdrContentSha256 };
}

// =========================================================================
// WS / MQTT Outer Security Record Layer, 2-Step Handshake & Sliding Window
// =========================================================================

const U64_MASK = 0xffffffffffffffffn;

export class ReplayWindow {
  public maxSeq = 0n;
  public bitmap = 0n;

  check(seq: bigint): boolean {
    if (seq <= 0n) return false;
    if (this.maxSeq === 0n || seq > this.maxSeq) return true;
    const diff = this.maxSeq - seq;
    if (diff >= 64n) return false;
    return (this.bitmap & (1n << diff)) === 0n;
  }

  accept(seq: bigint): void {
    if (seq <= 0n) return;
    if (this.maxSeq === 0n) {
      this.maxSeq = seq;
      this.bitmap = 1n;
    } else if (seq > this.maxSeq) {
      const shift = seq - this.maxSeq;
      if (shift >= 64n) {
        this.bitmap = 1n;
      } else {
        this.bitmap = ((this.bitmap << shift) | 1n) & U64_MASK;
      }
      this.maxSeq = seq;
    } else {
      const diff = this.maxSeq - seq;
      if (diff < 64n) {
        this.bitmap |= 1n << diff;
      }
    }
  }
}

export interface SecRecord {
  flags: number;
  sid: bigint;
  seq: bigint;
  payload: Buffer;
}

export function peekRecord(data: Buffer): SecRecord | null {
  if (data.length < SEC_OVERHEAD) return null;
  if (data[0] !== 0x4f || data[1] !== 0x53 || data[2] !== SEC_VER_ALG) return null;
  const flags = data[3];
  if ((flags & 0xf8) !== 0 || flags < RecType.AUTH_INIT || flags > RecType.DATA_FRAME) {
    return null;
  }
  const sid = data.readBigUInt64BE(4);
  const seq = data.readBigUInt64BE(12);
  return {
    flags,
    sid,
    seq,
    payload: data.subarray(SEC_HDR_SIZE, data.length - SEC_MAC_SIZE),
  };
}

function computeRecMac(key: Buffer, aad: string | Buffer, hdrAndPayload: Buffer): Buffer {
  const aadBytes = typeof aad === "string" ? Buffer.from(aad, "utf8") : aad;
  if (aadBytes.length > 0xffff) {
    throw new Error("AAD exceeds 65535 bytes");
  }
  const lenBuf = Buffer.allocUnsafe(2);
  lenBuf.writeUInt16BE(aadBytes.length, 0);
  const h = crypto.createHmac("sha256", key);
  h.update(lenBuf);
  h.update(aadBytes);
  h.update(hdrAndPayload);
  return h.digest().subarray(0, SEC_MAC_SIZE);
}

export function sealRecord(
  flags: number,
  sid: bigint,
  seq: bigint,
  key: Buffer,
  aad: string | Buffer,
  payload: Buffer,
): Buffer {
  if (key.length === 0) {
    throw new Error("key must be non-empty");
  }
  const out = Buffer.allocUnsafe(SEC_HDR_SIZE + payload.length + SEC_MAC_SIZE);
  out[0] = 0x4f;
  out[1] = 0x53;
  out[2] = SEC_VER_ALG;
  out[3] = flags & 0xff;
  out.writeBigUInt64BE(sid, 4);
  out.writeBigUInt64BE(seq, 12);
  if (payload.length > 0) {
    payload.copy(out, SEC_HDR_SIZE);
  }
  const mac = computeRecMac(key, aad, out.subarray(0, SEC_HDR_SIZE + payload.length));
  mac.copy(out, SEC_HDR_SIZE + payload.length);
  return out;
}

export function verifyRecordMac(data: Buffer, key: Buffer, aad: string | Buffer): boolean {
  if (data.length < SEC_OVERHEAD) return false;
  const expected = computeRecMac(key, aad, data.subarray(0, data.length - SEC_MAC_SIZE));
  return crypto.timingSafeEqual(expected, data.subarray(data.length - SEC_MAC_SIZE));
}

interface SessionKeys {
  sid: bigint;
  kC2a: Buffer;
  kA2c: Buffer;
  txSeq: bigint;
  rxWin: ReplayWindow;
}

const MAX_PENDING_SLOTS = 4;
const MAX_SEEN_INIT_NONCES = 32;
const PENDING_MIN_HOLD_MS = 1_000;
const U64_MAX = 0xffffffffffffffffn;

interface PendingSlot {
  keys: SessionKeys;
  expiresMs: number;
  nonceInit: Buffer;
}

export class SecSession {
  public readonly isAgent: boolean;
  private active: SessionKeys | null = null;
  private activeNonceInit: Buffer | null = null;
  private prev: SessionKeys | null = null;
  private prevExpiresMs = 0;
  private pendingSlots: PendingSlot[] = [];
  private seenInitNonces: Buffer[] = [];
  private seenInitNext = 0;
  public hsInFlight = false;
  private hsNonceInit: Buffer = Buffer.alloc(0);
  public hsStartedMs = 0;

  constructor(opts: { isAgent: boolean }) {
    this.isAgent = opts.isAgent;
  }

  private hasSeenInitNonce(nonce: Buffer): boolean {
    for (const seen of this.seenInitNonces) {
      if (seen.length === nonce.length && crypto.timingSafeEqual(seen, nonce)) {
        return true;
      }
    }
    return false;
  }

  private recordSeenInitNonce(nonce: Buffer): void {
    const copy = Buffer.from(nonce);
    if (this.seenInitNonces.length < MAX_SEEN_INIT_NONCES) {
      this.seenInitNonces.push(copy);
    } else {
      this.seenInitNonces[this.seenInitNext] = copy;
    }
    this.seenInitNext = (this.seenInitNext + 1) % MAX_SEEN_INIT_NONCES;
  }

  get isReady(): boolean {
    return this.active !== null;
  }

  get activeSid(): bigint {
    return this.active ? this.active.sid : 0n;
  }

  hasLivePending(nowMs?: number): boolean {
    const now = nowMs ?? monoMs();
    this.pendingSlots = this.pendingSlots.filter((p) => p.expiresMs > now);
    return this.pendingSlots.length > 0;
  }

  reset(): void {
    this.active = null;
    this.activeNonceInit = null;
    this.prev = null;
    this.prevExpiresMs = 0;
    this.pendingSlots = [];
    this.seenInitNonces = [];
    this.seenInitNext = 0;
    this.cancelHandshake();
  }

  /**
   * Clear active/previous session keys (e.g. after an agent-issued AUTH_RESET)
   * without disturbing handshake or agent-side replay/pending state.
   */
  clearActive(): void {
    this.active = null;
    this.activeNonceInit = null;
    this.prev = null;
    this.prevExpiresMs = 0;
  }

  /**
   * Abandon an in-flight AUTH_INIT handshake so a later AUTH_RESP can no longer
   * activate it. Active session state is intentionally preserved.
   */
  cancelHandshake(): void {
    this.hsInFlight = false;
    this.hsNonceInit = Buffer.alloc(0);
    this.hsStartedMs = 0;
  }

  /**
   * Verify an agent-issued AUTH_RESET: flags/seq/sid/payload length plus `SK` MAC.
   * Callers are responsible for treating a valid reset as "the agent lost our
   * session" and re-running the handshake.
   */
  verifyReset(sk: string | Buffer, rxAad: string, pkt: Buffer): boolean {
    const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
    if (skBytes.length === 0 || !this.active) return false;
    const rec = peekRecord(pkt);
    if (!rec || rec.flags !== RecType.AUTH_RESET || rec.seq !== 0n) return false;
    if (rec.sid === 0n || rec.sid !== this.active.sid) return false;
    if (rec.payload.length !== SEC_NONCE_SIZE) return false;
    return verifyRecordMac(pkt, skBytes, rxAad);
  }

  buildInit(sk: string | Buffer, txAad: string, nodeId = "", nowMs?: number): Buffer {
    const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
    if (skBytes.length === 0) {
      throw new Error("sk must be non-empty");
    }
    if (nodeId && !isValidNodeId(nodeId)) {
      throw new Error("invalid node_id");
    }
    const nidBytes = Buffer.from(nodeId, "utf8");
    if (nidBytes.length > SEC_MAX_NODE_ID_LEN) {
      throw new Error("node_id too long");
    }
    const nonceInit = crypto.randomBytes(SEC_NONCE_SIZE);
    const payload = Buffer.concat([nonceInit, Buffer.from([nidBytes.length]), nidBytes]);
    const pkt = sealRecord(RecType.AUTH_INIT, 0n, 0n, skBytes, txAad, payload);
    this.hsInFlight = true;
    this.hsNonceInit = nonceInit;
    this.hsStartedMs = nowMs ?? monoMs();
    return pkt;
  }

  static parseInitNodeId(pkt: Buffer): string | null {
    const rec = peekRecord(pkt);
    if (!rec || rec.flags !== RecType.AUTH_INIT || rec.sid !== 0n || rec.seq !== 0n) {
      return null;
    }
    if (rec.payload.length < SEC_NONCE_SIZE + 1) return null;
    const nidLen = rec.payload[SEC_NONCE_SIZE];
    if (nidLen > SEC_MAX_NODE_ID_LEN || rec.payload.length !== SEC_NONCE_SIZE + 1 + nidLen) {
      return null;
    }
    if (nidLen === 0) return "";
    const nid = rec.payload.subarray(SEC_NONCE_SIZE + 1).toString("utf8");
    return isValidNodeId(nid) ? nid : null;
  }

  handleInit(
    sk: string | Buffer,
    rxAad: string,
    txAad: string,
    channelId: string,
    pkt: Buffer,
    opts: { expectedNodeId?: string; activateIfIdle?: boolean; nowMs?: number } = {},
  ): { respPkt: Buffer; nodeId: string } | null {
    const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
    if (skBytes.length === 0) return null;
    const rec = peekRecord(pkt);
    if (!rec || rec.flags !== RecType.AUTH_INIT || rec.sid !== 0n || rec.seq !== 0n) {
      return null;
    }
    if (rec.payload.length < SEC_NONCE_SIZE + 1) return null;
    const nidLen = rec.payload[SEC_NONCE_SIZE];
    if (nidLen > SEC_MAX_NODE_ID_LEN || rec.payload.length !== SEC_NONCE_SIZE + 1 + nidLen) {
      return null;
    }
    const nid = nidLen > 0 ? rec.payload.subarray(SEC_NONCE_SIZE + 1).toString("utf8") : "";
    if (nidLen > 0 && !isValidNodeId(nid)) return null;
    if (opts.expectedNodeId && nid !== opts.expectedNodeId) return null;
    if (!verifyRecordMac(pkt, skBytes, rxAad)) return null;

    const now = opts.nowMs ?? monoMs();
    const nonceInit = Buffer.from(rec.payload.subarray(0, SEC_NONCE_SIZE));
    this.pendingSlots = this.pendingSlots.filter((p) => p.expiresMs > now);
    if (
      this.active &&
      this.activeNonceInit &&
      crypto.timingSafeEqual(this.activeNonceInit, nonceInit)
    ) {
      return null;
    }
    if (this.hasSeenInitNonce(nonceInit)) {
      return null;
    }
    for (const p of this.pendingSlots) {
      if (crypto.timingSafeEqual(p.nonceInit, nonceInit)) {
        return null;
      }
    }

    const activateNow = Boolean(opts.activateIfIdle && this.active === null);
    let evictIdx = -1;
    if (!activateNow && this.pendingSlots.length >= MAX_PENDING_SLOTS) {
      let oldestIdx = 0;
      for (let i = 1; i < this.pendingSlots.length; i += 1) {
        if (this.pendingSlots[i].expiresMs < this.pendingSlots[oldestIdx].expiresMs) {
          oldestIdx = i;
        }
      }
      if (this.pendingSlots[oldestIdx].expiresMs > now + (PENDING_TTL_MS - PENDING_MIN_HOLD_MS)) {
        return null;
      }
      evictIdx = oldestIdx;
    }

    const nonceResp = crypto.randomBytes(SEC_NONCE_SIZE);
    const { sid, kC2a, kA2c } = deriveSessionKeys(skBytes, nonceInit, nonceResp, channelId);
    const respPkt = sealRecord(
      RecType.AUTH_RESP,
      sid,
      0n,
      skBytes,
      txAad,
      Buffer.concat([nonceInit, nonceResp]),
    );
    const nextKeys: SessionKeys = {
      sid,
      kC2a,
      kA2c,
      txSeq: 0n,
      rxWin: new ReplayWindow(),
    };
    this.recordSeenInitNonce(nonceInit);
    if (activateNow) {
      this.active = nextKeys;
      this.activeNonceInit = nonceInit;
      this.pendingSlots = [];
    } else {
      const nextSlot: PendingSlot = {
        keys: nextKeys,
        expiresMs: now + PENDING_TTL_MS,
        nonceInit,
      };
      if (evictIdx >= 0) {
        this.pendingSlots[evictIdx] = nextSlot;
      } else {
        this.pendingSlots.push(nextSlot);
      }
    }
    return { respPkt, nodeId: nid };
  }

  handleResp(
    sk: string | Buffer,
    rxAad: string,
    channelId: string,
    pkt: Buffer,
    nowMs?: number,
  ): boolean {
    if (!this.hsInFlight) return false;
    const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
    if (skBytes.length === 0) return false;
    const rec = peekRecord(pkt);
    if (!rec || rec.flags !== RecType.AUTH_RESP || rec.sid === 0n || rec.seq !== 0n) {
      return false;
    }
    if (rec.payload.length !== SEC_NONCE_SIZE * 2) return false;
    if (!verifyRecordMac(pkt, skBytes, rxAad)) return false;

    const nonceInit = rec.payload.subarray(0, SEC_NONCE_SIZE);
    const nonceResp = rec.payload.subarray(SEC_NONCE_SIZE);
    if (nonceInit.length !== this.hsNonceInit.length || !crypto.timingSafeEqual(nonceInit, this.hsNonceInit)) {
      return false;
    }
    const { sid, kC2a, kA2c } = deriveSessionKeys(skBytes, Buffer.from(nonceInit), Buffer.from(nonceResp), channelId);
    if (sid !== rec.sid) return false;
    if (this.active) {
      this.prev = this.active;
      this.prevExpiresMs = (nowMs ?? monoMs()) + PENDING_TTL_MS;
    } else {
      this.prev = null;
      this.prevExpiresMs = 0;
    }
    this.active = {
      sid,
      kC2a,
      kA2c,
      txSeq: 0n,
      rxWin: new ReplayWindow(),
    };
    this.activeNonceInit = Buffer.from(nonceInit);
    this.pendingSlots = [];
    this.hsInFlight = false;
    this.hsNonceInit = Buffer.alloc(0);
    return true;
  }

  static buildReset(sk: string | Buffer, txAad: string, unknownSid: bigint): Buffer {
    const skBytes = typeof sk === "string" ? Buffer.from(sk, "utf8") : sk;
    if (skBytes.length === 0) {
      throw new Error("sk must be non-empty");
    }
    if (unknownSid <= 0n || unknownSid > U64_MAX) {
      throw new Error("unknownSid must be a non-zero uint64");
    }
    const nonce = crypto.randomBytes(SEC_NONCE_SIZE);
    return sealRecord(RecType.AUTH_RESET, unknownSid, 0n, skBytes, txAad, nonce);
  }

  wrapData(recType: RecType, txAad: string, payload: Buffer): { pkt: Buffer; needRekey: boolean } {
    if (!this.active) {
      throw new Error("security session is not active");
    }
    if (recType !== RecType.DATA_CTRL && recType !== RecType.DATA_FRAME) {
      throw new Error("invalid data record type");
    }
    if (this.active.txSeq >= U64_MAX) {
      throw new Error("security session sequence exhausted");
    }
    const nextSeq = this.active.txSeq + 1n;
    const txKey = this.isAgent ? this.active.kA2c : this.active.kC2a;
    const pkt = sealRecord(recType, this.active.sid, nextSeq, txKey, txAad, payload);
    this.active.txSeq = nextSeq;
    return { pkt, needRekey: nextSeq >= REKEY_SEQ };
  }

  unwrapData(
    rxAad: string,
    pkt: Buffer,
    nowMs?: number,
  ): { status: "ok" | "unknown_sid" | "err"; flags: number; payload: Buffer; sid: bigint } {
    const rec = peekRecord(pkt);
    if (!rec || (rec.flags !== RecType.DATA_CTRL && rec.flags !== RecType.DATA_FRAME)) {
      return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: 0n };
    }
    if (rec.sid === 0n || rec.seq === 0n) {
      return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: 0n };
    }

    const now = nowMs ?? monoMs();
    if (this.pendingSlots.length > 0) {
      this.pendingSlots = this.pendingSlots.filter((p) => p.expiresMs > now);
    }
    if (this.prev && this.prevExpiresMs <= now) {
      this.prev = null;
      this.prevExpiresMs = 0;
    }

    for (const slot of this.pendingSlots) {
      if (rec.sid === slot.keys.sid) {
        const rxKey = this.isAgent ? slot.keys.kC2a : slot.keys.kA2c;
        if (!slot.keys.rxWin.check(rec.seq)) {
          return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: rec.sid };
        }
        if (!verifyRecordMac(pkt, rxKey, rxAad)) {
          return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: rec.sid };
        }
        slot.keys.rxWin.accept(rec.seq);
        if (this.active) {
          this.prev = this.active;
          this.prevExpiresMs = now + PENDING_TTL_MS;
        } else {
          this.prev = null;
          this.prevExpiresMs = 0;
        }
        this.active = slot.keys;
        this.activeNonceInit = slot.nonceInit;
        this.pendingSlots = [];
        return { status: "ok", flags: rec.flags, payload: rec.payload, sid: rec.sid };
      }
    }

    if (this.active && rec.sid === this.active.sid) {
      const rxKey = this.isAgent ? this.active.kC2a : this.active.kA2c;
      if (!this.active.rxWin.check(rec.seq)) {
        return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: rec.sid };
      }
      if (!verifyRecordMac(pkt, rxKey, rxAad)) {
        return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: rec.sid };
      }
      this.active.rxWin.accept(rec.seq);
      return { status: "ok", flags: rec.flags, payload: rec.payload, sid: rec.sid };
    }

    if (this.prev && rec.sid === this.prev.sid) {
      const rxKey = this.isAgent ? this.prev.kC2a : this.prev.kA2c;
      if (!this.prev.rxWin.check(rec.seq)) {
        return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: rec.sid };
      }
      if (!verifyRecordMac(pkt, rxKey, rxAad)) {
        return { status: "err", flags: 0, payload: Buffer.alloc(0), sid: rec.sid };
      }
      this.prev.rxWin.accept(rec.seq);
      return { status: "ok", flags: rec.flags, payload: rec.payload, sid: rec.sid };
    }

    return { status: "unknown_sid", flags: 0, payload: Buffer.alloc(0), sid: rec.sid };
  }
}
