// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

export interface OpsletLogger {
  debug?(message: string, meta?: Record<string, unknown>): void;
  warn?(message: string, meta?: Record<string, unknown>): void;
  error?(message: string, meta?: Record<string, unknown>): void;
}

export function logDebug(
  logger: OpsletLogger | undefined,
  message: string,
  meta?: Record<string, unknown>,
): void {
  try {
    logger?.debug?.(message, meta);
  } catch {
    // isolate logger errors
  }
}

export function logWarn(
  logger: OpsletLogger | undefined,
  message: string,
  meta?: Record<string, unknown>,
): void {
  try {
    logger?.warn?.(message, meta);
  } catch {
    // isolate logger errors
  }
}

export function logError(
  logger: OpsletLogger | undefined,
  message: string,
  meta?: Record<string, unknown>,
): void {
  try {
    logger?.error?.(message, meta);
  } catch {
    // isolate logger errors
  }
}
