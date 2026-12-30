// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>

export interface TlsOptions {
  ca?: string | Buffer | Array<string | Buffer>;
  cert?: string | Buffer | Array<string | Buffer>;
  key?: string | Buffer | Array<string | Buffer>;
  passphrase?: string;
  rejectUnauthorized?: boolean;
  servername?: string;
}

export function buildNodeTlsOptions(tls?: TlsOptions): Record<string, unknown> {
  if (!tls) {
    return {};
  }
  const hasCert = tls.cert !== undefined;
  const hasKey = tls.key !== undefined;
  if (hasCert !== hasKey) {
    throw new Error("tls.cert and tls.key must be provided together");
  }
  const out: Record<string, unknown> = {};
  if (tls.ca !== undefined && tls.rejectUnauthorized !== false) {
    out.ca = tls.ca;
  }
  if (tls.cert !== undefined) out.cert = tls.cert;
  if (tls.key !== undefined) out.key = tls.key;
  if (tls.passphrase !== undefined) out.passphrase = tls.passphrase;
  if (tls.rejectUnauthorized !== undefined) out.rejectUnauthorized = tls.rejectUnauthorized;
  if (tls.servername !== undefined) out.servername = tls.servername;
  return out;
}
