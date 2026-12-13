/**
 * Presigned URL (query-string Sig V4) verification.
 *
 * Implements the AWS "authenticating requests: using query parameters" scheme:
 * https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
 */

import { timingSafeEqual } from "node:crypto";
import { sigV4Internals, type VerifySignatureV4Credentials } from "./sigv4";

const {
  AUTH_SCHEME,
  toHex,
  sha256Hex,
  hmacSha256Raw,
  canonicalUriPath,
  canonicalQueryString,
  buildCanonicalHeaders,
  deriveSigningKey,
} = sigV4Internals;

/** AWS caps presigned URL lifetime at 7 days. */
export const PRESIGNED_MAX_EXPIRES_SECONDS = 7 * 24 * 60 * 60;
/** Tolerated clock skew for an X-Amz-Date in the future. */
export const PRESIGNED_MAX_FUTURE_SKEW_MS = 15 * 60 * 1000;

const UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD";
const AMZ_DATE_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;

function paramKeysLower(url: URL): string[] {
  return [...url.searchParams.keys()].map((k) => k.toLowerCase());
}

/** True when the request URL carries AWS Sig V4 query auth parameters. */
export function hasPresignedAuth(url: URL): boolean {
  const lower = new Set(paramKeysLower(url));
  return (
    lower.has("x-amz-algorithm") ||
    lower.has("x-amz-credential") ||
    lower.has("x-amz-signature")
  );
}

export type VerifyPresignedOpts = {
  method: string;
  url: URL;
  /** Request headers; required for any signed header other than `host`. */
  headers?: Headers;
  /** Injectable clock for tests (ms since epoch). */
  now?: number;
};

function parseAmzDate(raw: string): number | null {
  const m = AMZ_DATE_RE.exec(raw);
  if (!m) return null;
  const [, y, mo, d, h, mi, s] = m;
  const t = Date.UTC(
    Number(y),
    Number(mo) - 1,
    Number(d),
    Number(h),
    Number(mi),
    Number(s),
  );
  return Number.isFinite(t) ? t : null;
}

/** Exact (case-sensitive) query param lookup; presigned names are canonical-cased. */
function single(params: URLSearchParams, name: string): string | null {
  const all = params.getAll(name);
  return all.length === 1 ? (all[0] ?? null) : null;
}

/**
 * @returns whether the presigned URL is valid: well-formed, signed with the
 * configured credentials, and within its validity window.
 */
export async function verifyPresignedUrl(
  req: Request,
  opts: VerifyPresignedOpts,
  credentials: VerifySignatureV4Credentials,
): Promise<boolean> {
  const { method, url } = opts;
  const headers = opts.headers ?? req.headers;
  const now = opts.now ?? Date.now();
  const q = url.searchParams;

  // Header-based auth and query auth must not be mixed.
  if (headers.get("authorization")) return false;

  if (single(q, "X-Amz-Algorithm") !== AUTH_SCHEME) return false;
  const credential = single(q, "X-Amz-Credential");
  const amzDate = single(q, "X-Amz-Date");
  const expiresRaw = single(q, "X-Amz-Expires");
  const signedHeadersRaw = single(q, "X-Amz-SignedHeaders");
  const signature = single(q, "X-Amz-Signature");
  if (!credential || !amzDate || !expiresRaw || !signedHeadersRaw) {
    return false;
  }
  if (!signature || !/^[0-9a-fA-F]{64}$/.test(signature)) return false;

  // Credential scope: <access>/<yyyymmdd>/<region>/<service>/aws4_request
  const credParts = credential.split("/");
  if (credParts.length !== 5) return false;
  const [accessKey, dateStamp, region, service, terminator] = credParts as [
    string,
    string,
    string,
    string,
    string,
  ];
  if (terminator !== "aws4_request") return false;
  if (!region || !service || service !== "s3") return false;
  if (accessKey !== credentials.accessKey) return false;
  if (!dateStamp || dateStamp !== amzDate.slice(0, 8)) return false;

  // Validity window.
  if (!/^\d{1,6}$/.test(expiresRaw)) return false;
  const expires = Number(expiresRaw);
  if (expires < 1 || expires > PRESIGNED_MAX_EXPIRES_SECONDS) return false;
  const signedAt = parseAmzDate(amzDate);
  if (signedAt === null) return false;
  if (signedAt - now > PRESIGNED_MAX_FUTURE_SKEW_MS) return false;
  if (now > signedAt + expires * 1000) return false;

  const signedHeaders = signedHeadersRaw
    .split(";")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
  if (!signedHeaders.includes("host")) return false;

  let canonicalHeadersBlock: string;
  let signedHeadersLine: string;
  try {
    const built = buildCanonicalHeaders(headers, signedHeaders);
    canonicalHeadersBlock = built.canonical;
    signedHeadersLine = built.signedLine;
  } catch {
    return false;
  }

  // Canonical query string covers every parameter except the signature itself.
  const unsignedQuery = new URLSearchParams();
  for (const [k, v] of q) {
    if (k !== "X-Amz-Signature") unsignedQuery.append(k, v);
  }

  const canonicalRequest = [
    method.toUpperCase(),
    canonicalUriPath(url.pathname),
    canonicalQueryString(unsignedQuery),
    canonicalHeadersBlock,
    signedHeadersLine,
    UNSIGNED_PAYLOAD,
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    AUTH_SCHEME,
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  const signingKey = await deriveSigningKey(
    credentials.secretKey,
    dateStamp,
    region,
    service,
  );
  const computed = Buffer.from(
    toHex(await hmacSha256Raw(signingKey, stringToSign)),
    "hex",
  );
  const provided = Buffer.from(signature.toLowerCase(), "hex");
  return (
    computed.length === provided.length && timingSafeEqual(computed, provided)
  );
}
