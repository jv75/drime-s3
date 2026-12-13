import { createHash, createHmac } from "node:crypto";

/** Independent presigner (node:crypto) mirroring what AWS SDKs / PHP clients emit. */
export function presign(opts: {
  host: string;
  path: string;
  accessKey: string;
  secretKey: string;
  region: string;
  amzDate: string;
  expires: number;
  method?: string;
}): string {
  const enc = (s: string) =>
    encodeURIComponent(s).replace(
      /[!'()*]/g,
      (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  const dateStamp = opts.amzDate.slice(0, 8);
  const scope = `${dateStamp}/${opts.region}/s3/aws4_request`;
  const params: [string, string][] = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", `${opts.accessKey}/${scope}`],
    ["X-Amz-Date", opts.amzDate],
    ["X-Amz-Expires", String(opts.expires)],
    ["X-Amz-SignedHeaders", "host"],
  ];
  params.sort((a, b) => (a[0] < b[0] ? -1 : 1));
  const qs = params.map(([k, v]) => `${enc(k)}=${enc(v)}`).join("&");
  const canonicalPath = opts.path
    .split("/")
    .map((s) => enc(decodeURIComponent(s)))
    .join("/");
  const canonicalRequest = [
    opts.method ?? "GET",
    canonicalPath,
    qs,
    `host:${opts.host}\n`,
    "host",
    "UNSIGNED-PAYLOAD",
  ].join("\n");
  const sts = [
    "AWS4-HMAC-SHA256",
    opts.amzDate,
    scope,
    createHash("sha256").update(canonicalRequest).digest("hex"),
  ].join("\n");
  const h = (k: Buffer | string, d: string) =>
    createHmac("sha256", k).update(d).digest();
  const kSigning = h(
    h(h(h(`AWS4${opts.secretKey}`, dateStamp), opts.region), "s3"),
    "aws4_request",
  );
  const sig = createHmac("sha256", kSigning).update(sts).digest("hex");
  return `https://${opts.host}${canonicalPath}?${qs}&X-Amz-Signature=${sig}`;
}
