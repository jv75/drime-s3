import { describe, expect, test } from "bun:test";
import {
  hasPresignedAuth,
  verifyPresignedUrl,
} from "../../../src/auth/presigned";
import { presign } from "../../fixtures/presign";

// AWS-published example: "Authenticating Requests: Using Query Parameters".
const AWS_CREDS = {
  accessKey: "AKIAIOSFODNN7EXAMPLE",
  secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
};
const AWS_URL =
  "https://examplebucket.s3.amazonaws.com/test.txt" +
  "?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
  "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
  "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host" +
  "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
const AWS_NOW = Date.UTC(2013, 4, 24, 1, 0, 0);

function hostHeaders(url: URL): Headers {
  return new Headers({ host: url.host });
}

async function verify(
  urlStr: string,
  opts: { method?: string; now?: number; headers?: Headers } = {},
  creds = AWS_CREDS,
): Promise<boolean> {
  const url = new URL(urlStr);
  const headers = opts.headers ?? hostHeaders(url);
  const req = new Request(url, { method: opts.method ?? "GET", headers });
  return verifyPresignedUrl(
    req,
    { method: opts.method ?? "GET", url, headers, now: opts.now ?? AWS_NOW },
    creds,
  );
}

describe("hasPresignedAuth", () => {
  test("detects query auth params", () => {
    expect(hasPresignedAuth(new URL(AWS_URL))).toBe(true);
    expect(hasPresignedAuth(new URL("https://h/b/k?list-type=2"))).toBe(false);
  });
});

describe("verifyPresignedUrl", () => {
  test("accepts the AWS-published example", async () => {
    expect(await verify(AWS_URL)).toBe(true);
  });

  test("rejects a tampered signature", async () => {
    expect(await verify(AWS_URL.replace(/d404$/, "d405"))).toBe(false);
  });

  test("rejects a tampered path", async () => {
    expect(await verify(AWS_URL.replace("/test.txt", "/other.txt"))).toBe(
      false,
    );
  });

  test("rejects a different method", async () => {
    expect(await verify(AWS_URL, { method: "DELETE" })).toBe(false);
  });

  test("rejects an expired URL", async () => {
    const after = Date.UTC(2013, 4, 25, 0, 0, 1); // 86400 s + 1 s later
    expect(await verify(AWS_URL, { now: after })).toBe(false);
  });

  test("rejects a URL signed too far in the future", async () => {
    const before = Date.UTC(2013, 4, 23, 23, 0, 0); // 1 h before X-Amz-Date
    expect(await verify(AWS_URL, { now: before })).toBe(false);
  });

  test("rejects wrong credentials", async () => {
    expect(await verify(AWS_URL, {}, { ...AWS_CREDS, secretKey: "nope" })).toBe(
      false,
    );
    expect(
      await verify(AWS_URL, {}, { ...AWS_CREDS, accessKey: "OTHER" }),
    ).toBe(false);
  });

  test("rejects a host mismatch", async () => {
    const url = new URL(AWS_URL);
    expect(
      await verify(AWS_URL, { headers: new Headers({ host: "evil.test" }) }),
    ).toBe(false);
    expect(url.host).toBe("examplebucket.s3.amazonaws.com");
  });

  test("rejects when an Authorization header is also present", async () => {
    const headers = new Headers({
      host: "examplebucket.s3.amazonaws.com",
      authorization: "AWS4-HMAC-SHA256 Credential=x",
    });
    expect(await verify(AWS_URL, { headers })).toBe(false);
  });

  test("rejects expiry above 7 days", async () => {
    const u = presign({
      host: "backup.example.test",
      path: "/backup/k.zip",
      accessKey: "AK",
      secretKey: "SK",
      region: "drime",
      amzDate: "20261213T150233Z",
      expires: 604801,
    });
    expect(
      await verify(
        u,
        { now: Date.UTC(2026, 11, 13, 15, 3) },
        {
          accessKey: "AK",
          secretKey: "SK",
        },
      ),
    ).toBe(false);
  });

  test("accepts a drime-region URL shaped like ASE Pro's restore request", async () => {
    const creds = { accessKey: "drimeAK", secretKey: "s3cr3t/with+chars" };
    const u = presign({
      host: "backup.example.test",
      path: "/backup/asepro/example.org_full_2026-12-13_14-48-31_PkmOZVPP.zip",
      region: "drime",
      amzDate: "20261213T150233Z",
      expires: 300,
      ...creds,
    });
    const now = Date.UTC(2026, 11, 13, 15, 3, 0);
    expect(await verify(u, { now }, creds)).toBe(true);
    // ...and refuses it once the 300 s window has passed.
    expect(
      await verify(u, { now: Date.UTC(2026, 11, 13, 15, 7, 34) }, creds),
    ).toBe(false);
  });

  test("accepts keys with spaces and unicode", async () => {
    const creds = { accessKey: "AK", secretKey: "SK" };
    const u = presign({
      host: "backup.example.test",
      path: "/backup/dir%20x/caf%C3%A9.zip",
      region: "drime",
      amzDate: "20261213T150233Z",
      expires: 300,
      ...creds,
    });
    const now = Date.UTC(2026, 11, 13, 15, 3, 0);
    expect(await verify(u, { now }, creds)).toBe(true);
  });
});
