import { describe, expect, test } from "bun:test";
import pino from "pino";
import type { AppConfig } from "../../src/config";
import { dispatch } from "../../src/s3/router";
import { createAppContext } from "../../src/server-context";
import { startMockDrime } from "../fixtures/mock-drime/server";
import { presign } from "../fixtures/presign";

const CREDS = {
  accessKey: "AKIATEST",
  secretKey: "test-secret-test-secret-test-secret",
};

function config(apiBaseUrl: string, insecure: boolean): AppConfig {
  return {
    s3: { ...CREDS, region: "drime" },
    drime: {
      apiKey: "mock-drime-key",
      apiBaseUrl,
      gatewayWorkspaceName: "drime-s3",
    },
    server: { host: "127.0.0.1", port: 8081 },
    webUi: { password: "", sessionSecret: "" },
    insecure,
  };
}

function amzDateFrom(ms: number): string {
  return new Date(ms).toISOString().replace(/[-:]/g, "").replace(/\.\d+/, "");
}

describe("Presigned GET (secure mode)", () => {
  test("downloads with a valid presigned URL; rejects tampered/expired", async () => {
    const mock = await startMockDrime();
    try {
      const host = "127.0.0.1:8081";
      const base = `http://${host}`;
      const bucket = "presign-bucket";
      const key = "asepro/site_full_2026-12-13.zip";
      const payload = "backup-archive-bytes";

      // Seed via an insecure context sharing the same mock Drime backend.
      const seed = await createAppContext({
        config: config(mock.baseUrl, true),
        logger: pino({ level: "silent" }),
      });
      const h = { Host: host };
      expect(
        (
          await dispatch(
            seed,
            new Request(`${base}/${bucket}`, { method: "PUT", headers: h }),
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await dispatch(
            seed,
            new Request(`${base}/${bucket}/${key}`, {
              method: "PUT",
              headers: {
                ...h,
                "Content-Length": String(Buffer.byteLength(payload)),
              },
              body: payload,
            }),
          )
        ).status,
      ).toBe(200);

      const ctx = await createAppContext({
        config: config(mock.baseUrl, false),
        logger: pino({ level: "silent" }),
      });

      const signed = presign({
        host,
        path: `/${bucket}/${key}`,
        region: "drime",
        amzDate: amzDateFrom(Date.now()),
        expires: 300,
        ...CREDS,
      }).replace("https://", "http://");

      const ok = await dispatch(
        ctx,
        new Request(signed, { method: "GET", headers: h }),
      );
      expect(ok.status).toBe(200);
      expect(await ok.text()).toBe(payload);

      const tampered = await dispatch(
        ctx,
        new Request(
          signed.replace(/.$/, (c) => (c === "0" ? "1" : "0")),
          {
            method: "GET",
            headers: h,
          },
        ),
      );
      expect(tampered.status).toBe(403);

      const expired = presign({
        host,
        path: `/${bucket}/${key}`,
        region: "drime",
        amzDate: amzDateFrom(Date.now() - 600_000),
        expires: 300,
        ...CREDS,
      }).replace("https://", "http://");
      const late = await dispatch(
        ctx,
        new Request(expired, { method: "GET", headers: h }),
      );
      expect(late.status).toBe(403);

      // Presigned URL for one object cannot be used to delete it.
      const del = await dispatch(
        ctx,
        new Request(signed, { method: "DELETE", headers: h }),
      );
      expect(del.status).toBe(403);
    } finally {
      mock.stop();
    }
  });
});
