import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig, stripBearer } from "../src/config.js";
import { ConnectorError } from "../src/errors.js";
import { IDENTITY, PASSWORD, TOKEN } from "./harness.js";

function base(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return { UPSNAP_URL: "http://127.0.0.1:8090", UPSNAP_TOKEN: TOKEN, ...extra };
}

describe("loadConfig", () => {
  it("requires the origin and an auth secret", () => {
    expect(() => loadConfig({}, [])).toThrow(ConnectorError);
    expect(() => loadConfig({ UPSNAP_URL: "http://127.0.0.1:8090" }, [])).toThrow(/UPSNAP_TOKEN/);
  });

  it("treats only the exact string true as writes enabled", () => {
    expect(loadConfig(base({ UPSNAP_ALLOW_WRITES: "true" }), []).allowWrites).toBe(true);
    expect(loadConfig(base({ UPSNAP_ALLOW_WRITES: "TRUE" }), []).allowWrites).toBe(false);
    expect(loadConfig(base({ UPSNAP_ALLOW_WRITES: "1" }), []).allowWrites).toBe(false);
  });

  it("rejects userinfo and an /api suffix", () => {
    expect(() => loadConfig(base({ UPSNAP_URL: "http://user:pass@127.0.0.1:8090" }), [])).toThrow(
      /userinfo/,
    );
    expect(() => loadConfig(base({ UPSNAP_URL: "http://127.0.0.1:8090/api" }), [])).toThrow(
      /api_prefix/,
    );
  });

  it("prefers the password file and still redacts the inline value", () => {
    const dir = mkdtempSync(join(tmpdir(), "upsnap-cfg-"));
    const file = join(dir, "password");
    writeFileSync(file, "file-password-99\n");
    const config = loadConfig(
      base({
        UPSNAP_TOKEN: "",
        UPSNAP_IDENTITY: IDENTITY,
        UPSNAP_PASSWORD: PASSWORD,
        UPSNAP_PASSWORD_FILE: file,
        UPSNAP_AUTH_COLLECTION: "users",
      }),
      [],
    );
    expect(config.password).toBe("file-password-99");
    expect(config.authCollection).toBe("users");
    expect(config.redactSecrets).toContain(PASSWORD);
    expect(config.redactSecrets).toContain("file-password-99");
  });

  it("strips a Bearer prefix and keeps the raw token", () => {
    const config = loadConfig(base({ UPSNAP_TOKEN: `Bearer ${TOKEN}` }), []);
    expect(config.staticToken).toBe(TOKEN);
    expect(stripBearer(`Bearer ${TOKEN}`)).toBe(TOKEN);
    expect(config.redactSecrets).toContain(TOKEN);
    expect(config.redactSecrets).toContain(`Bearer ${TOKEN}`);
  });

  it("rejects a partial password login and a bad collection", () => {
    expect(() => loadConfig(base({ UPSNAP_IDENTITY: IDENTITY, UPSNAP_TOKEN: "" }), [])).toThrow(
      /incomplete|UPSNAP_TOKEN/,
    );
    expect(() => loadConfig(base({ UPSNAP_AUTH_COLLECTION: "admins" }), [])).toThrow(/invalid/);
  });
});
