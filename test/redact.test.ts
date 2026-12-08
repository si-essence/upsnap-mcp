import { describe, expect, it } from "vitest";
import { createSecretScope, noteSecret, redact, redactUnknown, REDACTED } from "../src/redact.js";
import { PASSWORD, TOKEN } from "./harness.js";

describe("credential redaction", () => {
  it("masks token and password exact, percent-encoded, JSON-escaped, Bearer, and userinfo forms", () => {
    const scope = createSecretScope([TOKEN, PASSWORD]);
    const escapedPassword = JSON.stringify(PASSWORD).slice(1, -1);
    const text = [
      `exact ${TOKEN} ${PASSWORD}`,
      `enc ${encodeURIComponent(TOKEN)} ${encodeURIComponent(PASSWORD)}`,
      `json ${escapedPassword}`,
      `bearer Bearer ${TOKEN}`,
      `user https://user:${encodeURIComponent(PASSWORD)}@upsnap.example/api`,
      `header authorization: Bearer ${TOKEN}`,
    ].join(" ");
    const shown = redact(text, scope.maskable);
    expect(shown).not.toContain(TOKEN);
    expect(shown).not.toContain(PASSWORD);
    expect(shown).not.toContain(encodeURIComponent(TOKEN));
    expect(shown).not.toContain(encodeURIComponent(PASSWORD));
    expect(shown).not.toContain(escapedPassword);
    expect(shown).toContain(`${REDACTED}@`);
    expect(shown).toContain("Bearer [redacted]");
  });

  it("redacts password, token, passwordConfirm, tokenKey, and sudo fields", () => {
    const scope = createSecretScope([TOKEN, PASSWORD]);
    const shown = JSON.stringify(
      redactUnknown(
        {
          password: PASSWORD,
          token: TOKEN,
          passwordConfirm: PASSWORD,
          tokenKey: TOKEN,
          sudo: PASSWORD,
          name: "loopback",
        },
        scope,
      ),
    );
    expect(shown).not.toContain(PASSWORD);
    expect(shown).not.toContain(TOKEN);
    expect(shown).toContain("loopback");
    expect(shown).toContain(REDACTED);
  });

  it("notes a minted token into the active scope", () => {
    const scope = createSecretScope([]);
    const minted = "minted_token_value_99";
    noteSecret(scope, minted);
    expect(redact(`saw ${minted}`, scope.maskable)).not.toContain(minted);
  });
});
