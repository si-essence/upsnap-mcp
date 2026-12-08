import { z } from "zod";
import type { BaseUrl } from "./brand.js";
import { stripBearer, type Config } from "./config.js";
import { ConnectorError } from "./errors.js";
import { currentSecretScope, noteSecret, redactUpstream, type SecretScope } from "./redact.js";

const tokenSchema = z.object({
  token: z.string().min(8),
});

/**
 * PocketBase v0.41.1 loadAuthToken reads Authorization and strips a leading
 * "Bearer " when present. The prefix is accepted and not required. This client
 * sends the raw token.
 */
export class UpSnapAuth {
  private token: string | undefined;
  private readonly baseUrl: BaseUrl;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly userAgent: string;
  private readonly label: string;
  private readonly fallbackScope: SecretScope;
  private readonly collection: Config["authCollection"];
  private readonly identity: string | undefined;
  private readonly password: string | undefined;
  private readonly secretBag: string[];

  constructor(options: {
    config: Config;
    fetchImpl: typeof fetch;
    label: string;
    scope: SecretScope;
  }) {
    this.baseUrl = options.config.baseUrl;
    this.fetchImpl = options.fetchImpl;
    this.timeoutMs = options.config.timeoutMs;
    this.userAgent = options.config.userAgent;
    this.label = options.label;
    this.fallbackScope = options.scope;
    this.collection = options.config.authCollection;
    this.identity = options.config.identity;
    this.password = options.config.password;
    this.secretBag = options.config.redactSecrets;
    this.token = options.config.staticToken;
    if (this.token !== undefined) this.remember(this.token);
  }

  canLogin(): boolean {
    return this.identity !== undefined && this.password !== undefined;
  }

  async ensure(): Promise<void> {
    if (this.token !== undefined) return;
    await this.login();
  }

  /** One fresh login. Returns false when no password is configured. */
  async recover(): Promise<boolean> {
    if (!this.canLogin()) return false;
    this.token = undefined;
    await this.login();
    return true;
  }

  headerValue(): string | undefined {
    return this.token;
  }

  private remember(token: string): void {
    const raw = stripBearer(token);
    this.note(raw);
    this.note(`Bearer ${raw}`);
  }

  private note(value: string): void {
    if (!this.secretBag.includes(value)) this.secretBag.push(value);
    noteSecret(currentSecretScope(this.fallbackScope), value);
  }

  private async login(): Promise<void> {
    if (this.identity === undefined || this.password === undefined) {
      throw new ConnectorError(
        "unauthorized",
        `${this.label} has no password to mint a new PocketBase token.`,
      );
    }
    const url = new URL(
      `api/collections/${this.collection}/auth-with-password`,
      `${this.baseUrl}/`,
    );
    const body = JSON.stringify({ identity: this.identity, password: this.password });
    let response: Response;
    try {
      response = await this.fetchImpl(url, {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/json",
          "user-agent": this.userAgent,
        },
        body,
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      const name = error instanceof Error ? error.name : "";
      if (name === "TimeoutError" || name === "AbortError") {
        throw new ConnectorError("timeout", `${this.label} login timed out.`);
      }
      throw new ConnectorError("network", `${this.label} login failed.`);
    }
    const text = await response.text();
    if (response.status >= 300 && response.status < 400) {
      throw new ConnectorError("upstream", `${this.label} login refused a redirect.`);
    }
    if (!response.ok) {
      const detail = redactUpstream(text, currentSecretScope(this.fallbackScope));
      throw new ConnectorError(
        "unauthorized",
        `${this.label} login HTTP ${response.status}${detail.length > 0 ? `: ${detail}` : ""}.`,
      );
    }
    let json: unknown;
    try {
      json = JSON.parse(text) as unknown;
    } catch {
      throw new ConnectorError("upstream", `${this.label} login returned non-JSON.`);
    }
    const parsed = tokenSchema.safeParse(json);
    if (!parsed.success) {
      throw new ConnectorError("unauthorized", `${this.label} login did not return a token.`);
    }
    this.token = stripBearer(parsed.data.token);
    this.remember(this.token);
  }
}
