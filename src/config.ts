import { readFileSync } from "node:fs";
import { z } from "zod";
import { brandBaseUrl, brandSecret, type BaseUrl, type Secret } from "./brand.js";
import { CONNECTOR_NAME, CONNECTOR_VERSION } from "./constants.js";
import { ConnectorError } from "./errors.js";
import { MIN_CONFIG_SECRET } from "./redact.js";
import { fixedError } from "./zod-messages.js";

const invalid = fixedError("invalid");

const secretField = z
  .string({ error: invalid })
  .min(MIN_CONFIG_SECRET, { error: invalid })
  .max(4096, { error: invalid });

const passwordField = z
  .string({ error: invalid })
  .min(MIN_CONFIG_SECRET, { error: invalid })
  .max(255, { error: invalid });

const identityField = z
  .string({ error: invalid })
  .min(1, { error: invalid })
  .max(255, { error: invalid });

const EnvSchema = z.object({
  UPSNAP_URL: z.url({ error: invalid }),
  UPSNAP_IDENTITY: identityField.optional(),
  UPSNAP_PASSWORD: passwordField.optional(),
  UPSNAP_TOKEN: secretField.optional(),
  UPSNAP_AUTH_COLLECTION: z.enum(["users", "_superusers"], { error: invalid }).optional(),
  UPSNAP_ALLOW_WRITES: z.string({ error: invalid }).optional(),
  UPSNAP_PER_MINUTE: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
  UPSNAP_TIMEOUT_MS: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
  UPSNAP_CONTACT: z
    .string({ error: invalid })
    .trim()
    .min(1, { error: invalid })
    .max(120, { error: invalid })
    .optional(),
  MCP_TRANSPORT: z.enum(["stdio", "http"], { error: invalid }).optional(),
  PORT: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
  UPSNAP_CACHE_TTL_SEC: z
    .string({ error: invalid })
    .regex(/^[0-9]+$/, { error: invalid })
    .optional(),
});

export type AuthCollection = "users" | "_superusers";

export interface Config {
  secret: Secret;
  extraSecrets: readonly string[];
  /** Mutable bag. Login appends minted tokens so later redaction sees them. */
  redactSecrets: string[];
  baseUrl: BaseUrl;
  authCollection: AuthCollection;
  /** Static token with a leading Bearer prefix removed. */
  staticToken: string | undefined;
  identity: string | undefined;
  password: string | undefined;
  allowWrites: boolean;
  perMinute: number;
  timeoutMs: number;
  contact: string;
  transport: "stdio" | "http";
  port: number;
  cacheTtlSec: number;
  userAgent: string;
}

function hasControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}

function blank(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function read(env: NodeJS.ProcessEnv, name: string): string | undefined {
  return blank(env[name]);
}

function issueSummary(error: z.ZodError): string {
  return error.issues
    .map((issue) => {
      const path =
        issue.path.length === 0 ? "(root)" : issue.path.map((part) => String(part)).join(".");
      return `${path} (${issue.code})`;
    })
    .join("; ");
}

function boundedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
  field: string,
): number {
  if (raw === undefined) return fallback;
  const parsed = z.number().int().min(min).max(max).safeParse(Number(raw));
  if (!parsed.success) {
    throw new ConnectorError("config", `Invalid environment: ${field} (out_of_range).`);
  }
  return parsed.data;
}

function userAgentFor(contact: string): string {
  const clean = contact
    .replace(/[\r\n]+/g, " ")
    .trim()
    .slice(0, 120);
  return `${CONNECTOR_NAME}/${CONNECTOR_VERSION} (${clean.length > 0 ? clean : "contact@example.com"})`;
}

function normalizeBaseUrl(value: string): BaseUrl {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ConnectorError("config", "Invalid environment: UPSNAP_URL (invalid_url).");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ConnectorError("config", "Invalid environment: UPSNAP_URL (invalid_url).");
  }
  if (url.username !== "" || url.password !== "") {
    throw new ConnectorError("config", "Invalid environment: UPSNAP_URL (userinfo).");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new ConnectorError("config", "Invalid environment: UPSNAP_URL (query_or_hash).");
  }
  const path = url.pathname.replace(/\/+$/, "");
  if (path === "/api" || path.endsWith("/api")) {
    throw new ConnectorError(
      "config",
      "Invalid environment: UPSNAP_URL (api_prefix). Pass the instance origin. The client adds /api.",
    );
  }
  const prefix = path === "" || path === "/" ? "" : path;
  return brandBaseUrl(`${url.origin}${prefix}`);
}

function readSecretFile(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const filePath = read(env, name);
  if (filePath === undefined) return undefined;
  try {
    const text = readFileSync(filePath, "utf8").trim();
    if (text.length === 0) {
      throw new ConnectorError("config", `Invalid environment: ${name} (empty).`);
    }
    return text;
  } catch (error) {
    if (error instanceof ConnectorError) throw error;
    throw new ConnectorError("config", `Invalid environment: ${name} (unreadable).`);
  }
}

/** FILE wins when both are set. The unused inline value is still redacted. */
function readPreferred(
  env: NodeJS.ProcessEnv,
  name: string,
): { value: string | undefined; extras: string[] } {
  const fromFile = readSecretFile(env, `${name}_FILE`);
  const inline = read(env, name);
  if (fromFile !== undefined) {
    return {
      value: fromFile,
      extras: inline !== undefined && inline !== fromFile ? [inline] : [],
    };
  }
  return { value: inline, extras: [] };
}

function assertControl(value: string, field: string): void {
  if (hasControlChar(value)) {
    throw new ConnectorError("config", `Invalid environment: ${field} (control_character).`);
  }
}

/** PocketBase accepts a raw token or a Bearer prefix. The prefix is not required. */
export function stripBearer(token: string): string {
  if (token.length > 7 && token.slice(0, 7).toLowerCase() === "bearer ") {
    return token.slice(7).trim();
  }
  return token;
}

export function loadConfig(env: NodeJS.ProcessEnv, argv: readonly string[]): Config {
  const urlRaw = read(env, "UPSNAP_URL");
  if (urlRaw === undefined) {
    throw new ConnectorError(
      "config",
      "Invalid environment: UPSNAP_URL (required). Set it to the UpSnap origin, for example http://127.0.0.1:8090.",
    );
  }

  const token = readPreferred(env, "UPSNAP_TOKEN");
  const password = readPreferred(env, "UPSNAP_PASSWORD");
  const identity = read(env, "UPSNAP_IDENTITY");
  const collectionRaw = read(env, "UPSNAP_AUTH_COLLECTION");

  const parsed = EnvSchema.safeParse({
    UPSNAP_URL: urlRaw,
    UPSNAP_IDENTITY: identity,
    UPSNAP_PASSWORD: password.value,
    UPSNAP_TOKEN: token.value,
    UPSNAP_AUTH_COLLECTION: collectionRaw,
    UPSNAP_ALLOW_WRITES: read(env, "UPSNAP_ALLOW_WRITES"),
    UPSNAP_PER_MINUTE: read(env, "UPSNAP_PER_MINUTE"),
    UPSNAP_TIMEOUT_MS: read(env, "UPSNAP_TIMEOUT_MS"),
    UPSNAP_CONTACT: read(env, "UPSNAP_CONTACT"),
    MCP_TRANSPORT: read(env, "MCP_TRANSPORT"),
    PORT: read(env, "PORT"),
    UPSNAP_CACHE_TTL_SEC: read(env, "UPSNAP_CACHE_TTL_SEC"),
  });
  if (!parsed.success) {
    throw new ConnectorError("config", `Invalid environment: ${issueSummary(parsed.error)}.`);
  }

  const data = parsed.data;
  const hasPassword = data.UPSNAP_PASSWORD !== undefined;
  const hasIdentity = data.UPSNAP_IDENTITY !== undefined;
  const hasToken = data.UPSNAP_TOKEN !== undefined;
  if (!hasToken && !(hasPassword && hasIdentity)) {
    throw new ConnectorError(
      "config",
      "Invalid environment: UPSNAP_TOKEN (required). Set UPSNAP_TOKEN_FILE, or UPSNAP_IDENTITY with UPSNAP_PASSWORD_FILE.",
    );
  }
  if (hasPassword !== hasIdentity) {
    throw new ConnectorError(
      "config",
      "Invalid environment: UPSNAP_IDENTITY (incomplete). Password login needs UPSNAP_IDENTITY and UPSNAP_PASSWORD. *_FILE is preferred for the password.",
    );
  }

  if (data.UPSNAP_TOKEN !== undefined) assertControl(data.UPSNAP_TOKEN, "UPSNAP_TOKEN");
  if (data.UPSNAP_PASSWORD !== undefined) assertControl(data.UPSNAP_PASSWORD, "UPSNAP_PASSWORD");
  if (data.UPSNAP_IDENTITY !== undefined) assertControl(data.UPSNAP_IDENTITY, "UPSNAP_IDENTITY");

  const redactSecrets: string[] = [];
  const remember = (value: string | undefined): void => {
    if (value === undefined || value.length === 0 || redactSecrets.includes(value)) return;
    redactSecrets.push(value);
  };
  remember(data.UPSNAP_PASSWORD);
  remember(data.UPSNAP_TOKEN);
  if (data.UPSNAP_TOKEN !== undefined) {
    const raw = stripBearer(data.UPSNAP_TOKEN);
    remember(raw);
    remember(`Bearer ${raw}`);
  }
  for (const extra of [...token.extras, ...password.extras]) {
    assertControl(extra, "UPSNAP_TOKEN");
    remember(extra);
    const raw = stripBearer(extra);
    remember(raw);
    remember(`Bearer ${raw}`);
  }

  const primary = data.UPSNAP_PASSWORD ?? stripBearer(data.UPSNAP_TOKEN ?? "");
  const secret = brandSecret(primary);
  const baseUrl = normalizeBaseUrl(data.UPSNAP_URL);
  const contact = data.UPSNAP_CONTACT ?? "contact@example.com";
  if (hasControlChar(contact)) {
    throw new ConnectorError("config", "Invalid environment: UPSNAP_CONTACT (control_character).");
  }
  const userAgent = userAgentFor(contact);
  for (const value of redactSecrets) {
    if (value.length >= MIN_CONFIG_SECRET && baseUrl.includes(value)) {
      throw new ConnectorError("config", "Invalid environment: UPSNAP_URL (contains_secret).");
    }
    if (
      value.length >= MIN_CONFIG_SECRET &&
      (contact.includes(value) || userAgent.includes(value))
    ) {
      throw new ConnectorError("config", "Invalid environment: UPSNAP_CONTACT (contains_secret).");
    }
  }

  const envTransport = data.MCP_TRANSPORT ?? "stdio";
  const transport = argv.includes("--http") ? "http" : envTransport;

  return {
    secret,
    extraSecrets: [...token.extras, ...password.extras],
    redactSecrets,
    baseUrl,
    authCollection: data.UPSNAP_AUTH_COLLECTION ?? "users",
    staticToken: data.UPSNAP_TOKEN === undefined ? undefined : stripBearer(data.UPSNAP_TOKEN),
    identity: data.UPSNAP_IDENTITY,
    password: data.UPSNAP_PASSWORD,
    allowWrites: data.UPSNAP_ALLOW_WRITES === "true",
    perMinute: boundedInt(data.UPSNAP_PER_MINUTE, 30, 1, 10_000, "UPSNAP_PER_MINUTE"),
    timeoutMs: boundedInt(data.UPSNAP_TIMEOUT_MS, 20_000, 100, 120_000, "UPSNAP_TIMEOUT_MS"),
    contact,
    transport,
    port: boundedInt(data.PORT, 3000, 1, 65_535, "PORT"),
    cacheTtlSec: boundedInt(data.UPSNAP_CACHE_TTL_SEC, 60, 0, 86_400, "UPSNAP_CACHE_TTL_SEC"),
    userAgent,
  };
}
