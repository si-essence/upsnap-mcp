import { TtlCache } from "./cache.js";
import type { Config } from "./config.js";
import { CONNECTOR_NAME } from "./constants.js";
import { HttpClient } from "./http.js";
import { bindLogger, createLogger, type Logger } from "./log.js";
import { SlidingWindowLimiter } from "./rate-limit.js";
import { createSecretScope, type SecretScope } from "./redact.js";

export interface Runtime {
  config: Config;
  client: HttpClient;
  secrets: readonly string[];
  scope: SecretScope;
  logger: Logger;
  cacheTtlSec: number;
}

export interface RuntimeOverrides {
  fetchImpl?: typeof fetch;
  now?: () => number;
  logger?: Logger;
}

export function createRuntime(config: Config, overrides: RuntimeOverrides = {}): Runtime {
  const now = overrides.now ?? Date.now;
  const scope = createSecretScope(config.redactSecrets);
  const logger = overrides.logger ? bindLogger(overrides.logger, scope) : createLogger(scope);
  const client = new HttpClient({
    config,
    fetchImpl: overrides.fetchImpl ?? fetch,
    cache: new TtlCache(now),
    limiter: new SlidingWindowLimiter(config.perMinute, 60_000, now),
    logger,
    label: CONNECTOR_NAME,
    scope,
  });
  return {
    config,
    client,
    secrets: config.redactSecrets,
    scope,
    logger,
    cacheTtlSec: config.cacheTtlSec,
  };
}
