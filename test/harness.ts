import { loadConfig } from "../src/config.js";
import { AUTHORIZATION_HEADER } from "../src/constants.js";
import { createRuntime, type Runtime } from "../src/runtime.js";

export const TOKEN = "ups_token_value_99_abcdef";
export const PASSWORD = 'p@ss"word/99';
export const IDENTITY = "upsnap-user@example.com";
export const BASE = "https://upsnap.test";
export const DEVICE_ID = "abcdefghijklmno";
export const GROUP_ID = "groupid23456789";

export function env(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    UPSNAP_URL: BASE,
    UPSNAP_TOKEN: TOKEN,
    UPSNAP_CACHE_TTL_SEC: "0",
    UPSNAP_ALLOW_WRITES: "true",
    UPSNAP_AUTH_COLLECTION: "_superusers",
    ...extra,
  };
}

export function runtimeFor(
  fetchImpl: typeof fetch,
  extra: NodeJS.ProcessEnv = {},
  now?: () => number,
): Runtime {
  return createRuntime(loadConfig(env(extra), []), {
    fetchImpl,
    ...(now === undefined ? {} : { now }),
  });
}

export function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

export interface CapturedRequest {
  method: string;
  url: string;
  authorization: string | null;
  accept: string | null;
  contentType: string | null;
  redirect: RequestRedirect | undefined;
  body: unknown;
}

export function capturedFrom(input: RequestInfo | URL, init?: RequestInit): CapturedRequest {
  const headers = new Headers(init?.headers);
  let body: unknown;
  if (init?.body === undefined) body = undefined;
  else if (typeof init.body === "string") {
    try {
      body = JSON.parse(init.body) as unknown;
    } catch {
      body = init.body;
    }
  } else body = init.body;
  return {
    method: init?.method ?? "GET",
    url: requestUrl(input),
    authorization: headers.get(AUTHORIZATION_HEADER),
    accept: headers.get("accept"),
    contentType: headers.get("content-type"),
    redirect: init?.redirect,
    body,
  };
}

export function jsonFetch(impl: (captured: CapturedRequest) => Response | Promise<Response>): {
  fetchImpl: typeof fetch;
  calls: CapturedRequest[];
} {
  const calls: CapturedRequest[] = [];
  const fetchImpl: typeof fetch = (input, init) => {
    const captured = capturedFrom(input, init);
    calls.push(captured);
    return Promise.resolve(impl(captured));
  };
  return { fetchImpl, calls };
}

export function jsonResponse(
  body: unknown,
  status = 200,
  headers?: Record<string, string>,
): Response {
  const extra = headers ?? {};
  if (body === null || body === undefined) {
    return new Response(null, { status, headers: extra });
  }
  if (typeof body === "string") {
    return new Response(body, {
      status,
      headers: { "content-type": "text/plain", ...extra },
    });
  }
  return Response.json(body, { status, headers: extra });
}
