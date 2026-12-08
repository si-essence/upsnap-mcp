import { describe, expect, it } from "vitest";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { OPERATIONS, type Operation } from "../src/operations.js";
import { DANGER_ACK_REQUIRED, WRITES_DISABLED } from "../src/write-gate.js";
import {
  DEVICE_ID,
  GROUP_ID,
  IDENTITY,
  PASSWORD,
  TOKEN,
  jsonFetch,
  jsonResponse,
  runtimeFor,
  type CapturedRequest,
} from "./harness.js";
import { connectServer } from "./mcp.js";
import { readToolText } from "./result.js";

const TOOL_NAMES = [
  "upsnap_cron",
  "upsnap_devices",
  "upsnap_groups",
  "upsnap_health",
  "upsnap_permissions",
  "upsnap_ports",
  "upsnap_power",
  "upsnap_scan",
  "upsnap_settings",
  "upsnap_users",
];

const DEVICE = {
  name: "loopback",
  mac: "02:00:00:00:00:01",
  ip: "127.0.0.1",
  netmask: "255.255.255.255",
};

const TARGET = {
  name: "loopback",
  mac: "02:00:00:00:00:01",
  ip: "127.0.0.1",
  netmask: "255.255.255.255",
};

function requiredArgs(operation: Operation): Record<string, unknown> {
  const args: Record<string, unknown> = { action: operation.action };
  for (const field of [...operation.fields, ...operation.bodyFields]) {
    if (!field.required) continue;
    if (field.type === "device") args[field.name] = DEVICE;
    else if (field.type === "port_record") args[field.name] = { name: "web", number: 80 };
    else if (field.type === "group") args[field.name] = { name: "lab" };
    else if (field.type === "settings_private") args[field.name] = { lazy_ping: true };
    else if (field.type === "permission") args[field.name] = { create: false, power: [DEVICE_ID] };
    else if (field.type === "targets") args[field.name] = [TARGET];
    else if (field.type === "pb_id")
      args[field.name] =
        field.name === "id" &&
        operation.tool === "upsnap_power" &&
        operation.action.includes("group")
          ? GROUP_ID
          : DEVICE_ID;
    else if (field.type === "label") args[field.name] = "loopback";
    else if (field.type === "mac") args[field.name] = DEVICE.mac;
    else if (field.type === "ipv4") args[field.name] = DEVICE.ip;
    else if (field.type === "cron") args[field.name] = "0 0 * * *";
    else args[field.name] = "value";
  }
  if (operation.action === "wake" || operation.action === "reboot") {
    args["netmask"] = DEVICE.netmask;
  }
  return args;
}

async function withClient(
  fetchImpl: typeof fetch,
  extra: NodeJS.ProcessEnv,
  run: (client: Client) => Promise<void>,
): Promise<void> {
  const runtime = runtimeFor(fetchImpl, extra);
  const connected = await connectServer(runtime);
  try {
    await run(connected.client);
  } finally {
    await connected.close();
  }
}

async function call(
  client: Client,
  name: string,
  args: Record<string, unknown>,
): Promise<{ text: string; isError: boolean; json: Record<string, unknown> | null }> {
  const result = readToolText(await client.callTool({ name, arguments: args }));
  expect(result.text).not.toContain(TOKEN);
  expect(result.text).not.toContain(PASSWORD);
  expect(result.text).not.toContain(encodeURIComponent(PASSWORD));
  if (result.isError) return { ...result, json: null };
  return { ...result, json: JSON.parse(result.text) as Record<string, unknown> };
}

function powerUrl(captured: CapturedRequest): boolean {
  return captured.url.includes("/api/upsnap/");
}

describe("upsnap tools", () => {
  it("publishes every tool with confirm on writes and danger_ack on power and scan", async () => {
    const { fetchImpl } = jsonFetch(() => jsonResponse({ ok: true }));
    await withClient(fetchImpl, {}, async (client) => {
      const listed = await client.listTools();
      expect(listed.tools.map((tool) => tool.name).sort()).toEqual(TOOL_NAMES);
      for (const tool of listed.tools) {
        expect((tool.description ?? "").trim().length).toBeGreaterThan(40);
        const schema = JSON.stringify(tool.inputSchema);
        expect(schema).toContain("action");
        const writes = OPERATIONS.some(
          (operation) => operation.tool === tool.name && operation.write,
        );
        const dangerous = OPERATIONS.some(
          (operation) => operation.tool === tool.name && operation.dangerous,
        );
        if (writes) expect(schema).toContain("confirm");
        else expect(schema).not.toContain("confirm");
        if (dangerous) expect(schema).toContain("danger_ack");
        else expect(schema).not.toContain("danger_ack");
      }
    });
  });

  it("reads health with a raw token and adds the pin", async () => {
    const { fetchImpl, calls } = jsonFetch((captured) => {
      expect(captured.authorization).toBe(TOKEN);
      expect(captured.authorization).not.toMatch(/^Bearer /);
      expect(captured.redirect).toBe("manual");
      return jsonResponse({ code: 200, message: "API is healthy.", data: {} });
    });
    await withClient(fetchImpl, {}, async (client) => {
      const health = await call(client, "upsnap_health", { action: "check" });
      expect(health.isError).toBe(false);
      expect(health.json).toMatchObject({
        message: "API is healthy.",
        pinned: { upsnap: "5.7.3", pocketbase: "v0.41.1" },
      });
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toContain("/api/health");
  });

  it("filters devices by group and counts status", async () => {
    const { fetchImpl, calls } = jsonFetch(() =>
      jsonResponse({
        items: [
          { id: DEVICE_ID, name: "loopback", status: "offline", password: PASSWORD },
          { id: "zzzzzzzzzzzzzzz", name: "other", status: "online" },
        ],
      }),
    );
    await withClient(fetchImpl, {}, async (client) => {
      const listed = await call(client, "upsnap_devices", {
        action: "list",
        group_id: GROUP_ID,
      });
      expect(listed.isError).toBe(false);
      expect(listed.json).toMatchObject({ status_counts: { offline: 1, online: 1 } });
      expect(JSON.stringify(listed.json)).not.toContain(PASSWORD);
      expect(JSON.stringify(listed.json)).toContain("[redacted]");
    });
    const filter = new URL(calls[0]?.url ?? "http://invalid").searchParams.get("filter");
    expect(filter).toBe(`groups.id ?= "${GROUP_ID}"`);
    expect(calls[0]?.url).not.toContain("group_id=");
  });

  it("rejects unknown fields and the string true", async () => {
    const { fetchImpl, calls } = jsonFetch(() => jsonResponse({ ok: true }));
    await withClient(fetchImpl, {}, async (client) => {
      const unknown = await call(client, "upsnap_health", { action: "check", extra: 1 });
      expect(unknown.isError).toBe(true);
      expect(unknown.text.toLowerCase()).toMatch(/input|unrecognized|invalid|extra/);
      const confirm = await call(client, "upsnap_devices", {
        action: "delete",
        id: DEVICE_ID,
        confirm: "true",
      });
      expect(confirm.isError).toBe(true);
      expect(confirm.text.toLowerCase()).toMatch(/confirm|boolean|invalid/);
      const foreign = await call(client, "upsnap_power", {
        action: "wake",
        id: DEVICE_ID,
        name: "loopback",
        mac: DEVICE.mac,
        ip: DEVICE.ip,
        targets: [TARGET],
      });
      expect(foreign.isError).toBe(true);
      expect(foreign.text).toContain("targets");
    });
    expect(calls).toHaveLength(0);
  });

  it("previews, blocks, and confirms every write, and withholds danger_ack", async () => {
    const writes = OPERATIONS.filter((operation) => operation.write);
    expect(writes.length).toBeGreaterThan(10);
    const { fetchImpl, calls } = jsonFetch((captured) => {
      if (captured.url.includes("/records/")) {
        return jsonResponse({
          id: DEVICE_ID,
          name: "loopback",
          mac: DEVICE.mac,
          ip: DEVICE.ip,
          netmask: DEVICE.netmask,
          status: captured.url.includes("offline") ? "offline" : "online",
        });
      }
      if (captured.url.includes("/records")) {
        const offline = captured.url.includes("offline");
        return jsonResponse({
          items: offline
            ? [{ id: DEVICE_ID, mac: DEVICE.mac, ip: DEVICE.ip, status: "offline" }]
            : [{ id: DEVICE_ID, mac: DEVICE.mac, ip: DEVICE.ip, status: "online" }],
        });
      }
      return jsonResponse({ ok: true, id: DEVICE_ID });
    });
    await withClient(fetchImpl, {}, async (client) => {
      for (const operation of writes) {
        const args = requiredArgs(operation);
        const preview = await call(client, operation.tool, args);
        expect(preview.isError, operation.action).toBe(false);
        expect(preview.json).toMatchObject({ executed: false, dry_run: true, blocked: false });
        if (operation.dangerous) {
          const rawSummary = preview.json?.["summary"];
          if (typeof rawSummary !== "string") {
            throw new Error(`${operation.action} preview summary was not a string`);
          }
          const summary = rawSummary;
          if (operation.action === "scan") expect(summary).toContain("nmap");
          else {
            expect(summary).toContain("02:00:00:00:00:01");
            expect(summary).toContain("127.0.0.1");
          }
          if (operation.action === "wake") expect(summary).toContain("broadcast 127.0.0.1");
          const missing = await call(client, operation.tool, { ...args, confirm: true });
          expect(missing.json).toMatchObject({ blocked: true, executed: false });
          expect(missing.json?.["reason"]).toBe(DANGER_ACK_REQUIRED);
        }
      }
    });
    expect(calls.filter(powerUrl)).toHaveLength(0);

    const blockedFetch = jsonFetch(() => jsonResponse({ ok: true }));
    await withClient(blockedFetch.fetchImpl, { UPSNAP_ALLOW_WRITES: "false" }, async (client) => {
      for (const operation of writes) {
        const args = {
          ...requiredArgs(operation),
          confirm: true,
          ...(operation.dangerous ? { danger_ack: true } : {}),
        };
        const blocked = await call(client, operation.tool, args);
        expect(blocked.json, operation.action).toMatchObject({ blocked: true, executed: false });
        expect(blocked.json?.["reason"]).toBe(WRITES_DISABLED);
      }
    });
    expect(blockedFetch.calls).toHaveLength(0);

    const sent = jsonFetch((captured) => {
      if (captured.url.includes(`/records/${DEVICE_ID}`)) {
        return jsonResponse({ id: DEVICE_ID, mac: DEVICE.mac, ip: DEVICE.ip, name: "loopback" });
      }
      if (captured.url.includes("/records")) {
        const offline = captured.url.includes("offline");
        return jsonResponse({
          items: [
            {
              id: DEVICE_ID,
              mac: DEVICE.mac,
              ip: DEVICE.ip,
              status: offline ? "offline" : "online",
            },
          ],
        });
      }
      return jsonResponse({ ok: true });
    });
    await withClient(sent.fetchImpl, {}, async (client) => {
      for (const operation of writes) {
        const args = {
          ...requiredArgs(operation),
          confirm: true,
          ...(operation.dangerous ? { danger_ack: true } : {}),
        };
        const done = await call(client, operation.tool, args);
        expect(done.isError, `${operation.action} ${done.text}`).toBe(false);
        expect(done.json).toMatchObject({ executed: true, dry_run: false, blocked: false });
      }
      const mismatch = await call(client, "upsnap_power", {
        ...requiredArgs(OPERATIONS.find((operation) => operation.action === "wake") as Operation),
        confirm: true,
        danger_ack: true,
        mac: "02:00:00:00:00:02",
      });
      expect(mismatch.isError).toBe(true);
      expect(mismatch.text).toContain("was not sent");
    });
    const wakeCalls = sent.calls.filter((captured) => captured.url.includes("/api/upsnap/wake/"));
    expect(wakeCalls.length).toBe(1);
    expect(sent.calls.some((captured) => captured.url.includes("/api/upsnap/scan"))).toBe(true);
  });

  it("maps PocketBase 400, 401, 403, 404, 422, and 429 envelopes", async () => {
    const cases = [
      { status: 400, code: "[input]", message: "bad" },
      { status: 403, code: "[forbidden]", message: "no" },
      { status: 404, code: "[not-found]", message: "missing" },
      { status: 422, code: "[input]", message: "invalid" },
      { status: 429, code: "[rate-limit]", message: "slow" },
    ];
    for (const testCase of cases) {
      const { fetchImpl } = jsonFetch(() =>
        jsonResponse(
          {
            code: testCase.status,
            message: `${testCase.message} ${PASSWORD}`,
            data: { password: PASSWORD, token: TOKEN },
          },
          testCase.status,
          testCase.status === 429 ? { "retry-after": "3" } : undefined,
        ),
      );
      await withClient(fetchImpl, {}, async (client) => {
        const result = await call(client, "upsnap_health", { action: "check" });
        expect(result.isError).toBe(true);
        expect(result.text).toContain(testCase.code);
        expect(result.text).toContain(String(testCase.status));
        expect(result.text).not.toContain(PASSWORD);
        expect(result.text).not.toContain(TOKEN);
        if (testCase.status === 429) expect(result.text).toContain("retry after 3s");
      });
    }
  });

  it("logs in again once after a 401 and does not retry a second 401", async () => {
    const minted = "minted_token_value_99";
    let healthHits = 0;
    const { fetchImpl, calls } = jsonFetch((captured) => {
      if (captured.url.includes("auth-with-password")) {
        expect(captured.body).toEqual({ identity: IDENTITY, password: PASSWORD });
        expect(captured.authorization).toBeNull();
        return jsonResponse({ token: minted, record: { id: DEVICE_ID, email: IDENTITY } });
      }
      healthHits += 1;
      if (healthHits === 1) {
        return jsonResponse({ code: 401, message: "expired", data: {} }, 401);
      }
      expect(captured.authorization).toBe(minted);
      return jsonResponse({ code: 200, message: "API is healthy.", data: {} });
    });
    await withClient(
      fetchImpl,
      { UPSNAP_TOKEN: TOKEN, UPSNAP_IDENTITY: IDENTITY, UPSNAP_PASSWORD: PASSWORD },
      async (client) => {
        const ok = await call(client, "upsnap_health", { action: "check" });
        expect(ok.isError).toBe(false);
        expect(ok.text).not.toContain(minted);
        expect(ok.text).not.toContain(PASSWORD);
      },
    );
    expect(calls.filter((captured) => captured.url.includes("auth-with-password"))).toHaveLength(1);
    expect(calls.filter((captured) => captured.url.includes("/api/health"))).toHaveLength(2);

    let hits = 0;
    const again = jsonFetch((captured) => {
      if (captured.url.includes("auth-with-password")) {
        return jsonResponse({ token: minted, record: {} });
      }
      hits += 1;
      return jsonResponse({ code: 401, message: `no ${PASSWORD}`, data: {} }, 401);
    });
    await withClient(
      again.fetchImpl,
      { UPSNAP_TOKEN: TOKEN, UPSNAP_IDENTITY: IDENTITY, UPSNAP_PASSWORD: PASSWORD },
      async (client) => {
        const failed = await call(client, "upsnap_health", { action: "check" });
        expect(failed.isError).toBe(true);
        expect(failed.text).toContain("[unauthorized]");
        expect(failed.text).not.toContain(PASSWORD);
        expect(failed.text).not.toContain(minted);
      },
    );
    expect(hits).toBe(2);
    expect(
      again.calls.filter((captured) => captured.url.includes("auth-with-password")),
    ).toHaveLength(1);
  });

  it("does not re-auth a static token when no password is configured", async () => {
    const { fetchImpl, calls } = jsonFetch(() =>
      jsonResponse({ code: 401, message: "no", data: {} }, 401),
    );
    await withClient(fetchImpl, {}, async (client) => {
      const failed = await call(client, "upsnap_health", { action: "check" });
      expect(failed.isError).toBe(true);
      expect(failed.text).toContain("[unauthorized]");
    });
    expect(calls).toHaveLength(1);
  });
});
