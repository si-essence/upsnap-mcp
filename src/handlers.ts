import { PINNED_POCKETBASE, PINNED_UPSNAP } from "./constants.js";
import { ConnectorError } from "./errors.js";
import { effectFor, requireText, targetsFrom } from "./effects.js";
import type {
  CronInput,
  DevicesInput,
  GroupsInput,
  HealthInput,
  PermissionsInput,
  PortsInput,
  PowerInput,
  ScanInput,
  SettingsInput,
  UsersInput,
} from "./fields.js";
import { definedQuery, fillPath } from "./json.js";
import type { QueryMap, QueryValue } from "./http.js";
import { jsonValueSchema } from "./schemas.js";
import { SOURCE_COMMIT, requireOp, type HttpMethod, type Operation } from "./operations.js";
import { currentSecretScope, redactUnknown, type SecretScope } from "./redact.js";
import type { Runtime } from "./runtime.js";
import { sanitizePayload } from "./sanitize.js";
import { withWrite, type WritePlan } from "./write-gate.js";

function asArgs(value: object): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) out[key] = entry;
  return out;
}

function requirePresent(value: unknown, label: string): unknown {
  if (value === undefined) {
    throw new ConnectorError("input", `${label} is required for this action.`);
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function pathParamsOf(operation: Operation, args: Record<string, unknown>): Record<string, string> {
  const params: Record<string, string> = {};
  for (const name of operation.pathParams) {
    const value = requirePresent(args[name], name);
    if (typeof value !== "string" || value.length === 0) {
      throw new ConnectorError("input", `${name} is required for this action.`);
    }
    params[name] = value;
  }
  return params;
}

function queryOf(operation: Operation, args: Record<string, unknown>): QueryMap | undefined {
  const record: Record<string, QueryValue | undefined> = {};
  let groupId: string | undefined;
  let filter: string | undefined;
  for (const field of operation.fields) {
    if (field.in !== "query") continue;
    const value = args[field.name];
    if (field.required) requirePresent(value, field.name);
    if (value === undefined) continue;
    if (field.type === "group_id") {
      if (typeof value !== "string") {
        throw new ConnectorError("input", "group_id must be a string.");
      }
      groupId = value;
      continue;
    }
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      if (field.name === "filter" && typeof value === "string") filter = value;
      else record[field.name] = value;
      continue;
    }
    throw new ConnectorError("input", `${field.name} must be a string, number, or boolean.`);
  }
  if (groupId !== undefined) {
    const clause = `groups.id ?= "${groupId}"`;
    record["filter"] =
      filter === undefined || filter.length === 0 ? clause : `(${filter}) && ${clause}`;
  } else if (filter !== undefined) {
    record["filter"] = filter;
  }
  return definedQuery(record);
}

function bodyOf(operation: Operation, args: Record<string, unknown>): unknown {
  if (operation.bodyFields.length === 1) {
    const only = operation.bodyFields[0];
    if (only !== undefined && only.type !== "cron") {
      const value = args[only.name];
      if (only.required) requirePresent(value, only.name);
      if (value === undefined) return undefined;
      assertCreate(operation.action, only.type, value);
      return value;
    }
  }
  if (operation.bodyFields.length === 0) return undefined;
  const body: Record<string, unknown> = {};
  for (const field of operation.bodyFields) {
    const value = args[field.name];
    if (field.required) requirePresent(value, field.name);
    if (value === undefined) continue;
    body[field.name] = value;
  }
  return Object.keys(body).length === 0 ? undefined : body;
}

function assertCreate(action: string, type: string, value: unknown): void {
  if (action !== "create") return;
  if (!isRecord(value)) throw new ConnectorError("input", "Record body must be an object.");
  const need = (key: string): void => {
    const entry = value[key];
    if (typeof entry === "string" && entry.length > 0) return;
    if (typeof entry === "number") return;
    throw new ConnectorError("input", `${key} is required to create this record.`);
  };
  if (type === "device") {
    need("name");
    need("mac");
    need("ip");
    return;
  }
  if (type === "port_record") {
    need("name");
    need("number");
    return;
  }
  if (type === "group") need("name");
}

function planFor(
  operation: Operation,
  path: string,
  body: unknown,
  query: QueryMap | undefined,
  summary: string,
): WritePlan {
  if (operation.method === "HEAD" || operation.method === "ANY") {
    throw new ConnectorError("config", "Write plan cannot use this method.");
  }
  return {
    method: operation.method,
    path,
    query,
    body,
    headers: undefined,
    summary,
    warnings: operation.warnings,
    dangerous: operation.dangerous,
  };
}

async function send(
  runtime: Runtime,
  method: HttpMethod,
  path: string,
  query: QueryMap | undefined,
  body: unknown,
  write: boolean,
): Promise<unknown> {
  if (method === "GET") {
    return runtime.client.getJson(
      { path, query, ttlSec: write ? 0 : runtime.cacheTtlSec },
      jsonValueSchema,
    );
  }
  const request = { path, query, body, headers: undefined };
  if (method === "POST") return runtime.client.postJson(request, jsonValueSchema);
  if (method === "PUT") return runtime.client.putJson(request, jsonValueSchema);
  if (method === "PATCH") return runtime.client.patchJson(request, jsonValueSchema);
  if (method === "DELETE") return runtime.client.deleteJson(request, jsonValueSchema);
  throw new ConnectorError("config", "Unsupported HTTP method.");
}

function present(payload: unknown, scope: SecretScope): Record<string, unknown> {
  return sanitizePayload(payload, scope);
}

function boolArg(value: unknown, label: string): boolean | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "boolean") throw new ConnectorError("input", `${label} must be a boolean.`);
  return value;
}

function macKey(value: string): string {
  return value.toLowerCase();
}

function recordMac(record: Record<string, unknown>): string {
  const mac = record["mac"];
  return typeof mac === "string" ? macKey(mac) : "";
}

function recordIp(record: Record<string, unknown>): string {
  const ip = record["ip"];
  return typeof ip === "string" ? ip : "";
}

async function loadDevice(runtime: Runtime, id: string): Promise<Record<string, unknown>> {
  const payload = await send(
    runtime,
    "GET",
    fillPath("/api/collections/devices/records/{id}", { id }),
    undefined,
    undefined,
    true,
  );
  if (!isRecord(payload))
    throw new ConnectorError("upstream", "Device response was not an object.");
  return payload;
}

async function assertDeviceIdentity(
  runtime: Runtime,
  args: Record<string, unknown>,
): Promise<void> {
  const id = requireText(args, "id");
  const device = await loadDevice(runtime, id);
  const mac = macKey(requireText(args, "mac"));
  const ip = requireText(args, "ip");
  if (recordMac(device) !== mac || recordIp(device) !== ip) {
    throw new ConnectorError(
      "input",
      "Device id does not match the named MAC and IP. The power action was not sent.",
    );
  }
}

async function assertGroupTargets(
  runtime: Runtime,
  args: Record<string, unknown>,
  status: "offline" | "online",
): Promise<void> {
  const id = requireText(args, "id");
  const targets = targetsFrom(args["targets"]);
  const expected = new Set(targets.map((target) => macKey(target.mac)));
  const payload = await send(
    runtime,
    "GET",
    "api/collections/devices/records",
    {
      filter: `groups.id ?= "${id}" && status = "${status}"`,
      perPage: 200,
    },
    undefined,
    true,
  );
  if (!isRecord(payload) || !Array.isArray(payload["items"])) {
    throw new ConnectorError("upstream", "Device list was not a PocketBase page.");
  }
  const found = new Set<string>();
  for (const item of payload["items"]) {
    if (!isRecord(item)) continue;
    const mac = recordMac(item);
    if (mac.length > 0) found.add(mac);
  }
  if (found.size !== expected.size) {
    throw new ConnectorError(
      "input",
      `Group ${status} devices do not match the named targets. The power action was not sent.`,
    );
  }
  for (const mac of expected) {
    if (!found.has(mac)) {
      throw new ConnectorError(
        "input",
        "A named target is not in the group with the expected status. The power action was not sent.",
      );
    }
  }
}

function statusCounts(payload: unknown): Record<string, number> | undefined {
  if (!isRecord(payload) || !Array.isArray(payload["items"])) return undefined;
  const counts: Record<string, number> = {};
  for (const item of payload["items"]) {
    if (!isRecord(item)) continue;
    const status = item["status"];
    if (typeof status !== "string" || status.length === 0) continue;
    counts[status] = (counts[status] ?? 0) + 1;
  }
  return counts;
}

export async function dispatch(
  runtime: Runtime,
  tool: string,
  args: object,
): Promise<Record<string, unknown>> {
  const record = asArgs(args);
  const action = record["action"];
  if (typeof action !== "string") throw new ConnectorError("input", "action is required.");
  const operation = requireOp(tool, action);
  const path = fillPath(operation.path, pathParamsOf(operation, record));
  const query = queryOf(operation, record);
  const body = bodyOf(operation, record);
  const scope = currentSecretScope(runtime.scope);
  if (operation.write) {
    const summary = operation.dangerous ? effectFor(action, record) : operation.summary;
    const plan = planFor(operation, path, body, query, summary);
    const confirm = boolArg(record["confirm"], "confirm");
    const dangerAck = boolArg(record["danger_ack"], "danger_ack");
    return withWrite(runtime, confirm, dangerAck, plan, async () => {
      if (operation.dangerous && tool === "upsnap_power") {
        if (action === "wake_group") await assertGroupTargets(runtime, record, "offline");
        else if (action === "shutdown_group") await assertGroupTargets(runtime, record, "online");
        else if (action !== "scan") await assertDeviceIdentity(runtime, record);
      }
      const result = await send(runtime, operation.method, plan.path, query, body, true);
      return present(result, scope);
    });
  }
  const result = await send(runtime, operation.method, path, query, body, false);
  const shown = present(result, scope);
  if (action === "check") {
    shown["pinned"] = {
      upsnap: PINNED_UPSNAP,
      commit: SOURCE_COMMIT,
      pocketbase: PINNED_POCKETBASE,
    };
  }
  if (action === "list" && tool === "upsnap_devices") {
    const counts = statusCounts(result);
    if (counts !== undefined) shown["status_counts"] = redactUnknown(counts, scope);
  }
  return shown;
}

export async function handleHealth(
  runtime: Runtime,
  args: HealthInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_health", args);
}

export async function handleDevices(
  runtime: Runtime,
  args: DevicesInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_devices", args);
}

export async function handlePorts(
  runtime: Runtime,
  args: PortsInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_ports", args);
}

export async function handleGroups(
  runtime: Runtime,
  args: GroupsInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_groups", args);
}

export async function handleSettings(
  runtime: Runtime,
  args: SettingsInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_settings", args);
}

export async function handlePermissions(
  runtime: Runtime,
  args: PermissionsInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_permissions", args);
}

export async function handleUsers(
  runtime: Runtime,
  args: UsersInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_users", args);
}

export async function handlePower(
  runtime: Runtime,
  args: PowerInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_power", args);
}

export async function handleScan(
  runtime: Runtime,
  args: ScanInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_scan", args);
}

export async function handleCron(
  runtime: Runtime,
  args: CronInput,
): Promise<Record<string, unknown>> {
  return dispatch(runtime, "upsnap_cron", args);
}
