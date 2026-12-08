#!/usr/bin/env node
/**
 * Generate upsnap.routes.json and src/operations.ts from spec/api-inventory.json.
 *
 *   node scripts/gen-operations.mjs
 *   node scripts/gen-operations.mjs --check
 *   node scripts/gen-operations.mjs --source-root /path/to/UpSnap --check
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const specPath = join(root, "spec", "api-inventory.json");
const routesPath = join(root, "upsnap.routes.json");
const outPath = join(root, "src", "operations.ts");
const PINNED_VERSION = "5.7.3";
const PINNED_LICENSE = "MIT";
const PINNED_COMMIT = "14b9e031d5a97728820fd978dac2fd78fc457005";

const WRITE_GATE =
  "Requires confirm true and UPSNAP_ALLOW_WRITES=true. Otherwise this is a dry-run preview and no HTTP write is sent.";
const DANGER_GATE =
  "Also requires danger_ack true. Without it the action is not sent. Power actions and network scan can affect machines or the LAN.";

const pbId = (required = true) => ({ name: "id", required, type: "pb_id" });
const page = () => ({ name: "page", required: false, type: "page" });
const perPage = () => ({ name: "perPage", required: false, type: "per_page" });
const sort = () => ({ name: "sort", required: false, type: "sort" });
const filter = () => ({ name: "filter", required: false, type: "filter" });
const expand = () => ({ name: "expand", required: false, type: "expand" });
const groupId = () => ({ name: "group_id", required: false, type: "group_id" });
const listQuery = [page(), perPage(), sort(), filter(), expand()];
const deviceListQuery = [...listQuery, groupId()];

const nameField = () => ({ name: "name", required: true, type: "label" });
const mac = () => ({ name: "mac", required: true, type: "mac" });
const ip = () => ({ name: "ip", required: true, type: "ipv4" });
const netmask = () => ({ name: "netmask", required: false, type: "netmask" });
const command = () => ({ name: "command", required: false, type: "command" });
const solPort = () => ({ name: "sol_port", required: false, type: "port" });
const asyncQuery = () => ({ name: "async", required: false, type: "boolean" });
const targets = () => ({ name: "targets", required: true, type: "targets" });
const scanRange = () => ({ name: "scan_range", required: false, type: "cidr" });

function read(tool, action, summary, extra = {}) {
  return {
    write: false,
    destructive: false,
    dangerous: false,
    tool,
    action,
    summary,
    path: extra.path ?? [],
    query: extra.query ?? [],
    body: extra.body ?? [],
    preview: extra.preview ?? [],
  };
}

function write(tool, action, summary, extra = {}) {
  const dangerous = extra.dangerous === true;
  const warning = dangerous
    ? `${summary} ${WRITE_GATE} ${DANGER_GATE}`
    : `${summary} ${WRITE_GATE}`;
  return {
    write: true,
    destructive: extra.destructive === true || dangerous,
    dangerous,
    tool,
    action,
    summary,
    warning,
    path: extra.path ?? [],
    query: extra.query ?? [],
    body: extra.body ?? [],
    preview: extra.preview ?? [],
  };
}

const devicePreview = [nameField(), mac(), ip(), netmask(), command()];
const groupPreview = [nameField(), targets()];

/** @type {Record<string, object>} */
const MAP = {
  "GET /api/health": read(
    "upsnap_health",
    "check",
    "Read PocketBase health. The connector adds the pinned UpSnap 5.7.3 and PocketBase v0.41.1 versions because this release has no version route.",
  ),
  "GET /api/upsnap/manifest.webmanifest": read(
    "upsnap_health",
    "manifest",
    "Read the web app manifest, including the public website title when one is set.",
  ),
  "GET /api/collections/devices/records": read(
    "upsnap_devices",
    "list",
    "List devices with status. group_id is sent as a PocketBase filter on groups.id. page, perPage, sort, filter, and expand are forwarded.",
    { query: deviceListQuery },
  ),
  "GET /api/collections/devices/records/{id}": read(
    "upsnap_devices",
    "get",
    "Read one device, including status, MAC, IP, netmask, and command fields. Password fields are redacted.",
    { path: [pbId()] },
  ),
  "POST /api/collections/devices/records": write(
    "upsnap_devices",
    "create",
    "Create a device. name, mac, and ip are required inside device. status is not set by this client.",
    { body: [{ name: "device", required: true, type: "device" }] },
  ),
  "PATCH /api/collections/devices/records/{id}": write(
    "upsnap_devices",
    "update",
    "Update a device. Only fields present in device are sent. status is not a client field.",
    { path: [pbId()], body: [{ name: "device", required: true, type: "device" }] },
  ),
  "DELETE /api/collections/devices/records/{id}": write(
    "upsnap_devices",
    "delete",
    "Delete a device record.",
    { destructive: true, path: [pbId()] },
  ),
  "GET /api/collections/ports/records": read(
    "upsnap_ports",
    "list",
    "List ports. page, perPage, sort, filter, and expand are forwarded.",
    { query: listQuery },
  ),
  "GET /api/collections/ports/records/{id}": read("upsnap_ports", "get", "Read one port.", {
    path: [pbId()],
  }),
  "POST /api/collections/ports/records": write(
    "upsnap_ports",
    "create",
    "Create a port. name and number are required inside port.",
    { body: [{ name: "port", required: true, type: "port_record" }] },
  ),
  "PATCH /api/collections/ports/records/{id}": write(
    "upsnap_ports",
    "update",
    "Update a port. Only fields present in port are sent.",
    { path: [pbId()], body: [{ name: "port", required: true, type: "port_record" }] },
  ),
  "DELETE /api/collections/ports/records/{id}": write("upsnap_ports", "delete", "Delete a port.", {
    destructive: true,
    path: [pbId()],
  }),
  "GET /api/collections/device_groups/records": read(
    "upsnap_groups",
    "list",
    "List groups. page, perPage, sort, filter, and expand are forwarded.",
    { query: listQuery },
  ),
  "GET /api/collections/device_groups/records/{id}": read(
    "upsnap_groups",
    "get",
    "Read one group.",
    {
      path: [pbId()],
    },
  ),
  "POST /api/collections/device_groups/records": write(
    "upsnap_groups",
    "create",
    "Create a group. name is required inside group.",
    { body: [{ name: "group", required: true, type: "group" }] },
  ),
  "PATCH /api/collections/device_groups/records/{id}": write(
    "upsnap_groups",
    "update",
    "Update a group name.",
    { path: [pbId()], body: [{ name: "group", required: true, type: "group" }] },
  ),
  "DELETE /api/collections/device_groups/records/{id}": write(
    "upsnap_groups",
    "delete",
    "Delete a group. Devices keep their other relations.",
    { destructive: true, path: [pbId()] },
  ),
  "GET /api/collections/settings_public/records": read(
    "upsnap_settings",
    "public_list",
    "Read public settings records (website title, setup flag, favicon name).",
    { query: listQuery },
  ),
  "GET /api/collections/settings_public/records/{id}": read(
    "upsnap_settings",
    "public_get",
    "Read one public settings record.",
    { path: [pbId()] },
  ),
  "GET /api/collections/settings_private/records": read(
    "upsnap_settings",
    "private_list",
    "Read private settings, including the ping interval, lazy ping, scan range, and IP tracking interval.",
    { query: listQuery },
  ),
  "GET /api/collections/settings_private/records/{id}": read(
    "upsnap_settings",
    "private_get",
    "Read one private settings record.",
    { path: [pbId()] },
  ),
  "PATCH /api/collections/settings_private/records/{id}": write(
    "upsnap_settings",
    "private_update",
    "Update private settings. scan_range changes what a later network scan would probe.",
    { path: [pbId()], body: [{ name: "settings", required: true, type: "settings_private" }] },
  ),
  "GET /api/collections/permissions/records": read(
    "upsnap_permissions",
    "list",
    "List permission rows (create flag and per-device read, update, delete, and power lists).",
    { query: listQuery },
  ),
  "GET /api/collections/permissions/records/{id}": read(
    "upsnap_permissions",
    "get",
    "Read one permission row.",
    { path: [pbId()] },
  ),
  "PATCH /api/collections/permissions/records/{id}": write(
    "upsnap_permissions",
    "update",
    "Update a permission row. Device id lists replace the fields you send.",
    { path: [pbId()], body: [{ name: "permission", required: true, type: "permission" }] },
  ),
  "GET /api/collections/users/records": read(
    "upsnap_users",
    "list",
    "List users. Password hashes are not returned by PocketBase. Email is not redacted.",
    { query: listQuery },
  ),
  "GET /api/collections/users/records/{id}": read("upsnap_users", "get", "Read one user.", {
    path: [pbId()],
  }),
  "GET /api/upsnap/wake/{id}": write(
    "upsnap_power",
    "wake",
    "Wake one device. With an empty wake command, UpSnap sends a WoL magic packet to UDP ports 9 and 7 on the broadcast of the device IP and netmask, and a unicast to the device IP. A wake command runs on the UpSnap host instead.",
    {
      dangerous: true,
      path: [pbId()],
      query: [asyncQuery()],
      preview: [...devicePreview],
    },
  ),
  "GET /api/upsnap/sleep/{id}": write(
    "upsnap_power",
    "sleep",
    "Sleep one device by HTTP GET to its Sleep-on-LAN URL (http://ip:sol_port/sleep). This contacts the device IP.",
    {
      dangerous: true,
      path: [pbId()],
      query: [asyncQuery()],
      preview: [nameField(), mac(), ip(), solPort()],
    },
  ),
  "GET /api/upsnap/reboot/{id}": write(
    "upsnap_power",
    "reboot",
    "Reboot one device. UpSnap runs the shutdown command, waits 15 seconds, then wakes the device.",
    {
      dangerous: true,
      path: [pbId()],
      query: [asyncQuery()],
      preview: [...devicePreview],
    },
  ),
  "GET /api/upsnap/shutdown/{id}": write(
    "upsnap_power",
    "shutdown",
    "Shut down one device by running its shutdown command on the UpSnap host.",
    {
      dangerous: true,
      path: [pbId()],
      query: [asyncQuery()],
      preview: [nameField(), mac(), ip(), command()],
    },
  ),
  "GET /api/upsnap/wakegroup/{id}": write(
    "upsnap_power",
    "wake_group",
    "Wake every offline device in a group. UpSnap does not limit the call to a subset.",
    {
      dangerous: true,
      path: [pbId()],
      query: [asyncQuery()],
      preview: groupPreview,
    },
  ),
  "GET /api/upsnap/shutdowngroup/{id}": write(
    "upsnap_power",
    "shutdown_group",
    "Shut down every online device in a group by running each device's shutdown command on the UpSnap host.",
    {
      dangerous: true,
      path: [pbId()],
      query: [asyncQuery()],
      preview: groupPreview,
    },
  ),
  "GET /api/upsnap/scan": write(
    "upsnap_scan",
    "scan",
    "Scan the LAN. UpSnap runs nmap -sn against settings_private.scan_range on the UpSnap host.",
    { dangerous: true, preview: [scanRange()] },
  ),
  "POST /api/upsnap/validate-cron": write(
    "upsnap_cron",
    "validate",
    "Validate a cron expression with UpSnap's parser (optional seconds). This does not save a schedule.",
    { body: [{ name: "cron", required: true, type: "cron" }] },
  ),
};

const COLLECTION_SKIP = {
  "POST /api/collections/settings_public/records":
    "Public settings are a singleton UpSnap maintains. Creating another row is not a supported tool.",
  "PATCH /api/collections/settings_public/records/{id}":
    "Public settings writes are outside this connector. Read the row, and change private settings through private_update.",
  "DELETE /api/collections/settings_public/records/{id}":
    "Deleting the public settings singleton would break the dashboard. It is not a tool.",
  "POST /api/collections/settings_private/records":
    "Private settings are a singleton UpSnap maintains. Creating another row is not a supported tool.",
  "DELETE /api/collections/settings_private/records/{id}":
    "Deleting the private settings singleton would break ping and scan. Update it instead.",
  "POST /api/collections/permissions/records":
    "Permission rows are created in the UpSnap UI for a user. This connector updates an existing row.",
  "DELETE /api/collections/permissions/records/{id}":
    "Deleting a permission row removes a user's device rights. This connector updates the row instead.",
  "POST /api/collections/users/records":
    "Creating users can set a password. Account provisioning is not a tool. Use the UpSnap UI or the superuser CLI.",
  "PATCH /api/collections/users/records/{id}":
    "Updating a user can change email or password. Account edits are not a tool.",
  "DELETE /api/collections/users/records/{id}":
    "Deleting a user is account administration and is not a tool.",
};

function exclusionReason(route) {
  const key = `${route.method} ${route.path}`;
  if (MAP[key] !== undefined) return undefined;
  if (COLLECTION_SKIP[key] !== undefined) return COLLECTION_SKIP[key];
  if (route.bucket === "upsnap" && route.path === "/{path...}") {
    return "SvelteKit frontend catch-all registered as GET /{path...}. It serves the dashboard, not JSON.";
  }
  if (route.bucket === "pocketbase") {
    if (route.path === "/api/health") return undefined;
    if (route.path.includes("oauth2") || route.path.includes("auth-")) {
      return "PocketBase auth or OAuth2 route. The connector logs in itself and does not expose this as a tool.";
    }
    if (route.path.startsWith("/api/realtime")) {
      return "PocketBase realtime SSE or subscription post. A long-lived stream is not an MCP tool call.";
    }
    if (route.path.startsWith("/api/files") || route.path.startsWith("/api/backups")) {
      return "PocketBase file or backup bytes. Binary download and restore are excluded.";
    }
    if (route.path.startsWith("/api/logs")) {
      return "PocketBase request logs can contain tokens and addresses. Log admin is excluded.";
    }
    if (route.path.startsWith("/api/crons")) {
      return "PocketBase cron admin can run internal jobs. UpSnap schedules stay on device records. Excluded.";
    }
    if (route.path.startsWith("/api/settings") || route.path.startsWith("/api/collections")) {
      return "PocketBase admin settings or collection schema API. It can rewrite the database schema. Excluded.";
    }
    if (route.path === "/api/batch") {
      return "PocketBase batch writes many records in one transaction. It is not a single gated tool.";
    }
    if (route.path === "/api/sql") {
      return "PocketBase SQL console is superuser raw SQL. It is excluded.";
    }
    if (route.path.startsWith("/_/")) {
      return "PocketBase admin UI static files, registered when the admin UI is compiled in. Not a JSON API.";
    }
    return "PocketBase built-in route that is outside the UpSnap device, port, group, settings, and permission tools.";
  }
  return undefined;
}

function treeHash(files, routes) {
  const lines = [
    ...files.map((file) => `${file.path} ${file.sha256}`),
    ...routes.map((route) => `${route.method} ${route.path} ${route.operationId}`),
  ];
  return createHash("sha256")
    .update(`${lines.join("\n")}\n`)
    .digest("hex");
}

function loadInventory() {
  const inventory = JSON.parse(readFileSync(specPath, "utf8"));
  if (inventory.version !== PINNED_VERSION) {
    throw new Error(`Inventory version ${inventory.version} != ${PINNED_VERSION}`);
  }
  if (inventory.license !== PINNED_LICENSE) {
    throw new Error(`Inventory license ${inventory.license} != ${PINNED_LICENSE}`);
  }
  if (inventory.commit !== PINNED_COMMIT) {
    throw new Error(`Inventory commit ${inventory.commit} != ${PINNED_COMMIT}`);
  }
  const hashed = treeHash(inventory.files, inventory.routes);
  if (inventory.routeTreeSha256 !== hashed) {
    throw new Error(
      `routeTreeSha256 mismatch. Inventory has ${inventory.routeTreeSha256}, computed ${hashed}.`,
    );
  }
  if (inventory.files[0]?.sha256 !== inventory.sourceSha256) {
    throw new Error("sourceSha256 does not match the pinned pb.go hash.");
  }
  return inventory;
}

function verifySource(inventory, sourceRoot) {
  for (const file of inventory.files) {
    const bytes = readFileSync(join(sourceRoot, file.path));
    const digest = createHash("sha256").update(bytes).digest("hex");
    if (digest !== file.sha256) throw new Error(`sha256 mismatch for ${file.path}`);
  }
}

function buildRow(operation, mapped) {
  const path = mapped.path ?? [];
  const query = mapped.query ?? [];
  const body = mapped.body ?? [];
  const preview = mapped.preview ?? [];
  const fields = [
    ...path.map((field) => ({ ...field, in: "path" })),
    ...query.map((field) => ({ ...field, in: "query" })),
    ...preview.map((field) => ({ ...field, in: "preview" })),
  ];
  return {
    method: operation.method,
    path: operation.path,
    routeId: operation.operationId,
    operationId: operation.operationId,
    tool: mapped.tool,
    action: mapped.action,
    write: mapped.write,
    destructive: mapped.destructive,
    dangerous: mapped.dangerous,
    kind: "json",
    summary: mapped.summary,
    pathParams: path.map((field) => field.name),
    queryParams: query.map((field) => field.name),
    fields,
    bodyFields: body.map((field) => ({
      name: field.name,
      type: field.type,
      required: field.required,
    })),
    warnings: mapped.warning === undefined ? [] : [mapped.warning],
  };
}

function planOperations(operations) {
  for (const key of Object.keys(MAP)) {
    if (!operations.some((item) => `${item.method} ${item.path}` === key)) {
      throw new Error(`Mapped route is not in the inventory: ${key}`);
    }
  }
  const rows = [];
  const exclusions = [];
  const pairs = new Set();
  const missing = [];
  for (const operation of operations) {
    const key = `${operation.method} ${operation.path}`;
    const mapped = MAP[key];
    if (mapped !== undefined) {
      if (!/^upsnap_[a-z0-9_]+$/.test(mapped.tool)) throw new Error(`Bad tool name ${mapped.tool}`);
      const pair = `${mapped.tool}:${mapped.action}`;
      if (pairs.has(pair)) throw new Error(`Duplicate tool action ${pair}`);
      pairs.add(pair);
      rows.push(buildRow(operation, mapped));
      continue;
    }
    const reason = exclusionReason(operation);
    if (reason === undefined) {
      missing.push(key);
      continue;
    }
    if (reason.length < 20) throw new Error(`Exclusion reason too short for ${key}`);
    exclusions.push({
      method: operation.method,
      path: operation.path,
      routeId: operation.operationId,
      operationId: operation.operationId,
      reason,
    });
  }
  if (missing.length > 0) {
    throw new Error(`Unmapped UpSnap operations (map or exclude each): ${missing.join(", ")}`);
  }
  return { rows, exclusions };
}

function tsString(value) {
  return JSON.stringify(value);
}

function emitObjectList(items, indent) {
  if (items.length === 0) return "[]";
  if (items.length === 1) return `[${items[0]}]`;
  const inner = indent + "  ";
  return `[\n${items.map((item) => `${inner}${item}`).join(",\n")},\n${indent}]`;
}

function emitFields(fields, withIn, indent) {
  const items = fields.map((field) => {
    const loc = withIn && field.in !== undefined ? `, in: ${tsString(field.in)}` : "";
    return `{ name: ${tsString(field.name)}, type: ${tsString(field.type)}, required: ${field.required}${loc} }`;
  });
  return emitObjectList(items, indent);
}

function emitRow(row) {
  const warningItems = row.warnings.map((item) => tsString(item));
  const oneLineWarnings = `[${warningItems.join(", ")}]`;
  const warnings =
    warningItems.length === 0
      ? "[]"
      : oneLineWarnings.length <= 80
        ? oneLineWarnings
        : `[\n      ${warningItems.join(",\n      ")},\n    ]`;
  return `  row(${tsString(row.method)}, ${tsString(row.path)}, ${tsString(row.tool)}, {
    action: ${tsString(row.action)},
    routeId: ${tsString(row.routeId)},
    operationId: ${tsString(row.operationId)},
    write: ${row.write},
    destructive: ${row.destructive},
    dangerous: ${row.dangerous},
    kind: ${tsString(row.kind)},
    summary: ${tsString(row.summary)},
    pathParams: [${row.pathParams.map((name) => tsString(name)).join(", ")}],
    queryParams: [${row.queryParams.map((name) => tsString(name)).join(", ")}],
    fields: ${emitFields(row.fields, true, "    ")},
    bodyFields: ${emitFields(row.bodyFields, false, "    ")},
    warnings: ${warnings},
  })`;
}

function emitExclusions(exclusions) {
  if (exclusions.length === 0) return "";
  return exclusions
    .map(
      (row) => `  {
    method: ${tsString(row.method)},
    path: ${tsString(row.path)},
    routeId: ${tsString(row.routeId)},
    operationId: ${tsString(row.operationId)},
    reason:
      ${tsString(row.reason)},
  }`,
    )
    .join(",\n");
}

function emitOperations(rows, exclusions) {
  return `/** Generated by scripts/gen-operations.mjs from seriousm4x/UpSnap 5.7.3 spec/api-inventory.json. Do not edit by hand. */

import { ConnectorError } from "./errors.js";

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "ANY";
export type ResponseKind = "json";

export interface FieldSchema {
  readonly name: string;
  readonly type: string;
  readonly required: boolean;
  readonly in?: "path" | "query" | "preview";
}

export interface Operation {
  readonly method: HttpMethod;
  readonly path: string;
  readonly routeId: string;
  readonly tool: string;
  readonly action: string;
  readonly operationId: string;
  readonly write: boolean;
  readonly destructive: boolean;
  readonly dangerous: boolean;
  readonly kind: ResponseKind;
  readonly summary: string;
  readonly pathParams: readonly string[];
  readonly queryParams: readonly string[];
  readonly fields: readonly FieldSchema[];
  readonly bodyFields: readonly FieldSchema[];
  readonly warnings: readonly string[];
}

export interface ExcludedOperation {
  readonly method: HttpMethod;
  readonly path: string;
  readonly routeId: string;
  readonly operationId: string;
  readonly reason: string;
}

function row(
  method: HttpMethod,
  path: string,
  tool: string,
  options: {
    action: string;
    routeId: string;
    operationId: string;
    write: boolean;
    destructive: boolean;
    dangerous: boolean;
    kind: ResponseKind;
    summary: string;
    pathParams: readonly string[];
    queryParams: readonly string[];
    fields: readonly FieldSchema[];
    bodyFields: readonly FieldSchema[];
    warnings: readonly string[];
  },
): Operation {
  return {
    method,
    path,
    tool,
    action: options.action,
    routeId: options.routeId,
    operationId: options.operationId,
    write: options.write,
    destructive: options.destructive,
    dangerous: options.dangerous,
    kind: options.kind,
    summary: options.summary,
    pathParams: options.pathParams,
    queryParams: options.queryParams,
    fields: options.fields,
    bodyFields: options.bodyFields,
    warnings: options.warnings,
  };
}

export const SOURCE_VERSION = ${tsString(PINNED_VERSION)};
export const SOURCE_COMMIT = ${tsString(PINNED_COMMIT)};

export const OPERATIONS: readonly Operation[] = [
${rows.map((item) => emitRow(item)).join(",\n")},
];

export const EXCLUSIONS: readonly ExcludedOperation[] = [
${emitExclusions(exclusions)},
];

export function toolNames(): string[] {
  return [...new Set(OPERATIONS.map((operation) => operation.tool))].sort();
}

export function operationsForTool(name: string): Operation[] {
  return OPERATIONS.filter((operation) => operation.tool === name);
}

export function requireOp(tool: string, action: string): Operation {
  const found = OPERATIONS.find(
    (operation) => operation.tool === tool && operation.action === action,
  );
  if (found === undefined) {
    throw new ConnectorError("input", \`Unknown UpSnap operation \${tool} \${action}.\`);
  }
  return found;
}
`;
}

function catalog(inventory, plan) {
  return {
    source: {
      project: inventory.project,
      version: inventory.version,
      license: inventory.license,
      commit: inventory.commit,
      tag: inventory.tag,
      tagObject: inventory.tagObject,
      pocketbase: inventory.pocketbase,
      pocketbaseCommit: inventory.pocketbaseCommit,
      root: inventory.root,
      sourceSha256: inventory.sourceSha256,
      routeTreeSha256: inventory.routeTreeSha256,
      files: inventory.files,
    },
    counts: {
      routes: inventory.routes.length,
      mapped: plan.rows.length,
      excluded: plan.exclusions.length,
      upsnap: inventory.routes.filter((route) => route.bucket === "upsnap").length,
      collection: inventory.routes.filter((route) => route.bucket === "collection").length,
      pocketbase: inventory.routes.filter((route) => route.bucket === "pocketbase").length,
    },
    operations: inventory.routes.map((operation) => {
      const row = plan.rows.find((item) => item.routeId === operation.operationId);
      const excluded = plan.exclusions.find((item) => item.operationId === operation.operationId);
      if (row !== undefined) {
        return {
          method: operation.method,
          path: operation.path,
          operationId: operation.operationId,
          bucket: operation.bucket,
          sourceFile: operation.sourceFile,
          exclude: false,
          tool: row.tool,
          action: row.action,
          write: row.write,
          destructive: row.destructive,
          dangerous: row.dangerous,
          summary: row.summary,
        };
      }
      if (excluded !== undefined) {
        return {
          method: operation.method,
          path: operation.path,
          operationId: operation.operationId,
          bucket: operation.bucket,
          sourceFile: operation.sourceFile,
          exclude: true,
          reason: excluded.reason,
        };
      }
      throw new Error(`Missing plan for ${operation.operationId}`);
    }),
  };
}

function readFlag(flag) {
  const index = process.argv.indexOf(flag);
  if (index === -1) return undefined;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`${flag} needs a value`);
  return value;
}

function formatText(text, filepath) {
  const bin = join(root, "node_modules", "prettier", "bin", "prettier.cjs");
  const result = spawnSync(process.execPath, [bin, "--stdin-filepath", filepath], {
    input: text,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(result.stderr || "prettier failed");
  }
  return result.stdout;
}

function main() {
  const check = process.argv.includes("--check");
  const sourceRoot = readFlag("--source-root");
  const inventory = loadInventory();
  if (sourceRoot !== undefined) verifySource(inventory, sourceRoot);
  const plan = planOperations(inventory.routes);
  const operationsText = formatText(emitOperations(plan.rows, plan.exclusions), outPath);
  const catalogJson = formatText(
    `${JSON.stringify(catalog(inventory, plan), null, 2)}\n`,
    routesPath,
  );
  const summary = `${plan.rows.length} mapped routes, ${plan.exclusions.length} excluded routes, ${plan.rows.length} registry actions\n`;
  if (check) {
    const currentOps = readFileSync(outPath, "utf8");
    const currentRoutes = readFileSync(routesPath, "utf8");
    if (currentOps !== operationsText || currentRoutes !== catalogJson) {
      throw new Error(
        "Generated operations are stale. Run node scripts/gen-operations.mjs and commit the result.",
      );
    }
    process.stderr.write(summary);
    return;
  }
  writeFileSync(outPath, operationsText);
  writeFileSync(routesPath, catalogJson);
  process.stderr.write(summary);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    main();
  } catch (error) {
    const message = error instanceof Error ? error.message : "generator failed";
    process.stderr.write(`${message}\n`);
    process.exit(1);
  }
}
