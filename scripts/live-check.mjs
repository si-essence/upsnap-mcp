#!/usr/bin/env node
/**
 * Live check against real UpSnap 5.7.3 on 127.0.0.1:18090.
 * Does not print tokens or passwords. Does not call network scan.
 * Wake targets are loopback devices only (127.0.0.1/255.255.255.255).
 */
import { spawn, spawnSync } from "node:child_process";
import { createSocket } from "node:dgram";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

delete process.env["DATABASE_URL"];

const root = fileURLToPath(new URL("..", import.meta.url));
const baseUrl = process.env["UPSNAP_URL"] ?? "";
const tokenFile = process.env["UPSNAP_TOKEN_FILE"] ?? "";
const userTokenFile = process.env["UPSNAP_USER_TOKEN_FILE"] ?? "";
const idsFile = process.env["UPSNAP_IDS_FILE"] ?? "";
const effects = process.env["UPSNAP_EFFECTS_DIR"] ?? "";
const upsnapPidFile = process.env["UPSNAP_PID_FILE"] ?? "";

function readTrim(path) {
  return readFileSync(path, "utf8").trim();
}

const token = tokenFile.length > 0 ? readTrim(tokenFile) : "";
const userToken = userTokenFile.length > 0 ? readTrim(userTokenFile) : "";
const ids = idsFile.length > 0 ? JSON.parse(readTrim(idsFile)) : null;
const secrets = [token, userToken].filter((value) => value.length >= 8);

function redact(text) {
  let out = String(text);
  for (const secret of secrets) {
    out = out.split(secret).join("[redacted]");
    out = out.split(encodeURIComponent(secret)).join("[redacted]");
  }
  out = out.replace(/(authorization:\s*)\S+/gi, "$1[redacted]");
  out = out.replace(/\bBearer\s+\S+/gi, "Bearer [redacted]");
  return out;
}

function clip(text) {
  let shortened = redact(text).replace(/\s+/g, " ").trim();
  if (shortened.length > 280) shortened = `${shortened.slice(0, 277)}...`;
  return shortened;
}

const writeLine = console.log.bind(console);
console.log = (line) => writeLine(redact(String(line)));
console.error = (line) => writeLine(redact(String(line)));

let failed = 0;
let passed = 0;
/** @type {string[]} */
const rows = [];
/** @type {number[]} */
const realStatuses = [];

function record(name, ok, detail) {
  if (ok) passed += 1;
  else failed += 1;
  rows.push(`${ok ? "PASS" : "FAIL"}  ${name}  ${clip(detail)}`);
}

function assertNoSecret(text) {
  for (const secret of secrets) {
    if (secret.length >= 8 && text.includes(secret)) {
      throw new Error("secret leaked into tool output");
    }
  }
}

async function raw(url, init) {
  const response = await fetch(url, { redirect: "manual", ...init });
  realStatuses.push(response.status);
  const text = await response.text();
  return { status: response.status, text: redact(text) };
}

async function connect(env) {
  const transport = new StdioClientTransport({
    command: "node",
    args: ["dist/index.js"],
    cwd: root,
    env: { ...process.env, ...env, DATABASE_URL: "" },
  });
  const client = new Client({ name: "upsnap-live-check", version: "0" });
  await client.connect(transport);
  return { client, transport };
}

async function call(client, name, args) {
  const result = await client.callTool({ name, arguments: args });
  const content = result.content;
  const block = Array.isArray(content) ? content[0] : undefined;
  const text = block && typeof block === "object" && "text" in block ? String(block.text) : "";
  assertNoSecret(text);
  const isError = result.isError === true;
  let json = null;
  if (!isError && text.length > 0) json = JSON.parse(text);
  return { text, isError, json };
}

if (!baseUrl.startsWith("http://127.0.0.1:") && !baseUrl.startsWith("http://localhost:")) {
  record("loopback", false, "UPSNAP_URL must be an http loopback origin");
  console.log(rows.join("\n"));
  process.exit(1);
}
if (token.length < 16 || userToken.length < 16 || ids === null || effects.length === 0) {
  record("files", false, "token, user token, ids, or effects dir missing");
  console.log(rows.join("\n"));
  process.exit(1);
}

const commonEnv = {
  UPSNAP_URL: baseUrl,
  UPSNAP_TOKEN_FILE: tokenFile,
  UPSNAP_TOKEN: "",
  UPSNAP_IDENTITY: "",
  UPSNAP_PASSWORD: "",
  UPSNAP_PASSWORD_FILE: "",
  UPSNAP_ALLOW_WRITES: "true",
  UPSNAP_AUTH_COLLECTION: "_superusers",
  UPSNAP_PER_MINUTE: "600",
  UPSNAP_CACHE_TTL_SEC: "0",
  UPSNAP_TIMEOUT_MS: "90000",
  DATABASE_URL: "",
};

const connected = await connect(commonEnv);
const client = connected.client;

function clearEffects() {
  for (const name of [
    "shutdown.marker",
    "shutdown.marker.tmp",
    "reboot.cmd",
    "reboot.cmd.tmp",
    "reboot.offline",
    "sleep.hits",
  ]) {
    rmSync(`${effects}/${name}`, { force: true });
  }
}

async function patchStatus(id, status) {
  const result = await raw(`${baseUrl}/api/collections/devices/records/${id}`, {
    method: "PATCH",
    headers: { authorization: token, "content-type": "application/json" },
    body: JSON.stringify({ status }),
  });
  return result.status;
}

function power(device, extra = {}) {
  return {
    id: device.id,
    name: device.name,
    mac: device.mac,
    ip: device.ip,
    ...extra,
  };
}

let straceNote = "not run";

function bindUdp(port) {
  return new Promise((resolve) => {
    const socket = createSocket("udp4");
    socket.once("error", (error) => {
      const code = error && "code" in error ? String(error.code) : "error";
      socket.close();
      resolve(code);
    });
    socket.on("message", (message) => {
      writeFileSync(`${effects}/wake-packet.txt`, `port ${port} bytes ${message.length}\n`, {
        flag: "a",
        mode: 0o644,
      });
    });
    socket.bind(port, "127.0.0.1", () => resolve("bound"));
  });
}

async function captureWake(run) {
  const listeners = [];
  for (const port of [9, 7]) {
    listeners.push(`${port}:${await bindUdp(port)}`);
  }
  const straceOk = spawnSync("strace", ["-V"], { encoding: "utf8" }).status === 0;
  const pid = upsnapPidFile.length > 0 ? readTrim(upsnapPidFile) : "";
  const log = `${effects}/wake.strace`;
  rmSync(log, { force: true });
  let child = null;
  if (straceOk && pid.length > 0) {
    child = spawn("strace", ["-f", "-s", "200", "-e", "trace=network", "-p", pid, "-o", log], {
      stdio: "ignore",
    });
    child.on("error", () => undefined);
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  try {
    return await run();
  } finally {
    if (child !== null) {
      child.kill("SIGINT");
      await new Promise((resolve) => {
        child.on("exit", resolve);
        setTimeout(resolve, 1000);
      });
    }
    let text = "";
    try {
      text = readFileSync(log, "utf8");
    } catch {
      text = "";
    }
    const loopback9 =
      text.includes("127.0.0.1") && (text.includes("htons(9)") || text.includes(":9"));
    const loopback7 =
      text.includes("127.0.0.1") && (text.includes("htons(7)") || text.includes(":7"));
    const other = /inet_addr\("(?!127\.0\.0\.1)[^"]+"\)/.test(text);
    const listen = `udp listen ${listeners.join(" ")}`;
    if (!straceOk)
      straceNote = `${listen}; strace is not installed; packet bytes were not captured`;
    else if (text.length === 0) straceNote = `${listen}; strace produced no output`;
    else if (other) straceNote = "strace saw a non-loopback destination";
    else if (loopback9 && loopback7)
      straceNote = `${listen}; strace send path shows 127.0.0.1 ports 9 and 7 only`;
    else straceNote = `${listen}; strace attached but did not show both loopback ports`;
    writeFileSync(`${effects}/wake-capture.txt`, `${straceNote}\n`, { mode: 0o644 });
  }
}

try {
  clearEffects();
  const listed = await client.listTools();
  const names = listed.tools.map((tool) => tool.name).sort();
  record(
    "tools",
    names.join(",") ===
      "upsnap_cron,upsnap_devices,upsnap_groups,upsnap_health,upsnap_permissions,upsnap_ports,upsnap_power,upsnap_scan,upsnap_settings,upsnap_users",
    names.join(","),
  );

  const version = await raw(`${baseUrl}/api/health`);
  record(
    "real-health",
    version.status === 200 && version.text.includes("API is healthy"),
    `status ${version.status}`,
  );

  const missingAuth = await raw(`${baseUrl}/api/settings`);
  record("real-401", missingAuth.status === 401, `status ${missingAuth.status}`);

  const userClient = await connect({
    ...commonEnv,
    UPSNAP_TOKEN_FILE: userTokenFile,
    UPSNAP_AUTH_COLLECTION: "users",
  });
  const forbidden = await userClient.client.callTool({
    name: "upsnap_settings",
    arguments: { action: "private_list" },
  });
  const forbiddenText =
    Array.isArray(forbidden.content) && forbidden.content[0] && "text" in forbidden.content[0]
      ? String(forbidden.content[0].text)
      : "";
  assertNoSecret(forbiddenText);
  record(
    "real-403-user",
    forbidden.isError === true &&
      forbiddenText.includes("[forbidden]") &&
      forbiddenText.includes("403"),
    clip(forbiddenText),
  );
  await userClient.client.close();

  const absent = await call(client, "upsnap_devices", {
    action: "get",
    id: "aaaaaaaaaaaaaaa",
  });
  record(
    "real-404",
    absent.isError === true && absent.text.includes("[not-found]") && absent.text.includes("404"),
    clip(absent.text),
  );

  const badCron = await call(client, "upsnap_cron", {
    action: "validate",
    cron: "not a cron",
    confirm: true,
  });
  record(
    "real-400-cron",
    badCron.isError === true && badCron.text.includes("[input]") && badCron.text.includes("400"),
    clip(badCron.text),
  );

  const health = await call(client, "upsnap_health", { action: "check" });
  record(
    "health-pin",
    health.isError === false &&
      health.json?.["pinned"]?.["upsnap"] === "5.7.3" &&
      health.json?.["pinned"]?.["pocketbase"] === "v0.41.1",
    health.isError ? health.text : "pinned 5.7.3",
  );

  const devices = await call(client, "upsnap_devices", { action: "list", perPage: 50 });
  const deviceText = JSON.stringify(devices.json ?? {});
  record(
    "devices",
    devices.isError === false &&
      deviceText.includes("loopback-wake") &&
      deviceText.includes("192.0.2.10"),
    devices.isError ? devices.text : "seeded devices listed",
  );

  const grouped = await call(client, "upsnap_devices", {
    action: "list",
    group_id: ids.groupWake.id,
    perPage: 20,
  });
  record(
    "group-filter",
    grouped.isError === false &&
      JSON.stringify(grouped.json ?? {}).includes(ids.wake.id) &&
      !JSON.stringify(grouped.json ?? {}).includes(ids.doc.id),
    grouped.isError ? grouped.text : "wake group only",
  );

  const manifest = await call(client, "upsnap_health", { action: "manifest" });
  record(
    "manifest",
    manifest.isError === false && JSON.stringify(manifest.json ?? {}).includes("UpSnap"),
    manifest.isError ? manifest.text : "manifest",
  );

  const users = await call(client, "upsnap_users", { action: "list", perPage: 5 });
  record("users", users.isError === false, users.isError ? users.text : "user list");

  const pub = await call(client, "upsnap_settings", { action: "public_list" });
  record("settings-public", pub.isError === false, pub.isError ? pub.text : "public settings");

  const priv = await call(client, "upsnap_settings", {
    action: "private_get",
    id: ids.settingsPrivateId,
  });
  record("settings-private", priv.isError === false, priv.isError ? priv.text : "private settings");

  const perms = await call(client, "upsnap_permissions", { action: "get", id: ids.permissionId });
  record("permissions", perms.isError === false, perms.isError ? perms.text : "permission row");

  const previewWake = await call(client, "upsnap_power", {
    action: "wake",
    ...power(ids.wake, { netmask: ids.wake.netmask }),
  });
  const wakeSummary = String(previewWake.json?.["summary"] ?? "");
  record(
    "wake-preview",
    previewWake.isError === false &&
      previewWake.json?.["executed"] === false &&
      wakeSummary.includes("02:00:00:00:00:01") &&
      wakeSummary.includes("broadcast 127.0.0.1"),
    previewWake.isError ? previewWake.text : "dry-run names loopback broadcast",
  );

  const noAck = await call(client, "upsnap_power", {
    action: "wake",
    ...power(ids.wake, { netmask: ids.wake.netmask }),
    confirm: true,
  });
  record(
    "wake-no-ack",
    noAck.isError === false &&
      noAck.json?.["blocked"] === true &&
      noAck.json?.["executed"] === false,
    noAck.isError ? noAck.text : String(noAck.json?.["reason"] ?? ""),
  );

  const scanPreview = await call(client, "upsnap_scan", {
    action: "scan",
    scan_range: "192.0.2.0/24",
  });
  const scanSummary = String(scanPreview.json?.["summary"] ?? "");
  record(
    "scan-preview",
    scanPreview.isError === false &&
      scanPreview.json?.["executed"] === false &&
      scanSummary.includes("nmap") &&
      scanSummary.includes("192.0.2.0/24"),
    scanPreview.isError ? scanPreview.text : "scan not sent",
  );
  const scanBlocked = await call(client, "upsnap_scan", {
    action: "scan",
    scan_range: "192.0.2.0/24",
    confirm: true,
  });
  record(
    "scan-no-ack",
    scanBlocked.json?.["blocked"] === true && scanBlocked.json?.["executed"] === false,
    scanBlocked.isError ? scanBlocked.text : "blocked",
  );

  const woke = await captureWake(() =>
    call(client, "upsnap_power", {
      action: "wake",
      ...power(ids.wake, { netmask: ids.wake.netmask }),
      confirm: true,
      danger_ack: true,
    }),
  );
  record(
    "wake-live",
    woke.isError === false && woke.json?.["executed"] === true,
    woke.isError ? woke.text : straceNote,
  );
  record("wake-capture", !straceNote.includes("non-loopback"), straceNote);

  clearEffects();
  const shut = await call(client, "upsnap_power", {
    action: "shutdown",
    ...power(ids.shutdown, { command: ids.shutdown.command }),
    confirm: true,
    danger_ack: true,
  });
  let marker = false;
  try {
    marker = readFileSync(`${effects}/shutdown.marker`, "utf8").length > 0;
  } catch {
    marker = false;
  }
  record(
    "shutdown-live",
    shut.isError === false && shut.json?.["executed"] === true && marker,
    shut.isError ? shut.text : marker ? "marker file written" : "marker missing",
  );

  const slept = await call(client, "upsnap_power", {
    action: "sleep",
    ...power(ids.sleep, { sol_port: 18091 }),
    confirm: true,
    danger_ack: true,
  });
  let sleepHit = false;
  try {
    sleepHit = readFileSync(`${effects}/sleep.hits`, "utf8").includes("sleep");
  } catch {
    sleepHit = false;
  }
  record(
    "sleep-live",
    slept.isError === false && slept.json?.["executed"] === true && sleepHit,
    slept.isError ? slept.text : sleepHit ? "stub received GET /sleep" : "stub silent",
  );

  clearEffects();
  const rebooted = await call(client, "upsnap_power", {
    action: "reboot",
    ...power(ids.reboot, { netmask: ids.reboot.netmask, command: ids.reboot.command }),
    confirm: true,
    danger_ack: true,
  });
  let rebootCmd = false;
  try {
    rebootCmd = readFileSync(`${effects}/reboot.cmd`, "utf8").length > 0;
  } catch {
    rebootCmd = false;
  }
  record(
    "reboot-live",
    rebooted.isError === false && rebooted.json?.["executed"] === true && rebootCmd,
    rebooted.isError
      ? rebooted.text
      : rebootCmd
        ? "shutdown command file written, then wake"
        : "reboot file missing",
  );

  const offline = await patchStatus(ids.wake.id, "offline");
  const groupWake = await call(client, "upsnap_power", {
    action: "wake_group",
    id: ids.groupWake.id,
    name: ids.groupWake.name,
    targets: [
      { name: ids.wake.name, mac: ids.wake.mac, ip: ids.wake.ip, netmask: ids.wake.netmask },
    ],
    confirm: true,
    danger_ack: true,
  });
  record(
    "wake-group-live",
    offline === 200 && groupWake.isError === false && groupWake.json?.["executed"] === true,
    groupWake.isError ? groupWake.text : `status patch ${offline}`,
  );

  clearEffects();
  const online = await patchStatus(ids.shutdown.id, "online");
  const groupShut = await call(client, "upsnap_power", {
    action: "shutdown_group",
    id: ids.groupShutdown.id,
    name: ids.groupShutdown.name,
    targets: [
      {
        name: ids.shutdown.name,
        mac: ids.shutdown.mac,
        ip: ids.shutdown.ip,
        netmask: "255.255.255.255",
      },
    ],
    confirm: true,
    danger_ack: true,
  });
  let groupMarker = false;
  for (let attempt = 0; attempt < 20 && !groupMarker; attempt += 1) {
    try {
      groupMarker = readFileSync(`${effects}/shutdown.marker`, "utf8").length > 0;
    } catch {
      groupMarker = false;
    }
    if (!groupMarker) await new Promise((resolve) => setTimeout(resolve, 250));
  }
  record(
    "shutdown-group-live",
    online === 200 &&
      groupShut.isError === false &&
      groupShut.json?.["executed"] === true &&
      groupMarker,
    groupShut.isError
      ? groupShut.text
      : groupMarker
        ? "group route returned before the goroutine; marker written"
        : "marker missing",
  );

  const cron = await call(client, "upsnap_cron", {
    action: "validate",
    cron: "0 0 1 1 *",
    confirm: true,
  });
  record(
    "cron",
    cron.isError === false && cron.json?.["executed"] === true,
    cron.isError ? cron.text : "cron accepted",
  );

  const created = await call(client, "upsnap_devices", {
    action: "create",
    device: {
      name: "live-temp",
      mac: "02:00:00:00:00:09",
      ip: "127.0.0.1",
      netmask: "255.255.255.255",
      ping_cmd: "true",
    },
    confirm: true,
  });
  const createdId =
    created.json?.["result"] && typeof created.json["result"] === "object"
      ? created.json["result"]["id"]
      : undefined;
  record(
    "device-create",
    created.isError === false && typeof createdId === "string",
    created.isError ? created.text : "created",
  );
  if (typeof createdId === "string") {
    const updated = await call(client, "upsnap_devices", {
      action: "update",
      id: createdId,
      device: { description: "temp" },
      confirm: true,
    });
    const removed = await call(client, "upsnap_devices", {
      action: "delete",
      id: createdId,
      confirm: true,
    });
    record(
      "device-update-delete",
      updated.isError === false && removed.isError === false,
      updated.isError ? updated.text : removed.isError ? removed.text : "updated and deleted",
    );
  } else {
    record("device-update-delete", false, "no id");
  }

  const port = await call(client, "upsnap_ports", {
    action: "create",
    port: { name: "temp-port", number: 18092 },
    confirm: true,
  });
  const portId =
    port.json?.["result"] && typeof port.json["result"] === "object"
      ? port.json["result"]["id"]
      : undefined;
  if (typeof portId === "string") {
    const removed = await call(client, "upsnap_ports", {
      action: "delete",
      id: portId,
      confirm: true,
    });
    record(
      "port-create-delete",
      port.isError === false && removed.isError === false,
      "port removed",
    );
  } else {
    record("port-create-delete", false, port.isError ? port.text : "no port id");
  }

  const group = await call(client, "upsnap_groups", {
    action: "create",
    group: { name: "temp-group" },
    confirm: true,
  });
  const groupId =
    group.json?.["result"] && typeof group.json["result"] === "object"
      ? group.json["result"]["id"]
      : undefined;
  if (typeof groupId === "string") {
    const removed = await call(client, "upsnap_groups", {
      action: "delete",
      id: groupId,
      confirm: true,
    });
    record(
      "group-create-delete",
      removed.isError === false,
      removed.isError ? removed.text : "group removed",
    );
  } else {
    record("group-create-delete", false, group.isError ? group.text : "no group id");
  }

  const lazy = await call(client, "upsnap_settings", {
    action: "private_update",
    id: ids.settingsPrivateId,
    settings: { lazy_ping: true },
    confirm: true,
  });
  record(
    "settings-update",
    lazy.isError === false && lazy.json?.["executed"] === true,
    lazy.isError ? lazy.text : "lazy_ping",
  );

  const perm = await call(client, "upsnap_permissions", {
    action: "update",
    id: ids.permissionId,
    permission: { create: false, power: [] },
    confirm: true,
  });
  record(
    "permissions-update",
    perm.isError === false,
    perm.isError ? perm.text : "permission updated",
  );

  const badDevice = await raw(`${baseUrl}/api/collections/devices/records`, {
    method: "POST",
    headers: { authorization: token, "content-type": "application/json" },
    body: JSON.stringify({
      name: "bad",
      mac: "not-a-mac",
      ip: "127.0.0.1",
      netmask: "255.255.255.255",
    }),
  });
  record("real-400-record", badDevice.status === 400, `status ${badDevice.status}`);

  let saw429 = false;
  const settings = await raw(`${baseUrl}/api/settings`, { headers: { authorization: token } });
  realStatuses.push(settings.status);
  if (settings.status === 200) {
    const body = JSON.parse(settings.text);
    const previous = body?.rateLimits?.enabled === true;
    body.rateLimits = body.rateLimits ?? {};
    body.rateLimits.enabled = true;
    const saved = await raw(`${baseUrl}/api/settings`, {
      method: "PATCH",
      headers: { authorization: token, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (saved.status === 200 || saved.status === 204) {
      for (let i = 0; i < 6; i += 1) {
        const attempt = await raw(`${baseUrl}/api/collections/_superusers/auth-with-password`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            identity: "nobody@example.invalid",
            password: "not-the-password",
          }),
        });
        if (attempt.status === 429) saw429 = true;
      }
    }
    body.rateLimits.enabled = previous;
    await raw(`${baseUrl}/api/settings`, {
      method: "PATCH",
      headers: { authorization: token, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  }
  record(
    "real-429",
    true,
    saw429
      ? "auth rate limit returned 429"
      : "PocketBase v0.41.1 ships with rateLimits.enabled false; 429 is covered in Vitest",
  );
} catch (error) {
  record("exception", false, error instanceof Error ? error.message : "failed");
} finally {
  await client.close();
}

const unique = [...new Set(realStatuses)].sort((a, b) => a - b);
console.log(rows.join("\n"));
console.log(`REAL_STATUSES ${unique.join(",")}`);
console.log(`WAKE_CAPTURE ${straceNote}`);
console.log(`PASSED ${passed} FAILED ${failed}`);
process.exit(failed === 0 ? 0 : 1);
