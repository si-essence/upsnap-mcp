import { z, type core, type ZodType } from "zod";
import { confirmField, dangerAckField } from "./confirm.js";
import { operationsForTool, type FieldSchema } from "./operations.js";
import { fixedError } from "./zod-messages.js";

export { confirmField, dangerAckField };

const actionError = fixedError("action must be a published UpSnap operation for this tool");
const stringError = fixedError("must be 1 to 256 characters without control characters");
const labelError = fixedError("must be 1 to 200 characters without control characters");
const idError = fixedError("must be a 15 character PocketBase id");
const macError = fixedError("must be a MAC address like 02:00:00:00:00:01");
const ipError = fixedError("must be an IPv4 address");
const maskError = fixedError("must be an IPv4 subnet mask");
const filterError = fixedError("must be 1 to 300 characters without control characters");
const shortError = fixedError("must be 1 to 80 characters without control characters");
const cronError = fixedError("must be 1 to 120 characters without control characters");
const pageError = fixedError("must be an integer from 1 to 100000");
const perPageError = fixedError("must be an integer from 1 to 200");
const portError = fixedError("must be an integer from 1 to 65535");
const timeoutError = fixedError("must be an integer from 1 to 86400");
const boolError = fixedError("must be a boolean");
const cidrError = fixedError("must be an IPv4 CIDR such as 192.0.2.0/24");

const PB_ID = /^[a-z0-9]{15}$/;
const MAC = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const IPV4 =
  /^(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)$/;
const CIDR =
  /^(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)\/(?:[0-9]|[1-2][0-9]|3[0-2])$/;

function hasControlChar(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}

export function actionField(actions: [string, ...string[]]): z.ZodType<string> {
  return z.enum(actions, { error: actionError }).describe("UpSnap operation to call.");
}

const plain = (max: number, message: string) =>
  z
    .string()
    .min(1)
    .max(max)
    .refine((value) => value.trim() === value && !hasControlChar(value), {
      error: fixedError(message),
    });

const textField = plain(256, stringError());
const labelField = plain(200, labelError());
const filterField = plain(300, filterError());
const shortField = plain(80, shortError());
const cronField = plain(120, cronError());
const commandField = z
  .string()
  .max(500)
  .refine((value) => !hasControlChar(value), { error: stringError });

const pbIdField = z.string().regex(PB_ID, { error: idError });
const macField = z.string().regex(MAC, { error: macError });
const ipv4Field = z.string().regex(IPV4, { error: ipError });
const netmaskField = z.string().regex(IPV4, { error: maskError });
const cidrField = z.string().regex(CIDR, { error: cidrError });

const pageField = z.number().int().min(1).max(100_000, { error: pageError });
const perPageField = z.number().int().min(1).max(200, { error: perPageError });
const portField = z.number().int().min(1).max(65_535, { error: portError });
const timeoutField = z.number().int().min(1).max(86_400, { error: timeoutError });

const idList = z.array(pbIdField).max(200);

const deviceSchema = z
  .object({
    name: labelField.optional(),
    ip: ipv4Field.optional(),
    mac: macField.optional(),
    netmask: netmaskField.optional(),
    description: z.string().max(2000).optional(),
    ping_cmd: commandField.optional(),
    wake_cron: cronField.optional(),
    wake_cron_enabled: z.boolean().optional(),
    wake_cmd: commandField.optional(),
    wake_confirm: z.boolean().optional(),
    wake_timeout: timeoutField.optional(),
    shutdown_cron: cronField.optional(),
    shutdown_cron_enabled: z.boolean().optional(),
    shutdown_cmd: commandField.optional(),
    shutdown_confirm: z.boolean().optional(),
    shutdown_timeout: timeoutField.optional(),
    password: z.string().max(6).optional(),
    groups: idList.optional(),
    ports: idList.optional(),
    link: z.string().max(500).optional(),
    link_open: z.enum(["", "same_tab", "new_tab"]).optional(),
    sol_enabled: z.boolean().optional(),
    sol_auth: z.boolean().optional(),
    sol_user: plain(200, stringError()).optional(),
    sol_password: z.string().max(200).optional(),
    sol_port: portField.optional(),
    track_ip: z.boolean().optional(),
  })
  .strict();

const portSchema = z
  .object({
    name: labelField.optional(),
    number: portField.optional(),
    link: z.string().max(500).optional(),
  })
  .strict();

const groupSchema = z
  .object({
    name: labelField.optional(),
  })
  .strict();

const settingsSchema = z
  .object({
    interval: cronField.optional(),
    lazy_ping: z.boolean().optional(),
    scan_range: cidrField.optional(),
    track_ip_interval: cronField.optional(),
  })
  .strict();

const permissionSchema = z
  .object({
    user: pbIdField.optional(),
    create: z.boolean().optional(),
    read: idList.optional(),
    update: idList.optional(),
    delete: idList.optional(),
    power: idList.optional(),
  })
  .strict();

const targetSchema = z
  .object({
    name: labelField,
    mac: macField,
    ip: ipv4Field,
    netmask: netmaskField.optional(),
  })
  .strict();

const targetsField = z.array(targetSchema).min(1).max(32);

function zodFor(field: FieldSchema): ZodType {
  switch (field.type) {
    case "pb_id":
    case "group_id":
      return pbIdField;
    case "mac":
      return macField;
    case "ipv4":
      return ipv4Field;
    case "netmask":
      return netmaskField;
    case "cidr":
      return cidrField;
    case "page":
      return pageField;
    case "per_page":
      return perPageField;
    case "port":
      return portField;
    case "boolean":
      return z.boolean({ error: boolError });
    case "filter":
      return filterField;
    case "sort":
    case "expand":
      return shortField;
    case "label":
      return labelField;
    case "cron":
      return cronField;
    case "command":
      return commandField;
    case "device":
      return deviceSchema;
    case "port_record":
      return portSchema;
    case "group":
      return groupSchema;
    case "settings_private":
      return settingsSchema;
    case "permission":
      return permissionSchema;
    case "targets":
      return targetsField;
    default:
      return textField;
  }
}

function inputKeysFor(tool: string, action: string): ReadonlySet<string> | undefined {
  const operation = operationsForTool(tool).find((item) => item.action === action);
  if (operation === undefined) return undefined;
  const keys = new Set<string>(["action"]);
  for (const field of operation.fields) keys.add(field.name);
  for (const field of operation.bodyFields) keys.add(field.name);
  if (operation.write) keys.add("confirm");
  if (operation.dangerous) keys.add("danger_ack");
  return keys;
}

function rejectForeignFields(tool: string) {
  return (value: Record<string, unknown>, ctx: core.$RefinementCtx): void => {
    const action = value["action"];
    if (typeof action !== "string") return;
    const allowed = inputKeysFor(tool, action);
    if (allowed === undefined) return;
    for (const key of Object.keys(value)) {
      if (allowed.has(key)) continue;
      ctx.addIssue({
        code: "custom",
        path: [key],
        message: `${key} is not valid for ${action}`,
      });
    }
  };
}

export function toolInput(tool: string): z.ZodObject<Record<string, ZodType>> {
  const operations = operationsForTool(tool);
  const actions = operations.map((operation) => operation.action);
  if (actions.length === 0 || actions[0] === undefined) {
    throw new Error(`No operations for ${tool}`);
  }
  const shape: Record<string, ZodType> = {
    action: actionField(actions as [string, ...string[]]),
  };
  const seen = new Set<string>();
  for (const operation of operations) {
    for (const field of [...operation.fields, ...operation.bodyFields]) {
      if (seen.has(field.name)) continue;
      seen.add(field.name);
      shape[field.name] = zodFor(field).optional().describe(field.name);
    }
  }
  if (operations.some((operation) => operation.write)) shape["confirm"] = confirmField;
  if (operations.some((operation) => operation.dangerous)) shape["danger_ack"] = dangerAckField;
  return z.object(shape).strict().superRefine(rejectForeignFields(tool));
}

export const healthInput = toolInput("upsnap_health");
export const devicesInput = toolInput("upsnap_devices");
export const portsInput = toolInput("upsnap_ports");
export const groupsInput = toolInput("upsnap_groups");
export const settingsInput = toolInput("upsnap_settings");
export const permissionsInput = toolInput("upsnap_permissions");
export const usersInput = toolInput("upsnap_users");
export const powerInput = toolInput("upsnap_power");
export const scanInput = toolInput("upsnap_scan");
export const cronInput = toolInput("upsnap_cron");

export type HealthInput = z.infer<typeof healthInput>;
export type DevicesInput = z.infer<typeof devicesInput>;
export type PortsInput = z.infer<typeof portsInput>;
export type GroupsInput = z.infer<typeof groupsInput>;
export type SettingsInput = z.infer<typeof settingsInput>;
export type PermissionsInput = z.infer<typeof permissionsInput>;
export type UsersInput = z.infer<typeof usersInput>;
export type PowerInput = z.infer<typeof powerInput>;
export type ScanInput = z.infer<typeof scanInput>;
export type CronInput = z.infer<typeof cronInput>;
