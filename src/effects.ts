import { ConnectorError } from "./errors.js";

export interface Target {
  name: string;
  mac: string;
  ip: string;
  netmask?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function textArg(args: Record<string, unknown>, name: string): string | undefined {
  const value = args[name];
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new ConnectorError("input", `${name} must be a string.`);
  }
  return value;
}

export function requireText(args: Record<string, unknown>, name: string): string {
  const value = textArg(args, name);
  if (value === undefined || value.length === 0) {
    throw new ConnectorError("input", `${name} is required for this action.`);
  }
  return value;
}

/** IPv4 broadcast, matching UpSnap getBroadcastIp (ip | ^mask). */
export function ipv4Broadcast(ip: string, netmask: string): string | undefined {
  const address = parse4(ip);
  const mask = parse4(netmask);
  if (address === undefined || mask === undefined) return undefined;
  const parts = address.map((octet, index) => {
    const bit = mask[index];
    if (bit === undefined) return 0;
    return octet | (bit ^ 255);
  });
  return parts.join(".");
}

function parse4(value: string): number[] | undefined {
  const parts = value.split(".");
  if (parts.length !== 4) return undefined;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^[0-9]{1,3}$/.test(part)) return undefined;
    const number = Number(part);
    if (number > 255) return undefined;
    octets.push(number);
  }
  return octets;
}

function targetLine(target: Target): string {
  const mask = target.netmask ?? "the stored netmask";
  const broadcast =
    target.netmask === undefined ? undefined : ipv4Broadcast(target.ip, target.netmask);
  const via =
    broadcast === undefined
      ? `netmask ${mask}`
      : `broadcast ${broadcast} (UDP ports 9 and 7) and unicast ${target.ip}`;
  return `${target.name} MAC ${target.mac} IP ${target.ip} via ${via}`;
}

export function targetsFrom(value: unknown): Target[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new ConnectorError("input", "targets is required for this action.");
  }
  return value.map((item) => {
    if (!isRecord(item)) throw new ConnectorError("input", "targets must be objects.");
    const name = item["name"];
    const mac = item["mac"];
    const ip = item["ip"];
    const netmask = item["netmask"];
    if (typeof name !== "string" || typeof mac !== "string" || typeof ip !== "string") {
      throw new ConnectorError("input", "Each target needs name, mac, and ip.");
    }
    const target: Target = { name, mac, ip };
    if (typeof netmask === "string") target.netmask = netmask;
    return target;
  });
}

export function effectFor(action: string, args: Record<string, unknown>): string {
  if (action === "scan") {
    const range = textArg(args, "scan_range");
    const where =
      range === undefined ? "the scan_range stored in settings_private" : `scan_range ${range}`;
    return `runs nmap -sn on the UpSnap host against ${where}. This scans the LAN and can discover every host in that range.`;
  }
  const id = requireText(args, "id");
  const name = requireText(args, "name");
  const asyncFlag = args["async"] === true;
  const asyncNote = asyncFlag
    ? " async=true returns before the work finishes, and the work still runs on the UpSnap host."
    : " The call waits until UpSnap finishes or times out.";
  if (action === "wake" || action === "reboot" || action === "shutdown" || action === "sleep") {
    const mac = requireText(args, "mac");
    const ip = requireText(args, "ip");
    const mask = textArg(args, "netmask");
    const command = textArg(args, "command") ?? "";
    const broadcast = mask === undefined ? undefined : ipv4Broadcast(ip, mask);
    const packet =
      broadcast === undefined
        ? `sends a WoL magic packet to MAC ${mac} via the broadcast UpSnap calculates from IP ${ip} and the stored netmask (UDP ports 9 and 7), and a unicast to ${ip}`
        : `sends a WoL magic packet to MAC ${mac} via broadcast ${broadcast} (UDP ports 9 and 7) and unicast ${ip}`;
    if (action === "wake") {
      const how =
        command.length > 0
          ? `runs the device's configured wake command on the UpSnap host for ${name} (${id}), MAC ${mac}, IP ${ip}. UpSnap does not send a magic packet when wake_cmd is set`
          : `${packet} for device ${name} (${id})`;
      return `${how}.${asyncNote}`;
    }
    if (action === "sleep") {
      const port = typeof args["sol_port"] === "number" ? String(args["sol_port"]) : "sol_port";
      return `requests Sleep-on-LAN for ${name} (${id}), MAC ${mac}, IP ${ip}, with HTTP GET http://${ip}:${port}/sleep. This contacts that IP. It is not a shell command on the UpSnap host.${asyncNote}`;
    }
    if (action === "shutdown") {
      const how =
        command.length > 0
          ? `runs the device's configured shutdown command on the UpSnap host for ${name} (${id}), MAC ${mac}, IP ${ip}`
          : `runs the device's configured shutdown command on the UpSnap host for ${name} (${id}), MAC ${mac}, IP ${ip}. An empty shutdown_cmd makes UpSnap reject the call`;
      return `${how}.${asyncNote}`;
    }
    const wake =
      command.length > 0
        ? "then runs the device's configured wake command on the UpSnap host"
        : `then ${packet}`;
    return `runs the device's configured shutdown command on the UpSnap host for ${name} (${id}), MAC ${mac}, IP ${ip}, waits 15 seconds, and ${wake}.${asyncNote}`;
  }
  if (action === "wake_group" || action === "shutdown_group") {
    const targets = targetsFrom(args["targets"]);
    const lines = targets.map((target) => targetLine(target)).join("; ");
    if (action === "wake_group") {
      return `wakes every offline device in group ${name} (${id}). UpSnap does not limit the call to the named list. Named targets: ${lines}. Each target without a custom wake command receives a WoL magic packet.${asyncNote}`;
    }
    return `runs the shutdown command on the UpSnap host for every online device in group ${name} (${id}). UpSnap does not limit the call to the named list. Named targets: ${lines}.${asyncNote}`;
  }
  throw new ConnectorError("input", "This action has no effect summary.");
}
