import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { toolDescription, toolName } from "./brand.js";
import { CONNECTOR_NAME, CONNECTOR_TITLE, CONNECTOR_VERSION } from "./constants.js";
import {
  cronInput,
  devicesInput,
  groupsInput,
  healthInput,
  permissionsInput,
  portsInput,
  powerInput,
  scanInput,
  settingsInput,
  usersInput,
} from "./fields.js";
import {
  handleCron,
  handleDevices,
  handleGroups,
  handleHealth,
  handlePermissions,
  handlePorts,
  handlePower,
  handleScan,
  handleSettings,
  handleUsers,
} from "./handlers.js";
import { operationsForTool } from "./operations.js";
import type { Runtime } from "./runtime.js";
import {
  READ_ONLY_REMOTE,
  WRITE_DESTRUCTIVE,
  registerConnectorTool,
  type ToolAnnotations,
  type ToolContext,
} from "./tools.js";

const WRITE_REMOTE: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  openWorldHint: true,
  idempotentHint: false,
};

export function createServer(runtime: Runtime): McpServer {
  const server = new McpServer({
    name: CONNECTOR_NAME,
    title: CONNECTOR_TITLE,
    version: CONNECTOR_VERSION,
  });
  const ctx: ToolContext = { secrets: runtime.secrets, logger: runtime.logger };

  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_health"),
      description: toolDescription(
        "Read UpSnap health and the web app manifest. check calls PocketBase GET /api/health and adds the pinned UpSnap 5.7.3 commit because this release has no version route. manifest reads GET /api/upsnap/manifest.webmanifest. Reads only.",
      ),
      inputSchema: healthInput,
      annotations: annotationsFor("upsnap_health"),
      handler: (args) => handleHealth(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_devices"),
      description: toolDescription(
        "List or read devices, including status. group_id filters the list with PocketBase groups.id. create, update, and delete run only when confirm is true and UPSNAP_ALLOW_WRITES=true. Otherwise the tool returns a dry-run and sends nothing. Unknown fields are rejected.",
      ),
      inputSchema: devicesInput,
      annotations: annotationsFor("upsnap_devices"),
      handler: (args) => handleDevices(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_ports"),
      description: toolDescription(
        "List, read, create, update, or delete ports. Writes run only when confirm is true and UPSNAP_ALLOW_WRITES=true. Otherwise this is a dry-run and sends nothing.",
      ),
      inputSchema: portsInput,
      annotations: annotationsFor("upsnap_ports"),
      handler: (args) => handlePorts(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_groups"),
      description: toolDescription(
        "List, read, create, update, or delete device groups. Writes run only when confirm is true and UPSNAP_ALLOW_WRITES=true. Otherwise this is a dry-run and sends nothing.",
      ),
      inputSchema: groupsInput,
      annotations: annotationsFor("upsnap_groups"),
      handler: (args) => handleGroups(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_settings"),
      description: toolDescription(
        "Read public settings and read or update private settings (ping interval, lazy ping, scan range, IP tracking). private_update runs only when confirm is true and UPSNAP_ALLOW_WRITES=true.",
      ),
      inputSchema: settingsInput,
      annotations: annotationsFor("upsnap_settings"),
      handler: (args) => handleSettings(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_permissions"),
      description: toolDescription(
        "Read permission rows or update one. update runs only when confirm is true and UPSNAP_ALLOW_WRITES=true. Device id lists you send replace those fields.",
      ),
      inputSchema: permissionsInput,
      annotations: annotationsFor("upsnap_permissions"),
      handler: (args) => handlePermissions(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_users"),
      description: toolDescription(
        "List or read UpSnap users. Password hashes are not part of the PocketBase user response. This tool does not create, update, or delete accounts. Reads only.",
      ),
      inputSchema: usersInput,
      annotations: annotationsFor("upsnap_users"),
      handler: (args) => handleUsers(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_power"),
      description: toolDescription(
        "Wake, sleep, reboot, or shut down a device, or wake or shut down a group. These are dangerous. The dry-run names the device, MAC, IP, and the exact effect, and it sends nothing. A real call needs confirm true, danger_ack true, and UPSNAP_ALLOW_WRITES=true. The client checks the live record matches the named MAC and IP before a single-device call, and checks group membership before a group call.",
      ),
      inputSchema: powerInput,
      annotations: annotationsFor("upsnap_power"),
      handler: (args) => handlePower(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_scan"),
      description: toolDescription(
        "Run UpSnap's nmap ping scan of settings_private.scan_range. This scans the LAN from the UpSnap host. It is dangerous. The dry-run names that effect and sends nothing. A real call needs confirm true, danger_ack true, and UPSNAP_ALLOW_WRITES=true.",
      ),
      inputSchema: scanInput,
      annotations: annotationsFor("upsnap_scan"),
      handler: (args) => handleScan(runtime, args),
    },
    ctx,
  );
  registerConnectorTool(
    server,
    {
      name: toolName("upsnap_cron"),
      description: toolDescription(
        "Validate a cron expression with UpSnap's parser. This does not save a schedule. It runs only when confirm is true and UPSNAP_ALLOW_WRITES=true, because it is an HTTP POST. Otherwise the tool returns a dry-run and sends nothing.",
      ),
      inputSchema: cronInput,
      annotations: annotationsFor("upsnap_cron"),
      handler: (args) => handleCron(runtime, args),
    },
    ctx,
  );
  return server;
}

function annotationsFor(name: string): ToolAnnotations {
  const operations = operationsForTool(name);
  if (operations.some((operation) => operation.destructive)) return WRITE_DESTRUCTIVE;
  if (operations.some((operation) => operation.write)) return WRITE_REMOTE;
  return READ_ONLY_REMOTE;
}
