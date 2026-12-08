import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  EXCLUSIONS,
  OPERATIONS,
  SOURCE_COMMIT,
  SOURCE_VERSION,
  toolNames,
} from "../src/operations.js";

interface InventoryFile {
  path: string;
  sha256: string;
}

interface InventoryRoute {
  method: string;
  path: string;
  operationId: string;
  bucket: string;
}

interface Inventory {
  project: string;
  version: string;
  license: string;
  commit: string;
  pocketbase: string;
  sourceSha256: string;
  routeTreeSha256: string;
  files: InventoryFile[];
  routes: InventoryRoute[];
}

function loadInventory(): Inventory {
  return JSON.parse(
    readFileSync(new URL("../spec/api-inventory.json", import.meta.url), "utf8"),
  ) as Inventory;
}

function treeHash(files: InventoryFile[], routes: InventoryRoute[]): string {
  const lines = [
    ...files.map((file) => `${file.path} ${file.sha256}`),
    ...routes.map((route) => `${route.method} ${route.path} ${route.operationId}`),
  ];
  return createHash("sha256")
    .update(`${lines.join("\n")}\n`)
    .digest("hex");
}

describe("UpSnap inventory", () => {
  const inventory = loadInventory();

  it("pins UpSnap 5.7.3 MIT and PocketBase v0.41.1", () => {
    expect(inventory.project).toBe("seriousm4x/UpSnap");
    expect(inventory.version).toBe("5.7.3");
    expect(inventory.license).toBe("MIT");
    expect(inventory.commit).toBe("14b9e031d5a97728820fd978dac2fd78fc457005");
    expect(inventory.pocketbase).toBe("v0.41.1");
    expect(SOURCE_VERSION).toBe("5.7.3");
    expect(SOURCE_COMMIT).toBe(inventory.commit);
    expect(inventory.routeTreeSha256).toBe(treeHash(inventory.files, inventory.routes));
    expect(inventory.routes).toHaveLength(95);
    expect(inventory.routes.filter((route) => route.bucket === "upsnap")).toHaveLength(10);
    expect(inventory.routes.filter((route) => route.bucket === "collection")).toHaveLength(35);
    expect(inventory.routes.filter((route) => route.bucket === "pocketbase")).toHaveLength(50);
    expect(OPERATIONS).toHaveLength(35);
    expect(EXCLUSIONS).toHaveLength(60);
  });

  it("maps or excludes every inventory route exactly once", () => {
    const mapped = new Set(OPERATIONS.map((row) => `${row.method} ${row.path}`));
    const excluded = new Set(EXCLUSIONS.map((row) => `${row.method} ${row.path}`));
    for (const route of inventory.routes) {
      const key = `${route.method} ${route.path}`;
      expect(mapped.has(key) || excluded.has(key), key).toBe(true);
      expect(mapped.has(key) && excluded.has(key), key).toBe(false);
    }
    expect(mapped.size + excluded.size).toBe(inventory.routes.length);
  });

  it("publishes the tool list and gates every write", () => {
    expect(toolNames()).toEqual([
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
    ]);
    for (const operation of OPERATIONS) {
      if (!operation.write) continue;
      expect(operation.warnings[0]?.length ?? 0).toBeGreaterThan(20);
      if (operation.dangerous) expect(operation.warnings[0]).toContain("danger_ack");
    }
  });
});
