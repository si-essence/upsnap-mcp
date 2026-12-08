# upsnap-mcp

MCP connector for a self-hosted [UpSnap](https://github.com/seriousm4x/UpSnap) Wake-on-LAN dashboard. It speaks stdio, and stateless Streamable HTTP on localhost.

UpSnap is MIT software from seriousm4x/UpSnap. This connector pins release tag `5.7.3` (6 Nov 2026). The tag object is `9b2e0dba0ebfb8fa719a1ce8ec776b58d322bc34` and the commit is `14b9e031d5a97728820fd978dac2fd78fc457005` (`update deps, migrate pocketbase to ganigeorgiev.com/pocketbase`). That build uses PocketBase `v0.41.1` (`f70b24e186df98df2e7ebc703f103cb94dc3ca63` from `ganigeorgiev.com/pocketbase`). This connector is MIT. It does not copy UpSnap source. It is not affiliated with seriousm4x.

`spec/api-inventory.json` is a hand-written inventory of every custom route UpSnap registers in `backend/pb/pb.go`, the PocketBase record CRUD routes for UpSnap's collections, and the PocketBase built-ins in v0.41.1. `scripts/gen-operations.mjs` maps every inventory route onto a tool action or an exclusion and writes `src/operations.ts` and `upsnap.routes.json`. A route that is neither mapped nor excluded fails generation. Do not edit `src/operations.ts` by hand. `npm run ci` runs the generator with `--check`.

## Auth

UpSnap 5.7.3 stores accounts in PocketBase. The client sends the token in the `Authorization` header with no `Bearer` prefix. PocketBase strips a leading `Bearer ` when it is present, so both forms are accepted upstream. This client strips a prefix you supply and sends the raw token.

Two login modes:

- Regular user: `POST /api/collections/users/auth-with-password` with `{ "identity", "password" }`
- Superuser (PocketBase v0.23+, including v0.41.1): `POST /api/collections/_superusers/auth-with-password` with the same body

Set `UPSNAP_AUTH_COLLECTION` to `users` (the default) or `_superusers`.

Provide either a pre-minted `UPSNAP_TOKEN` / `UPSNAP_TOKEN_FILE`, or `UPSNAP_IDENTITY` plus `UPSNAP_PASSWORD` / `UPSNAP_PASSWORD_FILE`. Prefer the file forms (mode 0600). When a file and an inline value are both set, the file is what is sent and the unused inline value is still redacted. A static token is used first. On HTTP 401, if an identity and password are configured, the client logs in once and retries the original request once. A second 401 fails. A static token with no password is not refreshed. No other status is retried.

The password and the token are redacted request-scoped: the exact string, the percent-encoded form, the JSON-escaped form, a `Bearer` form, and URL userinfo. Response fields named `token`, `password`, `passwordConfirm`, `tokenKey`, and sudo password names are redacted too.

## Setup

```bash
npm install
npm run ci
npm start
npm run start:http
```

`npm start` speaks stdio. `npm run start:http` serves Streamable HTTP at `http://127.0.0.1:3000/mcp` and `GET /health`. HTTP mode has no authentication of its own. Keep it on localhost.

```json
{
  "mcpServers": {
    "upsnap": {
      "command": "node",
      "args": ["dist/index.js"],
      "env": {
        "UPSNAP_URL": "http://127.0.0.1:8090",
        "UPSNAP_IDENTITY": "you@example.com",
        "UPSNAP_PASSWORD_FILE": "/path/to/password",
        "UPSNAP_AUTH_COLLECTION": "users",
        "UPSNAP_ALLOW_WRITES": "false"
      }
    }
  }
}
```

Do not append `/api` to `UPSNAP_URL`. The client adds `/api/...`.

```bash
docker build -t upsnap-mcp .
docker run -p 127.0.0.1:8080:8080 \
  -e PORT=8080 \
  -e UPSNAP_URL=http://127.0.0.1:8090 \
  -e UPSNAP_TOKEN_FILE=/run/secrets/token \
  upsnap-mcp
```

Do not put secrets in the image. The image is the connector only. It does not run UpSnap.

```bash
npm run gen:operations
node scripts/gen-operations.mjs --check
node scripts/gen-operations.mjs --source-root /path/to/UpSnap-5.7.3 --check
```

`--source-root` checks the pinned file hashes. It does not rewrite the inventory and it does not copy those files into this package.

`scripts/live-check.mjs` talks to the built server over stdio. Set `UPSNAP_URL` to a loopback origin. The script prints pass or fail lines only, and it redacts tokens. It does not run inside `npm run ci`. See `LIVE-CHECK.md`.

## Config

| Variable                 | Meaning                                                                                                          |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| `UPSNAP_URL`             | Required. `http` or `https` origin. No userinfo, query, or hash. A path that is or ends with `/api` is rejected. |
| `UPSNAP_IDENTITY`        | Email or username for password login. Required together with the password when no token is set.                  |
| `UPSNAP_PASSWORD`        | Password. Minimum 8 characters.                                                                                  |
| `UPSNAP_PASSWORD_FILE`   | Preferred over the inline password.                                                                              |
| `UPSNAP_AUTH_COLLECTION` | `users` or `_superusers`. Default `users`.                                                                       |
| `UPSNAP_TOKEN`           | Pre-minted token. Minimum 8 characters. A leading `Bearer ` is stripped.                                         |
| `UPSNAP_TOKEN_FILE`      | Preferred over the inline token.                                                                                 |
| `UPSNAP_ALLOW_WRITES`    | Must be the literal `true` before a confirmed write is sent. `TRUE`, `1`, and empty are dry-runs.                |
| `UPSNAP_PER_MINUTE`      | Local request budget. Default 30. Cache hits do not spend it.                                                    |
| `UPSNAP_TIMEOUT_MS`      | Upstream timeout. Default 20000. Wake and reboot can need longer.                                                |
| `UPSNAP_CACHE_TTL_SEC`   | Read cache TTL. Default 60. Writes clear the cache.                                                              |
| `UPSNAP_CONTACT`         | Contact token in the User-Agent. Must not contain a credential.                                                  |
| `MCP_TRANSPORT`          | `stdio` or `http`. `--http` overrides.                                                                           |
| `PORT`                   | HTTP port. Default 3000.                                                                                         |

Invalid values are reported by field name and issue code. The rejected value is not included.

Calls go to paths from the operations registry. `Accept` is `application/json`. Redirects are refused. There are no automatic retries except the single 401 re-login described above.

## Tools

Ten action-field tools. `action` selects the operation. Unknown fields and fields that do not belong to that action are rejected before any HTTP call. The string `"true"` is not a boolean and is rejected. A `*` marks a write. A `!` marks a destructive write. A `!!` marks a dangerous write (also destructive).

| Tool                 | Actions                                                                           |
| -------------------- | --------------------------------------------------------------------------------- |
| `upsnap_health`      | `check`, `manifest`                                                               |
| `upsnap_devices`     | `list`, `get`, `create`_, `update`_, `delete`*!                                   |
| `upsnap_ports`       | `list`, `get`, `create`_, `update`_, `delete`*!                                   |
| `upsnap_groups`      | `list`, `get`, `create`_, `update`_, `delete`*!                                   |
| `upsnap_settings`    | `public_list`, `public_get`, `private_list`, `private_get`, `private_update`*     |
| `upsnap_permissions` | `list`, `get`, `update`*                                                          |
| `upsnap_users`       | `list`, `get`                                                                     |
| `upsnap_power`       | `wake`!!, `sleep`!!, `reboot`!!, `shutdown`!!, `wake_group`!!, `shutdown_group`!! |
| `upsnap_scan`        | `scan`!!                                                                          |
| `upsnap_cron`        | `validate`*                                                                       |

35 actions. 19 writes. 10 destructive. 7 dangerous (every power action, plus scan).

`check` calls `GET /api/health` and adds the pinned UpSnap and PocketBase versions. This release has no version route. `manifest` reads `GET /api/upsnap/manifest.webmanifest`.

`list` on devices accepts `group_id`. The client turns that into a PocketBase filter `groups.id ?= "<id>"` on the relation field. The collection that stores groups is `device_groups`, not `groups`. `list` also adds `status_counts`.

Record writes send one JSON object. `create` on a device requires `name`, `mac`, and `ip` inside `device`. A port requires `name` and `number`. A group requires `name`.

### Write gate

Every write needs `confirm: true` and `UPSNAP_ALLOW_WRITES=true`. Otherwise the tool returns a dry-run preview and sends nothing.

Power actions and network scan are dangerous. They also need `danger_ack: true`. Without it the tool returns `blocked: true` and `reason` `danger_ack must be true for this action. The request was not sent.` The preview names the device, MAC, IP, and the exact effect. For an empty wake command and netmask `255.255.255.255` on `127.0.0.1`, that effect is a magic packet to the MAC via broadcast `127.0.0.1` on UDP ports 9 and 7, plus a unicast to that IP. A shutdown preview names the command UpSnap will run on the UpSnap host. Scan names `nmap -sn` and the range.

Before a confirmed single-device power call, the client reads the live record and refuses to send if the MAC or IP does not match. A group call lists devices in that group with the status UpSnap will act on (`offline` for wake, `online` for shutdown) and refuses to send unless that set matches `targets`. UpSnap still fans out to every matching device, not a subset.

`async: true` is forwarded. UpSnap returns before the work finishes, and the work still runs.

## Examples

Dry-run wake. Nothing is sent:

```json
{
  "action": "wake",
  "id": "abcdefghijklmno",
  "name": "lab",
  "mac": "02:00:00:00:00:01",
  "ip": "127.0.0.1",
  "netmask": "255.255.255.255"
}
```

A real wake also needs the server env `UPSNAP_ALLOW_WRITES=true` plus:

```json
{ "confirm": true, "danger_ack": true }
```

List devices in one group:

```json
{ "action": "list", "group_id": "groupid23456789" }
```

## Safety

Wake with an empty `wake_cmd` builds the broadcast as `ip | ^netmask` and sends a 102-byte magic packet (6 `0xff` bytes plus the MAC repeated 16 times) to that broadcast on UDP ports 9 and 7, and a unicast to the device IP on the same ports. If the device IP is empty, UpSnap instead broadcasts on every non-loopback interface. Do not confirm wake unless the named IP and netmask keep that broadcast on a network you intend. This connector's live check used only `127.0.0.1/255.255.255.255`.

Shutdown, sleep, and reboot run on the UpSnap host or against the device IP. Shutdown and reboot execute `shutdown_cmd` with `/bin/sh -c`. Sleep is `GET http://ip:sol_port/sleep`. Reboot shuts down, waits 15 seconds, then wakes. Scan runs `nmap -sn` against `settings_private.scan_range` and is not safe to confirm on a shared LAN.

PocketBase errors use `{ "code", "message", "data" }` on the JSON body (the HTTP status is separate). The client maps HTTP 400 and 422 to input, 401 to unauthorized, 403 to forbidden, 404 to not-found, and 429 to rate-limit. A 429 includes `retry after Ns` when `Retry-After` is set, and is not retried.

## Coverage

95 routes in the pinned tree (`routeTreeSha256` `2389f238ea77e403cffb8b2bc4c87edf316e2b81076b69febd21a86bab9430e2`).

| Bucket                          | Count |                Mapped |                 Excluded |
| ------------------------------- | ----: | --------------------: | -----------------------: |
| UpSnap custom routes in `pb.go` |    10 |                     9 | 1 (`GET /{path...}` SPA) |
| Collection record CRUD          |    35 |                    25 |                       10 |
| PocketBase v0.41.1 built-ins    |    50 | 1 (`GET /api/health`) |                       49 |
| Total                           |    95 |                    35 |                       60 |

`HandlerInitSuperuser` is in `handlers.go` and is not registered. It is not a route.

Collection CRUD is list, get, create, update, and delete for `devices`, `ports`, `device_groups`, `settings_public`, `settings_private`, `users`, and `permissions` (7 × 5).

Excluded on purpose: the SPA and the admin UI `GET /_/{path...}`; settings_public create/update/delete; settings_private create/delete; permissions create/delete; users create/update/delete; realtime SSE; file uploads and downloads; backups; OAuth2 and the other auth flows; admin settings and collection schema; logs; cron admin; batch; SQL; and the rest of the PocketBase admin API. Health is mapped. User passwords are not read or written by these tools.

## Rivals

Checked 7 Dec 2026 ~23:50 Accra, and again while building this connector. There is no dedicated UpSnap MCP on GitHub or npm.

[lkanyun/mcp-server-wake-on-lan](https://github.com/lkanyun/mcp-server-wake-on-lan) (2 stars) sends raw magic packets and can store a name and MAC. It does not talk to UpSnap, and it has no groups, ports, permissions, device status, sleep, shutdown, or scan. TV and display MCPs that include Wake-on-LAN are the same kind of raw-packet client. [joshuafhiggins/jumpstart](https://github.com/joshuafhiggins/jumpstart) is a React Native client for UpSnap, not an MCP server.

## License

MIT. Copyright (c) 2026 Issah Abubakari. See `LICENSE`. UpSnap itself is MIT and remains under its own copyright.
