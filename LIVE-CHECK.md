# Live check

Real seriousm4x/UpSnap **5.7.3** (`upsnap --version` prints `upsnap version 5.7.3`). The release asset `UpSnap_5.7.3_linux_amd64.zip` was checked against `checksums.txt` from the same GitHub release and against sha256 `967a149adf1432acf42eb32e8442fa52a9b3ee892b161ebe1d8aecd85fca71f6` (`sha256sum -c`: OK). No Docker. No package install. `DATABASE_URL` was unset. Data is a throwaway PocketBase directory under `/workspace/tools/upsnap/runtime/pb_data`.

Loopback only:

| Process          | Bind              | What it is                                                                                                                         |
| ---------------- | ----------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `upsnap serve`   | `127.0.0.1:18090` | Real UpSnap 5.7.3. `UPSNAP_INTERVAL=0 0 1 1 *` so the ping cron does not rewrite device status during a check.                     |
| `sleep-stub.mjs` | `127.0.0.1:18091` | **LOCAL SLEEP STUB (not UpSnap).** `GET /sleep?format=JSON` returns 200 JSON and appends one line to `runtime/effects/sleep.hits`. |

Passwords and tokens live in mode 0600 files under `runtime/` and are not printed. A superuser was created with `upsnap superuser upsert` before serve, so the installer token was not required. A regular user was created through `POST /api/collections/users/records`.

Seeded devices use locally administered MACs. Power devices use IP `127.0.0.1` and netmask `255.255.255.255`, so UpSnap's broadcast (`ip | ^mask`) is `127.0.0.1` only. `wakeUDP` then targets `127.0.0.1:9`, `127.0.0.1:7`, and the same unicast. It does not call `getAllBroadcastDests` when the device IP is non-empty. One extra device uses documentation address `192.0.2.10` and was never passed to a power tool. Its `ping_cmd` is `true`, so the process does not send ICMP.

`ping_cmd` is set on every seeded device. An empty `ping_cmd` would ICMP and, on this host, fail closed on `NET_RAW`. Shutdown and reboot commands are `printf` plus `mv` into `runtime/effects/`. They do not power off the machine.

## What wake and the other power actions did

Wake (`loopback-wake`, MAC `02:00:00:00:00:01`, empty `wake_cmd`, `ping_cmd` `true`) was run live. UpSnap returned HTTP 200 and the tool reported `executed: true`. The API then waits until `ping_cmd` exits 0, which `true` does after about one second, and sets status `online`.

The 102-byte magic packet was **not captured**. Binding UDP `127.0.0.1:9` and `:7` returns `EACCES` (privileged ports, no root). `strace` is not installed, and apt was not used. The packet destinations are still fixed by the device record and `backend/networking/magicpacket.go` `wakeUDP`: only `127.0.0.1` ports 9 and 7. `192.0.2.10` was not woken.

Shutdown (`loopback-shutdown`) ran `printf` into `runtime/effects/shutdown.marker`. The file was present after the call. The command runs on the UpSnap host through `/bin/sh -c`. Nothing on the LAN was shut down.

Sleep (`loopback-sleep`) performed `GET http://127.0.0.1:18091/sleep?format=JSON`. The stub logged the hit and returned `{"message":"loopback-sleep-stub"}`.

Reboot (`loopback-reboot`) ran the shutdown `printf`/`mv` into `runtime/effects/reboot.cmd`, waited the hardcoded 15 seconds in `HandlerReboot`, then woke the same loopback device (magic packet to `127.0.0.1` ports 9 and 7, then `ping_cmd` success). The command file was present.

`wake_group` and `shutdown_group` return HTTP 200 and start a goroutine per device (`HandlerWakeGroup`, `HandlerShutdownGroup`). They do not wait. The check set `loopback-wake` to `offline` and called wake group only for that group (one loopback member). It set `loopback-shutdown` to `online`, called shutdown group, and polled up to 5 seconds for `shutdown.marker`. The command file was written by the goroutine.

Network scan was **not run live**. The check calls `upsnap_scan` with `confirm` omitted and again with `confirm: true` and no `danger_ack`. Both are dry-runs. The preview names `nmap -sn` and `192.0.2.0/24`. No request was sent to `GET /api/upsnap/scan`.

## Results

`scripts/live-check.mjs` was green three times, with `/workspace/tools/upsnap/stop.sh` and `start.sh` between runs. Each run: **34 passed, 0 failed**.

The shutdown command writes a temp file and `mv`s it into place so a parallel ping cannot observe an empty file and kill `printf` first. The group check waits for that file because the route returns before the goroutine finishes.

## Status codes

| Code | Live                     | Where                                                                                                                                                                                          |
| ---- | ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 200  | Real UpSnap              | Health, reads, confirmed writes, power actions, cron `0 0 1 1 *`. Health body is `{code:200, message:"API is healthy.", data:{}}`.                                                             |
| 400  | Real UpSnap              | `POST /api/upsnap/validate-cron` with `not a cron` (`Failed to parse cron expression`). `POST /api/collections/devices/records` with mac `not-a-mac`. PocketBase validation uses 400, not 422. |
| 401  | Real PocketBase          | `GET /api/settings` with no token. Message: the request requires a valid record authorization token. A guest `GET` of devices is HTTP 200 with an empty page, not 401.                         |
| 403  | Real UpSnap / PocketBase | Regular user `upsnap_settings` `private_list`. `settings_private` list rule is superuser-only. Body: `Only superusers can perform this action.`                                                |
| 404  | Real PocketBase          | `upsnap_devices` `get` of id `aaaaaaaaaaaaaaa`.                                                                                                                                                |
| 429  | Real PocketBase          | Thrown-away instance only. The check enabled `rateLimits` (default in v0.41.1 is `enabled: false`), posted failed superuser logins until HTTP 429, then set `enabled` back to false.           |
| 422  | Simulated                | Vitest. UpSnap 5.7.3 / PocketBase v0.41.1 does not emit 422 for these routes.                                                                                                                  |

The connector maps those statuses in unit tests as well, including a password and token inside a `{code,message,data}` body. The live error lines in the connector log are redacted.

## Rerun

```bash
/workspace/tools/upsnap/stop.sh
/workspace/tools/upsnap/start.sh
cd /workspace/connectors/upsnap
export UPSNAP_URL=http://127.0.0.1:18090
export UPSNAP_TOKEN_FILE=/workspace/tools/upsnap/runtime/superuser.token
export UPSNAP_USER_TOKEN_FILE=/workspace/tools/upsnap/runtime/user.token
export UPSNAP_IDS_FILE=/workspace/tools/upsnap/runtime/ids.json
export UPSNAP_EFFECTS_DIR=/workspace/tools/upsnap/runtime/effects
export UPSNAP_PID_FILE=/workspace/tools/upsnap/runtime/upsnap.pid
node scripts/live-check.mjs
/workspace/tools/upsnap/stop.sh
```

`npm run ci` and `npm run format:check` do not start UpSnap. Give `UPSNAP_TIMEOUT_MS` at least 90000 if you confirm reboot. The live-check script sets that.

## Not covered live

`GET /api/upsnap/scan` was gate-only. UDP ports 9 and 7 were not captured. OAuth2, realtime SSE, files, backups, logs, admin settings, and user create/update/delete are excluded from the tool surface. Re-auth-on-401 is unit-tested with a mock, not against a token that this process expired. The documentation-range device was listed and was not powered.
