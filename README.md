# Homelab security monitor

The monitor reports changes to the Linux host and its Docker containers. It never blocks connections, removes files or stops workloads.

## Open the security report

**Warning** — The dashboard has no login or IP and hostname filters. Anyone who can reach it can read sensitive URLs and clear all events. Keep it off the public internet.

| Location | Address |
| --- | --- |
| Server | [Local dashboard](http://127.0.0.1:8787/) |
| Direct HTTP | [LAN dashboard](http://192.0.2.10:8787/) |
| Nginx Proxy Manager | [HTTPS dashboard](https://monitor.example.com/) |

Replace the example IP, port, username and domain with your own values.

Forward proxy requests to `http://192.0.2.10:8787`. Preserve the Host header and set `X-Forwarded-Proto` to the browser protocol for event deletion.

You can also start an SSH tunnel on your computer.

```sh
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 example@192.0.2.10
```

Keep the tunnel open. Use the [local dashboard](http://127.0.0.1:8787/).

## Read the report

1. Select **24h**, **7d** or **30d**.
2. Select a network or SSH count to see its source IPs. Each page shows up to 25 addresses.
3. Select **Close** or the same count to hide the list.
4. Select **View log**. In the log, select an event name to read its details.

Anyone with dashboard access can select the trash icon and confirm **Clear all events**. This permanently deletes all event records across all filters and time ranges. The dashboard uses a local socket to request deletion from the monitor. Pending Discord alerts, monitoring baselines, and separate SSH and network statistics remain intact.

Use **Filter** in the event log to search events. **Reset** clears the event filters. The activity chart counts repeats. Each page shows up to 40 event records. Use the print command in your browser to save the current page as a PDF.

All times use UTC. The filters do not change the monitor status or the latest scan result. The scanner keeps only the latest full report. The event log retains earlier detections and failures for 30 days.

## Check network security

Open **Block history, ports & countries** for the chart and rankings. The time filter applies to firewall and proxy activity. The severity and text filters apply only to the event log.

- **UFW blocks** counts each packet with a `[UFW BLOCK]` entry. A device can send the same packet several times.
- The chart groups packets by hour for 24 hours or by day for longer periods.
- The lists show the ten most frequent destination ports and estimated source countries. Some protocols have no port.
- Private source addresses include LAN, container and VPN addresses. The address alone cannot identify the route. Other addresses include loopback and link-local addresses.
- The proxy report counts HTTP 401, 403 and 404 responses. Select a response code to rank client IPs for that code. Open **Destinations** for a client to see its routes, counts and last request times. A reverse proxy can hide the original address.

Each route shows the HTTP method and the destination URL without query parameters when the log includes the scheme and host. Requests that differ only by query string share one route. The upstream comes from the Nginx Proxy Manager `Sent-to` field. This field does not prove that the backend accepted the request. Some logs omit the host or upstream.

The collector updates all three windows in one pass through the logs. Each window retains up to 50 destinations per client and status, 3,000 destinations overall and 10,000 addresses per ranking. The report flags omitted detail and keeps counting matching responses and blocks. Paths are limited to 512 characters. Lines over 16,384 characters are counted as skipped. The dashboard reuses the parsed report until the file changes.

The offline collector checks the current and rotated logs each minute. It reads UFW logs in `/var/log` and Nginx access logs in the directory specified by `PROXY_LOG_PATH`. Set `LOG_GID` to the group that can read the logs. It has no network access or Docker socket. The report excludes request headers and raw log lines.

**Warning** — The report strips query strings and fragments. Paths can still contain sensitive data. Anyone with dashboard access can read these values over plain HTTP. They can include private searches, tokens and password reset links. The dashboard displays URLs as text.

The collector uses the December 2026 [DB-IP Country Lite database](https://db-ip.com/db/download/ip-to-country-lite) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It checks public addresses locally. Country estimates can reflect a VPN or proxy location. To update the database, change the URL and checksum in the Dockerfile. Rebuild the traffic service.

## Check SSH and Fail2ban activity

Select a time range. The text and severity filters only apply to the event report.

### Tailscale SSH

The monitor reads session grants from the `tailscaled` journal. It matches each grant to a source IP by session ID. One connection can start several sessions, including sessions for automated commands.

Select **Tailscale SSH** to see each source IP, session count, latest account and last session time. The first check imports up to 30 days of available history without sending alerts. Each new grant creates a separate **Tailscale SSH login** event and a Discord alert. The alert includes the local account, source IP when available and time. It excludes Tailscale email addresses and commands.

### OpenSSH and Fail2ban

Select a count to rank the source IP addresses. OpenSSH counts exclude Tailscale SSH sessions.

Open **Service status** to see the host TCP listener on port 22, the Fail2ban process and the log sources. The last SSH entry can be a service message. The last jail change shows when Fail2ban started or stopped its SSH rules. These dates can precede the selected period.

Zero means the logs contain no matching entries. A connection can end before authentication. Router blocks and SSH services inside containers can also fall outside these logs.

| Measure | What the monitor counts |
| --- | --- |
| Login attempts | SSH log entries for successful and failed authentication attempts. One connection can include several attempts. |
| Fail2ban detections | Each `Found` entry for the `sshd` jail. These can overlap with failed logins. |
| Fail2ban bans | Each new `Ban` entry for that jail. The count excludes restored bans. |
| UFW blocks on port 22 | Inbound TCP SYN packets that UFW logs as blocked on port 22. Retries can increase the count. |

One ban can block several connections. The logs cannot show how many retries Fail2ban blocked. The ban count also does not show how many addresses remain under a ban.

The monitor checks the current and rotated copies of `auth.log`, `fail2ban.log` and `ufw.log` about once a minute. It reads compressed copies with the `.gz` extension. This host uses UTC for Fail2ban timestamps.

The totals cover only the available entries. A dash indicates an incomplete log source. The monitor skips files larger than 32 MiB before or after decompression. The dashboard receives counts and the top addresses. It has no access to the host logs.

## Check an alert

Compare the time, host, account, process, file or container with planned maintenance. Check SSH activity in the systemd journal. Compare Docker changes with your Compose files.

### Check the services

```sh
docker compose ps
docker compose exec monitor node monitor.mjs status
```

### Read the event log

Each command shows up to 200 of the most recent records. The second command limits the results to SSH logins.

```sh
docker compose exec monitor node monitor.mjs events
docker compose exec monitor node monitor.mjs events "SSH login"
```

### Find the cause of a failed check

Read the last 30 log entries for each applicable service.

```sh
docker compose logs --tail 30 scanner updater
docker compose logs --tail 30 monitor inventory docker-proxy
```

## How alerts work

The monitor groups identical events for 10 minutes. It records each successful SSH login separately.

| SSH activity | Severity |
| --- | --- |
| Root login from any address | Critical |
| Login from a new address outside the trusted networks | High |
| Login from a trusted address or an address the monitor saw in the last 30 days | Info |
| Five failed attempts from one address in five minutes | Warning |

Discord delivery runs independently of checks, with a half-second pause after each successful send. Critical alerts take priority, followed by high, warning and informational alerts. Delivery honors rate limits and uses exponential backoff up to five minutes for transient failures. A rejected payload waits five minutes while other messages continue. Check the queue depth and oldest alert in the dashboard or monitor status. At midnight UTC, it prepares a summary for the previous day.

## Install the monitor

The host needs Docker and Docker Compose. The containers include Node.js 24. You do not need Node.js on the host to run the services.

### Check the host

1. Check the Linux paths in `compose.yaml`. The host must store SSH logs in the persistent systemd journal.
2. Check the `authorized_keys` files for `HOST_USER` and `root`. Both files must exist.
3. To add another account, mount its SSH directory read-only in the `ssh-files` service. Add its authorized keys path to `sshPathsFor`, the helper’s Compose read permissions and `watch` in `config.json`.
4. Check the Docker socket group with `stat -c %g /var/run/docker.sock`. Set `DOCKER_GID` to the result.
5. Check the Docker subnets against your LAN routes. Keep the explicit subnets in `compose.yaml` to prevent route conflicts.

### Configure the host and Discord

For a new installation, create the two private configuration files before running Compose.

```sh
umask 077
cp -n .env.example .env
cp -n config.example.json config.json
chmod 600 .env config.json
```

Edit `.env` and set `HOST_USER` to the local account under `/home`, `HOST_IP` to the server's LAN address and `DASHBOARD_PORT` to the published port. Set the log path, group IDs, Docker subnets and gateways for your host. The dashboard also listens on loopback at the published port.

Set `DISCORD_WEBHOOK` in `.env` to your Discord webhook URL. Leave it empty to disable delivery. Pending alerts remain queued until delivery or expiry. Only the monitor mounts the project’s entire `.env` as a read-only secret. It reads the webhook directly from that file, so a shell override or alternate Compose interpolation file does not change the webhook. Keep unrelated secrets out of this file.

Commit only the examples. Never share `.env`, `config.json` or the output of `docker compose config --environment`.

### Set the detection rules

Review `config.json` before you start the monitor. The monitor replaces `${HOST_USER}` in `admins`, `watch` and `requiredFiles` with the configured account name. Investigate unexpected activity before you add an exception.

| Setting | Use |
| --- | --- |
| `trustedNetworks` | Enter individual IP addresses or networks in CIDR format. |
| `admins` | List the accounts that you expect to use sudo. |
| `ignoreCPU` | List Linux process names to exclude from CPU alerts. |
| `cpuPercent` and `cpuSeconds` | The default threshold is 85% of one CPU core for five consecutive minutes. |
| `poolIPs` | List known mining pool addresses to check TCP connections. An empty list disables this check by default. |

### Start the services

```sh
docker compose config -q
docker compose build
docker compose up -d
```

### Apply changes

After changing only the webhook in `.env` or the detection rules in `config.json`, recreate the monitor with the command below. For host settings that affect multiple containers, run `docker compose up -d --build` instead.

The `ssh-files` helper reads `sshd_config` and the authorized keys files for root and `HOST_USER` every 15 seconds. Directory mounts follow file replacements. If you replace a mounted directory itself, recreate its container. Missing files, symlinks and fingerprints more than 90 seconds old appear under **Incomplete file checks**. Set `requiredFiles` to the exact non-optional paths in your watch list.

```sh
docker compose up -d --no-deps --force-recreate monitor
```

To stop the services, use `docker compose down`. Keep the named volumes. SQLite stores 30 days of events in the `state` volume.

## What the monitor can detect

- The first inventory creates a baseline. On upgrade the first image ID for a known repository becomes its baseline. Later image ID changes trigger an event even when the tag stays the same. Check existing privileges, mounts and open ports separately.
- The monitor waits 20 seconds between checks. It can miss processes or containers that stop between checks. The journal retains SSH events between checks.
- File hashes show changes. They do not identify the person or process that changed a file.
- A listening port on a network interface does not prove that the internet can reach it. The monitor skips UDP ports from 32768 to 65535.
- The host network check excludes other network namespaces. The monitor checks Docker port mappings separately.

### Malware scans

The dashboard shows initialization while waiting for the first scan. Failed scans, stale signatures and overdue reports degrade monitor health. A signature match on a successful scan raises a security alert. Failed SSH statistics collection retains the last successful report and degrades health. Counts older than three minutes are hidden.

The updater checks for new ClamAV signatures every four hours. The scanner checks `/tmp`, `/var/tmp`, `/dev/shm` and `/usr/local/bin` daily. It works without network access. It reports matches and leaves the files in place.

A scan without matches does not prove that the host is safe. Process names, temporary paths and CPU use can also give incomplete results.

If the kernel blocks access to the executable link, the monitor reads the first field of the command line. A process can disguise this field. The monitor does not send command lines to Discord.

## Access to the host

The monitor reads sensitive files in `/etc`, process data and logs. The monitor mounts the SSH configuration drop-ins directly and receives fingerprints for the three other SSH files. The offline `ssh-files` helper mounts the directories read-only. Its Node.js permissions restrict host reads to the three monitored files. It shares hashes, metadata and coverage information with the monitor. The dashboard mounts only the state, scan report and traffic report volumes. It cannot write to them.

The inventory service and the Docker proxy have no network access. They use a private Unix socket in the `restricted` volume. The proxy accepts only two types of GET requests.

- List the containers that currently run.
- Check the privilege flag for a container in that list.

The proxy omits environment variables, labels and commands. Only `docker-proxy` mounts the Docker daemon socket in this stack. The proxy runs as the `node` user with the supplementary group specified by `DOCKER_GID`.

**Warning** — A read-only socket mount does not restrict Docker API operations. An attacker who controls the proxy could control the host. Use only trusted code in the proxy.

## Run the tests

Use Node.js 24 or later.

```sh
node --test test/*.test.mjs
```

## Application layout

- `app/monitor.mjs` runs the monitoring loop and CLI. `events.mjs` stores events and `notifications.mjs` delivers Discord alerts.
- `app/checks/` contains the host, login, Docker and scanner checks.
- `app/dashboard/` contains the HTTP server, report queries, rendering and browser assets.
- `app/services/` contains the inventory, Docker proxy, ClamAV scan, SSH file and traffic entry points.
- `app/shared/` contains common constants, host access, log reading, fingerprints, messages and SQLite state keys.

## Development checks

The services use built-in Node.js modules. ESLint and Prettier are optional development tools. Run these commands from the repository root to check the JavaScript and Compose configuration.

```sh
npx eslint@9 app test
npx prettier@3 --check 'app/**/*.mjs' 'test/*.mjs' eslint.config.mjs
docker compose config --quiet
```

The monitor runs each check in its own SQLite transaction. Keep persisted keys in `app/shared/state.mjs` so the monitor and dashboard read the same data. The SSH failure counters use `ssh.failures`. The existing `failures` key stores failed monitoring checks.

The dashboard reads data in `app/dashboard/report.mjs` and renders HTML in `app/dashboard/render.mjs`. The SSH and traffic collectors share `app/shared/logs.mjs` for rotated log discovery, bounded reads and decompression. When adding a module, include it in each Dockerfile stage that imports it.
