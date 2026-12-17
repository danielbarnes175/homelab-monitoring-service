# Homelab Monitoring Service

Monitor Linux and Docker security events through a local dashboard. Most of this repo is specific to my setup, so results may vary if you try to use it yourself :)

## Features

- OpenSSH and Tailscale login tracking, failed login alerts and Fail2ban statistics
- Docker image, privilege, mount and published port changes
- File integrity checks and account changes
- Suspicious process and sustained CPU usage alerts
- Firewall blocks and reverse proxy errors by source IP
- Daily ClamAV scans of selected directories
- Searchable 30-day event history
- Optional discord alerts

## Setup

On a Linux host with Docker Compose, create the configuration files.

```sh
umask 077
cp -n .env.example .env
cp -n config.example.json config.json
```

Edit `.env` for your host and review the detection rules in `config.json`. Keep both files private.

```sh
docker compose up -d --build
```

Open `http://<HOST_IP>:<DASHBOARD_PORT>` (default port `8787`).
