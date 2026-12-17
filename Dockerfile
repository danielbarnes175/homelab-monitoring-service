FROM node:24-bookworm-slim AS runtime
WORKDIR /app
COPY app/shared/common.mjs ./shared/

FROM runtime AS base
COPY app/services/inventory.mjs ./services/
CMD ["node","services/inventory.mjs"]

FROM runtime AS scanner
RUN apt-get update && apt-get install -y --no-install-recommends clamav clamav-freshclam ca-certificates && rm -rf /var/lib/apt/lists/*
COPY app/services/scan.mjs ./services/
CMD ["node","services/scan.mjs"]

FROM runtime AS monitor
RUN apt-get update && apt-get install -y --no-install-recommends systemd && rm -rf /var/lib/apt/lists/*
COPY app/shared/ ./shared/
COPY app/checks/ ./checks/
COPY app/config.mjs app/monitor.mjs app/events.mjs app/notifications.mjs ./
CMD ["node","monitor.mjs","run"]

FROM runtime AS dashboard
COPY app/shared/messages.mjs app/shared/state.mjs ./shared/
COPY app/dashboard/ ./dashboard/
CMD ["node","dashboard/server.mjs"]

FROM runtime AS docker-proxy
RUN mkdir /restricted && chown node:node /restricted
COPY app/services/docker-proxy.mjs ./services/
USER node
CMD ["node","services/docker-proxy.mjs"]

FROM runtime AS traffic
RUN mkdir /traffic && chown node:node /traffic
ADD --checksum=sha256:903c1c7f052b5a42683c5b81190b4017a1f6356de6950fe7ef6218960684792d --chmod=0444 https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz /app/country.csv.gz
COPY app/shared/logs.mjs ./shared/
COPY app/services/traffic.mjs ./services/
USER node
CMD ["node","services/traffic.mjs"]

FROM runtime AS ssh-files
COPY app/shared/fingerprints.mjs ./shared/
COPY app/services/ssh-files.mjs ./services/
