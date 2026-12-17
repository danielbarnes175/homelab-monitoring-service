import { parseEnv } from 'node:util';
import { read, json } from './shared/host.mjs';
import { sshPathsFor } from './shared/fingerprints.mjs';

export function loadConfig(path, user) {
  const sshPaths = sshPathsFor(user);
  const config = json(path);
  const expand = (value) => value.replaceAll('${HOST_USER}', user);
  return {
    ...config,
    sshPaths,
    admins: config.admins.map(expand),
    watch: config.watch.map(expand),
    requiredFiles: config.requiredFiles?.map(expand),
  };
}

// Read only the webhook. Do not add the file's values to process.env.
export function readWebhook(path = '/run/secrets/monitor_env') {
  const { DISCORD_WEBHOOK } = parseEnv(read(path));
  if (DISCORD_WEBHOOK === undefined) throw Error('Missing Discord setting');
  return DISCORD_WEBHOOK.trim();
}
