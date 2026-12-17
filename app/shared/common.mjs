export const SECOND = 1000;
export const MINUTE = 60 * SECOND;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;
export const RETENTION = 30 * DAY;
export const MIB = 1024 * 1024;
export const MONITOR_MAX_AGE = 90 * SECOND;
export const STATS_MAX_AGE = 3 * MINUTE;
export const SCAN_MAX_AGE = 26 * HOUR;

export function logError(operation, error) {
  // Error messages can contain URLs, paths or private log content.
  const code = error?.code ?? error?.name;
  console.error(
    operation,
    typeof code === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(code) ? code : 'Error',
  );
}
