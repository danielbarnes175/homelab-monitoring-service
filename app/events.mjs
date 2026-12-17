import { MINUTE } from './shared/common.mjs';
import { DatabaseSync } from 'node:sqlite';
import { readState } from './shared/state.mjs';

const clean = (value) =>
  String(value)
    .replace(/[^a-zA-Z0-9 ./_:@+=,()[\]<>-]/g, '?')
    .slice(0, 400);
const EVENT_GROUP_WINDOW = 10 * MINUTE;
export class EventStore {
  constructor(dbPath) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY,v TEXT);
      CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,t INTEGER,level TEXT,
        kind TEXT,detail TEXT,n INTEGER DEFAULT 1,sent INTEGER DEFAULT 0);
      CREATE INDEX IF NOT EXISTS recent ON events(t);
      CREATE INDEX IF NOT EXISTS undelivered ON events(t) WHERE sent=0;
      CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY,t INTEGER,level TEXT,
        kind TEXT,detail TEXT,n INTEGER);`);
    this.now = Date.now();
  }
  get(k, fallback) {
    return readState(this.db, k, fallback);
  }
  put(k, v) {
    this.db.prepare('INSERT OR REPLACE INTO state VALUES (?,?)').run(k, JSON.stringify(v));
  }

  event(level, kind, value, group = true) {
    const detail = clean(value);
    if (
      group &&
      this.db
        .prepare('UPDATE events SET n=n+1 WHERE kind=? AND detail=? AND level=? AND t>?')
        .run(kind, detail, level, this.now - EVENT_GROUP_WINDOW).changes
    )
      return;
    this.db
      .prepare('INSERT INTO events(t,level,kind,detail) VALUES(?,?,?,?)')
      .run(this.now, level, kind, detail);
    console.log(level, kind, detail);
  }

  snapshot(key, data, label, level = 'high', removed = true) {
    const old = this.get(key);
    if (old)
      for (const name of new Set([...Object.keys(old), ...Object.keys(data)])) {
        if (!removed && !Object.hasOwn(data, name)) continue;
        if (JSON.stringify(old[name]) !== JSON.stringify(data[name])) {
          const action = !Object.hasOwn(old, name)
            ? 'added'
            : !Object.hasOwn(data, name)
              ? 'removed'
              : 'changed';
          this.event(level, label, action + ' ' + name);
        }
      }
    this.put(key, data);
  }
  clearEvents() {
    // Keep undelivered alerts separate from the visible log.
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.exec(
        'INSERT INTO pending(t,level,kind,detail,n) SELECT t,level,kind,detail,n FROM events WHERE sent=0',
      );
      const count = this.db.prepare('DELETE FROM events').run().changes;
      this.db.exec('COMMIT');
      return count;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }
}
export { clean };
