import fs from 'node:fs';

export const read = (path) => fs.readFileSync(path, 'utf8').trim();
export const json = (path) => JSON.parse(read(path));
export const proc = '/host/proc/';
