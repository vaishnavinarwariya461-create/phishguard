import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import { createApiApp } from './app.js';
import { NodeSqliteAdapter } from './db/nodeSqlite.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '../..');

const dbPath = process.env.SQLITE_DB_PATH
  ? path.resolve(projectRoot, process.env.SQLITE_DB_PATH)
  : path.join(projectRoot, 'data', 'phishguard.db');

fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const sqliteAdapter = new NodeSqliteAdapter(dbPath);

function getLocalSessionSecret(): string {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) {
    return process.env.SESSION_SECRET;
  }
  const secretFile = path.join(projectRoot, 'data', '.local_session_secret');
  if (fs.existsSync(secretFile)) {
    return fs.readFileSync(secretFile, 'utf8').trim();
  }
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const generated = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  fs.writeFileSync(secretFile, generated, { mode: 0o600 });
  return generated;
}

const sessionSecret = getLocalSessionSecret();

const app = createApiApp({
  resolveDb: () => sqliteAdapter,
  resolveSessionSecret: () => sessionSecret,
});

const frontendDist = path.join(projectRoot, 'frontend', 'dist');
if (fs.existsSync(frontendDist)) {
  app.use('*', serveStatic({ root: frontendDist }));
  app.get('*', (c) => {
    const html = fs.readFileSync(path.join(frontendDist, 'index.html'), 'utf8');
    return c.html(html);
  });
}

const port = Number(process.env.PORT ?? 3001);
console.log(`PhishGuard Node.js server listening on http://localhost:${port}`);
serve({ fetch: app.fetch, port });
