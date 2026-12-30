import { createApiApp } from './app.js';
import { D1DatabaseAdapter } from './db/adapter.js';

export interface WorkerEnv {
  DB: D1Database;
  ASSETS: Fetcher;
  SESSION_SECRET: string;
}

const apiApp = createApiApp({
  resolveDb: (c) => new D1DatabaseAdapter((c.env as WorkerEnv).DB),
  resolveSessionSecret: (c) => {
    const secret = (c.env as WorkerEnv).SESSION_SECRET;
    if (!secret) {
      throw new Error('SESSION_SECRET binding is not configured.');
    }
    return secret;
  },
});

export default {
  async fetch(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return apiApp.fetch(request, env, ctx);
    }
    return env.ASSETS.fetch(request);
  },
} satisfies ExportedHandler<WorkerEnv>;
