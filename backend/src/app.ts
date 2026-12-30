import { Hono, type Context } from 'hono';
import { getCookie } from 'hono/cookie';
import { analyzeUrl, UrlValidationError } from './analysis/urlAnalyzer.js';
import { hashPassword, verifyPassword } from './auth/crypto.js';
import {
  buildClearedSessionCookie,
  buildSessionCookie,
  createSignedSessionToken,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  verifySignedSessionToken,
} from './auth/session.js';
import type { DatabaseAdapter } from './db/adapter.js';
import { PhishGuardRepository } from './db/repository.js';
import type { RiskLevel, UserPublic } from './types.js';

export interface AppRuntimeDeps {
  resolveDb(c: Context): DatabaseAdapter;
  resolveSessionSecret(c: Context): string;
}

interface AuthVariables {
  user: UserPublic;
  sessionId: string;
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const VALID_RISK_LEVELS = new Set<RiskLevel>(['Low', 'Medium', 'High', 'Critical']);

function isHttpsRequest(c: Context): boolean {
  const proto = c.req.header('x-forwarded-proto') ?? new URL(c.req.url).protocol.replace(':', '');
  return proto === 'https';
}

function extractToken(c: Context): string | null {
  const cookieToken = getCookie(c, SESSION_COOKIE_NAME);
  if (cookieToken) return cookieToken;

  const authHeader = c.req.header('authorization');
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  return null;
}

async function parseJsonBody<T>(c: Context): Promise<T | null> {
  try {
    return (await c.req.json()) as T;
  } catch {
    return null;
  }
}

export function createApiApp(deps: AppRuntimeDeps) {
  const app = new Hono<{ Variables: AuthVariables }>();

  app.use('/api/*', async (c, next) => {
    await next();
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    c.header('Cache-Control', 'no-store');
  });

  app.onError((err, c) => {
    const message = err instanceof Error ? err.message : 'Unknown error';
    console.error(JSON.stringify({ level: 'error', path: c.req.path, message }));
    return c.json({ error: 'Internal server error' }, 500);
  });

  app.get('/api/health', async (c) => {
    try {
      const db = deps.resolveDb(c);
      await db.queryFirst('SELECT 1 AS ok');
      return c.json({ status: 'ok', service: 'phishguard-api', timestamp: new Date().toISOString() });
    } catch {
      return c.json({ status: 'degraded', error: 'Database unavailable' }, 503);
    }
  });

  app.post('/api/auth/register', async (c) => {
    const body = await parseJsonBody<{ name?: unknown; email?: unknown; password?: unknown }>(c);
    if (!body) {
      return c.json({ error: 'Invalid JSON request body.' }, 400);
    }

    const name = typeof body.name === 'string' ? body.name.trim() : '';
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (name.length < 2 || name.length > 80) {
      return c.json({ error: 'Name must be between 2 and 80 characters.' }, 400);
    }
    if (!EMAIL_REGEX.test(email) || email.length > 160) {
      return c.json({ error: 'Please provide a valid email address.' }, 400);
    }
    if (password.length < 8 || password.length > 128) {
      return c.json({ error: 'Password must be between 8 and 128 characters.' }, 400);
    }

    const repo = new PhishGuardRepository(deps.resolveDb(c));
    const secret = deps.resolveSessionSecret(c);

    const existing = await repo.findUserByEmail(email);
    if (existing) {
      return c.json({ error: 'An account with this email already exists.' }, 409);
    }

    const userId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const passwordHash = await hashPassword(password);
    const user = await repo.createUser({ id: userId, name, email, passwordHash, createdAt });

    const sessionId = crypto.randomUUID();
    const expiresAtMs = Date.now() + SESSION_TTL_SECONDS * 1000;
    await repo.createSession({
      id: sessionId,
      userId: user.id,
      expiresAt: new Date(expiresAtMs).toISOString(),
      revokedAt: null,
      createdAt,
    });

    const token = await createSignedSessionToken(
      { sid: sessionId, uid: user.id, email: user.email, exp: expiresAtMs },
      secret
    );

    c.header('Set-Cookie', buildSessionCookie(token, isHttpsRequest(c)));
    return c.json({ user }, 201);
  });

  app.post('/api/auth/login', async (c) => {
    const body = await parseJsonBody<{ email?: unknown; password?: unknown }>(c);
    if (!body) {
      return c.json({ error: 'Invalid JSON request body.' }, 400);
    }

    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (!EMAIL_REGEX.test(email) || !password) {
      return c.json({ error: 'Email and password are required.' }, 400);
    }

    const repo = new PhishGuardRepository(deps.resolveDb(c));
    const secret = deps.resolveSessionSecret(c);

    const userRow = await repo.findUserByEmail(email);
    if (!userRow) {
      return c.json({ error: 'Invalid email or password.' }, 401);
    }

    const validPassword = await verifyPassword(password, userRow.passwordHash);
    if (!validPassword) {
      return c.json({ error: 'Invalid email or password.' }, 401);
    }

    const sessionId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const expiresAtMs = Date.now() + SESSION_TTL_SECONDS * 1000;
    await repo.createSession({
      id: sessionId,
      userId: userRow.id,
      expiresAt: new Date(expiresAtMs).toISOString(),
      revokedAt: null,
      createdAt,
    });

    const token = await createSignedSessionToken(
      { sid: sessionId, uid: userRow.id, email: userRow.email, exp: expiresAtMs },
      secret
    );

    c.header('Set-Cookie', buildSessionCookie(token, isHttpsRequest(c)));
    return c.json({
      user: {
        id: userRow.id,
        name: userRow.name,
        email: userRow.email,
        createdAt: userRow.createdAt,
      },
    });
  });

  app.post('/api/auth/logout', async (c) => {
    const token = extractToken(c);
    if (token) {
      const secret = deps.resolveSessionSecret(c);
      const payload = await verifySignedSessionToken(token, secret);
      if (payload) {
        const repo = new PhishGuardRepository(deps.resolveDb(c));
        await repo.revokeSession(payload.sid);
      }
    }

    c.header('Set-Cookie', buildClearedSessionCookie(isHttpsRequest(c)));
    return c.json({ ok: true });
  });

  const requireAuth = async (c: Context<{ Variables: AuthVariables }>, next: () => Promise<void>) => {
    const token = extractToken(c);
    if (!token) {
      return c.json({ error: 'Authentication required.' }, 401);
    }

    const secret = deps.resolveSessionSecret(c);
    const payload = await verifySignedSessionToken(token, secret);
    if (!payload) {
      return c.json({ error: 'Invalid or expired session.' }, 401);
    }

    const repo = new PhishGuardRepository(deps.resolveDb(c));
    const activeSession = await repo.findActiveSession(payload.sid, payload.uid);
    if (!activeSession) {
      return c.json({ error: 'Session has been revoked or expired.' }, 401);
    }

    const user = await repo.findUserById(payload.uid);
    if (!user) {
      return c.json({ error: 'User account not found.' }, 401);
    }

    c.set('user', user);
    c.set('sessionId', payload.sid);
    await next();
  };

  app.get('/api/auth/me', requireAuth, (c) => {
    return c.json({ user: c.get('user') });
  });

  app.post('/api/analyze', requireAuth, async (c) => {
    const body = await parseJsonBody<{ url?: unknown }>(c);
    if (!body) {
      return c.json({ error: 'Invalid JSON request body.' }, 400);
    }

    try {
      const analysis = analyzeUrl(body.url);
      const repo = new PhishGuardRepository(deps.resolveDb(c));
      const user = c.get('user');
      const scan = await repo.saveUrlAnalysis(user.id, analysis);
      return c.json({ scan }, 201);
    } catch (err) {
      if (err instanceof UrlValidationError) {
        return c.json({ error: err.message, code: err.code }, 400);
      }
      throw err;
    }
  });

  app.get('/api/scans', requireAuth, async (c) => {
    const user = c.get('user');
    const riskLevelParam = c.req.query('riskLevel');
    const search = c.req.query('q');
    const limitParam = Number(c.req.query('limit') ?? '50');

    let riskLevel: RiskLevel | undefined;
    if (riskLevelParam && riskLevelParam !== 'All') {
      if (!VALID_RISK_LEVELS.has(riskLevelParam as RiskLevel)) {
        return c.json({ error: 'Invalid riskLevel filter.' }, 400);
      }
      riskLevel = riskLevelParam as RiskLevel;
    }

    const repo = new PhishGuardRepository(deps.resolveDb(c));
    const [scans, stats] = await Promise.all([
      repo.listScansForUser(user.id, {
        riskLevel,
        search,
        limit: Number.isFinite(limitParam) ? limitParam : 50,
      }),
      repo.getStatsForUser(user.id),
    ]);

    return c.json({ scans, stats });
  });

  app.get('/api/scans/:id', requireAuth, async (c) => {
    const user = c.get('user');
    const scanId = c.req.param('id');
    if (!scanId) {
      return c.json({ error: 'Scan record ID is required.' }, 400);
    }
    const repo = new PhishGuardRepository(deps.resolveDb(c));
    const scan = await repo.getScanByIdForUser(scanId, user.id);

    if (!scan) {
      return c.json({ error: 'Scan record not found.' }, 404);
    }

    return c.json({ scan });
  });

  app.delete('/api/scans/:id', requireAuth, async (c) => {
    const user = c.get('user');
    const scanId = c.req.param('id');
    if (!scanId) {
      return c.json({ error: 'Scan record ID is required.' }, 400);
    }
    const repo = new PhishGuardRepository(deps.resolveDb(c));
    const deleted = await repo.deleteScanForUser(scanId, user.id);

    if (!deleted) {
      return c.json({ error: 'Scan record not found.' }, 404);
    }

    return c.json({ ok: true });
  });

  app.all('/api/*', (c) => {
    return c.json({ error: 'API endpoint not found.' }, 404);
  });

  return app;
}
