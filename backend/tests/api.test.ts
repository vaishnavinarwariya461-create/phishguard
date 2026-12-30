import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createApiApp } from '../src/app.js';
import { NodeSqliteAdapter } from '../src/db/nodeSqlite.js';

const TEST_SECRET = 'test-secret-key-with-at-least-32-characters-0123456789';

function extractCookieHeader(res: Response): string {
  const setCookie = res.headers.get('set-cookie');
  if (!setCookie) return '';
  return setCookie.split(';')[0] ?? '';
}

describe('PhishGuard API Integration', () => {
  let db: NodeSqliteAdapter;
  let app: ReturnType<typeof createApiApp>;

  beforeEach(() => {
    db = new NodeSqliteAdapter(':memory:');
    app = createApiApp({
      resolveDb: () => db,
      resolveSessionSecret: () => TEST_SECRET,
    });
  });

  afterEach(() => {
    db.close();
  });

  it('blocks unauthenticated access to protected routes', async () => {
    const meRes = await app.request('/api/auth/me');
    expect(meRes.status).toBe(401);

    const scansRes = await app.request('/api/scans');
    expect(scansRes.status).toBe(401);

    const analyzeRes = await app.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    expect(analyzeRes.status).toBe(401);
  });

  it('supports registration, login, URL analysis, persistent history, user isolation, and secure logout', async () => {
    // 1. Register User A
    const regA = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice Analyst',
        email: 'alice@example.com',
        password: 'StrongPassword!123',
      }),
    });
    expect(regA.status).toBe(201);
    const regABody = (await regA.json()) as { user: { id: string; email: string; passwordHash?: string } };
    expect(regABody.user.email).toBe('alice@example.com');
    expect(regABody.user.passwordHash).toBeUndefined();

    const aliceCookie = extractCookieHeader(regA);
    expect(aliceCookie).toContain('phishguard_session=');

    // Duplicate registration fails with 409
    const dupReg = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice Two',
        email: 'alice@example.com',
        password: 'StrongPassword!123',
      }),
    });
    expect(dupReg.status).toBe(409);

    // 2. Analyze invalid URL -> 400
    const badUrlRes = await app.request('/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: aliceCookie,
      },
      body: JSON.stringify({ url: 'javascript:alert(1)' }),
    });
    expect(badUrlRes.status).toBe(400);

    // 3. Analyze suspicious URL -> 201 and stored in URL_Analysis
    const scanRes = await app.request('/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: aliceCookie,
      },
      body: JSON.stringify({ url: 'http://192.168.1.45/paypal-verify-login/account' }),
    });
    expect(scanRes.status).toBe(201);
    const scanBody = (await scanRes.json()) as { scan: { id: string; riskLevel: string; riskScore: number } };
    expect(scanBody.scan.riskLevel).toBe('Critical');
    expect(scanBody.scan.riskScore).toBeGreaterThanOrEqual(75);

    // 4. Retrieve previous scans for User A
    const historyRes = await app.request('/api/scans', {
      headers: { Cookie: aliceCookie },
    });
    expect(historyRes.status).toBe(200);
    const historyBody = (await historyRes.json()) as {
      scans: Array<{ id: string }>;
      stats: { totalScans: number; byRiskLevel: Record<string, number> };
    };
    expect(historyBody.scans).toHaveLength(1);
    expect(historyBody.stats.totalScans).toBe(1);
    expect(historyBody.stats.byRiskLevel.Critical).toBe(1);

    // 5. Register User B and verify strict scan history isolation
    const regB = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Bob Reviewer',
        email: 'bob@example.com',
        password: 'AnotherPassword!456',
      }),
    });
    expect(regB.status).toBe(201);
    const bobCookie = extractCookieHeader(regB);

    const bobHistory = await app.request('/api/scans', { headers: { Cookie: bobCookie } });
    const bobHistoryBody = (await bobHistory.json()) as { scans: unknown[] };
    expect(bobHistoryBody.scans).toHaveLength(0);

    const crossRead = await app.request(`/api/scans/${scanBody.scan.id}`, {
      headers: { Cookie: bobCookie },
    });
    expect(crossRead.status).toBe(404);

    const crossDelete = await app.request(`/api/scans/${scanBody.scan.id}`, {
      method: 'DELETE',
      headers: { Cookie: bobCookie },
    });
    expect(crossDelete.status).toBe(404);

    // 6. Secure Logout revokes session server-side (replaying old cookie fails)
    const logoutRes = await app.request('/api/auth/logout', {
      method: 'POST',
      headers: { Cookie: aliceCookie },
    });
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get('set-cookie')).toContain('Max-Age=0');

    const replayMe = await app.request('/api/auth/me', {
      headers: { Cookie: aliceCookie },
    });
    expect(replayMe.status).toBe(401);

    // 7. Re-login restores access to previous scans
    const badLogin = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', password: 'WrongPassword!' }),
    });
    expect(badLogin.status).toBe(401);

    const goodLogin = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', password: 'StrongPassword!123' }),
    });
    expect(goodLogin.status).toBe(200);
    const newAliceCookie = extractCookieHeader(goodLogin);

    const revisitedScan = await app.request(`/api/scans/${scanBody.scan.id}`, {
      headers: { Cookie: newAliceCookie },
    });
    expect(revisitedScan.status).toBe(200);
  });
});
