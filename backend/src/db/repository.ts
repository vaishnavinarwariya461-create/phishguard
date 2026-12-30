import type {
  Finding,
  RiskLevel,
  ScanRecord,
  ScanStats,
  SessionRecord,
  UrlAnalysisResult,
  UrlMetadata,
  UserPublic,
  UserRow,
} from '../types.js';
import type { DatabaseAdapter } from './adapter.js';

interface RawUserRow {
  id: string;
  name: string;
  email: string;
  password_hash: string;
  created_at: string;
}

interface RawScanRow {
  id: string;
  user_id: string;
  url: string;
  normalized_url: string;
  hostname: string;
  risk_score: number;
  risk_level: RiskLevel;
  findings_json: string;
  recommendations_json: string;
  metadata_json: string;
  created_at: string;
}

interface RawSessionRow {
  id: string;
  user_id: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

function mapUserRow(row: RawUserRow): UserRow {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    passwordHash: row.password_hash,
    createdAt: row.created_at,
  };
}

function mapScanRow(row: RawScanRow): ScanRecord {
  return {
    id: row.id,
    userId: row.user_id,
    url: row.url,
    normalizedUrl: row.normalized_url,
    hostname: row.hostname,
    riskScore: Number(row.risk_score),
    riskLevel: row.risk_level,
    findings: JSON.parse(row.findings_json) as Finding[],
    recommendations: JSON.parse(row.recommendations_json) as string[],
    metadata: JSON.parse(row.metadata_json) as UrlMetadata,
    createdAt: row.created_at,
  };
}

export class PhishGuardRepository {
  constructor(private readonly db: DatabaseAdapter) {}

  async findUserByEmail(email: string): Promise<UserRow | null> {
    const row = await this.db.queryFirst<RawUserRow>(
      'SELECT id, name, email, password_hash, created_at FROM Users WHERE email = ?',
      [email.toLowerCase()]
    );
    return row ? mapUserRow(row) : null;
  }

  async findUserById(id: string): Promise<UserPublic | null> {
    const row = await this.db.queryFirst<Omit<RawUserRow, 'password_hash'>>(
      'SELECT id, name, email, created_at FROM Users WHERE id = ?',
      [id]
    );
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      email: row.email,
      createdAt: row.created_at,
    };
  }

  async createUser(input: { id: string; name: string; email: string; passwordHash: string; createdAt: string }): Promise<UserPublic> {
    const normalizedEmail = input.email.toLowerCase();
    await this.db.execute(
      'INSERT INTO Users (id, name, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)',
      [input.id, input.name, normalizedEmail, input.passwordHash, input.createdAt]
    );
    return {
      id: input.id,
      name: input.name,
      email: normalizedEmail,
      createdAt: input.createdAt,
    };
  }

  async createSession(session: SessionRecord): Promise<void> {
    await this.db.execute(
      'INSERT INTO Sessions (id, user_id, expires_at, revoked_at, created_at) VALUES (?, ?, ?, ?, ?)',
      [session.id, session.userId, session.expiresAt, session.revokedAt, session.createdAt]
    );
  }

  async findActiveSession(sessionId: string, userId: string): Promise<SessionRecord | null> {
    const row = await this.db.queryFirst<RawSessionRow>(
      'SELECT id, user_id, expires_at, revoked_at, created_at FROM Sessions WHERE id = ? AND user_id = ?',
      [sessionId, userId]
    );
    if (!row || row.revoked_at !== null) return null;
    if (Date.parse(row.expires_at) <= Date.now()) return null;
    return {
      id: row.id,
      userId: row.user_id,
      expiresAt: row.expires_at,
      revokedAt: row.revoked_at,
      createdAt: row.created_at,
    };
  }

  async revokeSession(sessionId: string): Promise<void> {
    await this.db.execute(
      'UPDATE Sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL',
      [new Date().toISOString(), sessionId]
    );
  }

  async saveUrlAnalysis(userId: string, analysis: UrlAnalysisResult): Promise<ScanRecord> {
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    await this.db.execute(
      `INSERT INTO URL_Analysis
       (id, user_id, url, normalized_url, hostname, risk_score, risk_level, findings_json, recommendations_json, metadata_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        userId,
        analysis.url,
        analysis.normalizedUrl,
        analysis.hostname,
        analysis.riskScore,
        analysis.riskLevel,
        JSON.stringify(analysis.findings),
        JSON.stringify(analysis.recommendations),
        JSON.stringify(analysis.metadata),
        createdAt,
      ]
    );
    return {
      id,
      userId,
      createdAt,
      ...analysis,
    };
  }

  async listScansForUser(
    userId: string,
    filters?: { riskLevel?: RiskLevel; search?: string; limit?: number }
  ): Promise<ScanRecord[]> {
    const clauses: string[] = ['user_id = ?'];
    const params: unknown[] = [userId];

    if (filters?.riskLevel) {
      clauses.push('risk_level = ?');
      params.push(filters.riskLevel);
    }

    if (filters?.search && filters.search.trim()) {
      const term = `%${filters.search.trim().toLowerCase()}%`;
      clauses.push('(LOWER(url) LIKE ? OR LOWER(hostname) LIKE ?)');
      params.push(term, term);
    }

    const limit = Math.min(100, Math.max(1, filters?.limit ?? 50));
    params.push(limit);

    const rows = await this.db.queryAll<RawScanRow>(
      `SELECT id, user_id, url, normalized_url, hostname, risk_score, risk_level, findings_json, recommendations_json, metadata_json, created_at
       FROM URL_Analysis
       WHERE ${clauses.join(' AND ')}
       ORDER BY created_at DESC
       LIMIT ?`,
      params
    );

    return rows.map(mapScanRow);
  }

  async getStatsForUser(userId: string): Promise<ScanStats> {
    const rows = await this.db.queryAll<{ risk_level: RiskLevel; risk_score: number }>(
      'SELECT risk_level, risk_score FROM URL_Analysis WHERE user_id = ?',
      [userId]
    );

    const byRiskLevel: Record<RiskLevel, number> = {
      Low: 0,
      Medium: 0,
      High: 0,
      Critical: 0,
    };

    let sum = 0;
    for (const row of rows) {
      if (row.risk_level in byRiskLevel) {
        byRiskLevel[row.risk_level] += 1;
      }
      sum += Number(row.risk_score);
    }

    return {
      totalScans: rows.length,
      averageScore: rows.length > 0 ? Math.round(sum / rows.length) : 0,
      byRiskLevel,
    };
  }

  async getScanByIdForUser(scanId: string, userId: string): Promise<ScanRecord | null> {
    const row = await this.db.queryFirst<RawScanRow>(
      `SELECT id, user_id, url, normalized_url, hostname, risk_score, risk_level, findings_json, recommendations_json, metadata_json, created_at
       FROM URL_Analysis
       WHERE id = ? AND user_id = ?`,
      [scanId, userId]
    );
    return row ? mapScanRow(row) : null;
  }

  async deleteScanForUser(scanId: string, userId: string): Promise<boolean> {
    const res = await this.db.execute(
      'DELETE FROM URL_Analysis WHERE id = ? AND user_id = ?',
      [scanId, userId]
    );
    return res.changes > 0;
  }
}
