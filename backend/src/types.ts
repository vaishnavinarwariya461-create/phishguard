export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type FindingCategory =
  | 'transport'
  | 'domain'
  | 'lexical'
  | 'impersonation'
  | 'payload'
  | 'baseline';

export type FindingSeverity = 'pass' | 'low' | 'medium' | 'high' | 'critical';

export interface Finding {
  id: string;
  title: string;
  category: FindingCategory;
  severity: FindingSeverity;
  scoreImpact: number;
  description: string;
}

export interface UrlMetadata {
  scheme: string;
  hostname: string;
  registrableDomain: string;
  tld: string;
  port: string | null;
  pathname: string;
  queryParamCount: number;
  subdomainDepth: number;
  urlLength: number;
  usesHttps: boolean;
  isIpAddress: boolean;
  hasPunycode: boolean;
}

export interface UrlAnalysisResult {
  url: string;
  normalizedUrl: string;
  hostname: string;
  riskScore: number;
  riskLevel: RiskLevel;
  findings: Finding[];
  recommendations: string[];
  metadata: UrlMetadata;
}

export interface UserPublic {
  id: string;
  name: string;
  email: string;
  createdAt: string;
}

export interface UserRow extends UserPublic {
  passwordHash: string;
}

export interface ScanRecord extends UrlAnalysisResult {
  id: string;
  userId: string;
  createdAt: string;
}

export interface SessionRecord {
  id: string;
  userId: string;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
}

export interface ScanStats {
  totalScans: number;
  averageScore: number;
  byRiskLevel: Record<RiskLevel, number>;
}
