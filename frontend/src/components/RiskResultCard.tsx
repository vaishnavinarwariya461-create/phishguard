import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { RiskLevel, ScanRecord } from '../types';

interface RiskResultCardProps {
  scan: ScanRecord;
  isHistorical?: boolean;
  onRescan?: (url: string) => void;
  rescanning?: boolean;
}

const SCORE_COLORS: Record<RiskLevel, string> = {
  Low: '#059669',
  Medium: '#d97706',
  High: '#ea580c',
  Critical: '#dc2626',
};

function formatDateTime(iso: string): string {
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function RiskResultCard({
  scan,
  isHistorical = false,
  onRescan,
  rescanning = false,
}: RiskResultCardProps) {
  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  const progress = Math.min(100, Math.max(0, scan.riskScore));
  const strokeDashoffset = circumference - (progress / 100) * circumference;
  const ringColor = SCORE_COLORS[scan.riskLevel];

  return (
    <section className="card" aria-labelledby="result-heading">
      <div className="result-top">
        <div className="score-block">
          <div className="score-ring" aria-label={`Risk score ${scan.riskScore} out of 100`}>
            <svg width="84" height="84" viewBox="0 0 84 84">
              <circle
                cx="42"
                cy="42"
                r={radius}
                fill="none"
                stroke="#e2e8f0"
                strokeWidth="7"
              />
              <circle
                cx="42"
                cy="42"
                r={radius}
                fill="none"
                stroke={ringColor}
                strokeWidth="7"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                style={{ transition: 'stroke-dashoffset 0.4s ease' }}
              />
            </svg>
            <div className="score-ring-value">
              <span className="score-number" style={{ color: ringColor }}>
                {scan.riskScore}
              </span>
              <span className="score-max">/ 100</span>
            </div>
          </div>

          <div className="result-url-block">
            <div className="badge-row">
              <span id="result-heading" className={`risk-badge risk-${scan.riskLevel}`}>
                {scan.riskLevel === 'Low' ? (
                  <ShieldCheck size={14} />
                ) : (
                  <ShieldAlert size={14} />
                )}
                <span>{scan.riskLevel} Risk</span>
              </span>

              {isHistorical && (
                <span className="meta-pill">
                  <Clock size={12} />
                  <span>Saved Scan</span>
                </span>
              )}

              <span className="meta-pill">{formatDateTime(scan.createdAt)}</span>
            </div>

            <div className="analyzed-url-text mono">{scan.url}</div>
          </div>
        </div>

        {onRescan && (
          <button
            type="button"
            className="btn btn-secondary"
            style={{ height: 36, padding: '0 14px', fontSize: '0.84rem' }}
            onClick={() => onRescan(scan.url)}
            disabled={rescanning}
          >
            <RefreshCw size={14} />
            <span>{rescanning ? 'Re-analyzing...' : 'Re-analyze URL'}</span>
          </button>
        )}
      </div>

      <div className="anatomy-grid">
        <div className="anatomy-item">
          <div className="anatomy-label">Transport</div>
          <div className="anatomy-value">{scan.metadata.usesHttps ? 'HTTPS (TLS)' : 'HTTP (Unencrypted)'}</div>
        </div>
        <div className="anatomy-item">
          <div className="anatomy-label">Registrable Domain</div>
          <div className="anatomy-value mono" title={scan.metadata.registrableDomain}>
            {scan.metadata.registrableDomain}
          </div>
        </div>
        <div className="anatomy-item">
          <div className="anatomy-label">Subdomain Depth</div>
          <div className="anatomy-value">
            {scan.metadata.subdomainDepth} {scan.metadata.subdomainDepth === 1 ? 'level' : 'levels'}
          </div>
        </div>
        <div className="anatomy-item">
          <div className="anatomy-label">Length / Query Params</div>
          <div className="anatomy-value">
            {scan.metadata.urlLength} chars · {scan.metadata.queryParamCount} params
          </div>
        </div>
      </div>

      <div className="result-columns">
        <div>
          <h2 className="section-heading">
            <AlertTriangle size={16} />
            <span>Detected Signals ({scan.findings.length})</span>
          </h2>
          <div className="finding-list">
            {scan.findings.map((finding) => (
              <div key={finding.id} className="finding-item">
                <div className="finding-top">
                  <span className="finding-title">{finding.title}</span>
                  <span className={`finding-impact sev-${finding.severity}`}>
                    {finding.scoreImpact > 0 ? `+${finding.scoreImpact} pts` : 'Verified'}
                  </span>
                </div>
                <p className="finding-desc">{finding.description}</p>
              </div>
            ))}
          </div>
        </div>

        <aside className="rec-box" aria-label="Security recommendations">
          <h2 className="section-heading">
            <CheckCircle2 size={16} />
            <span>Recommendations</span>
          </h2>
          <ul className="rec-list">
            {scan.recommendations.map((rec, idx) => (
              <li key={idx}>{rec}</li>
            ))}
          </ul>
        </aside>
      </div>
    </section>
  );
}
