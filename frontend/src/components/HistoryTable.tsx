import { ExternalLink, History, Trash2 } from 'lucide-react';
import type { RiskLevel, ScanRecord } from '../types';

interface HistoryTableProps {
  scans: ScanRecord[];
  selectedScanId: string | null;
  riskFilter: string;
  searchQuery: string;
  loading: boolean;
  onRiskFilterChange: (level: string) => void;
  onSearchQueryChange: (q: string) => void;
  onSelectScan: (scan: ScanRecord) => void;
  onDeleteScan: (scanId: string) => void;
}

const RISK_FILTERS = ['All', 'Low', 'Medium', 'High', 'Critical'];

const BAR_COLORS: Record<RiskLevel, string> = {
  Low: '#059669',
  Medium: '#d97706',
  High: '#ea580c',
  Critical: '#dc2626',
};

function formatShortTime(iso: string): string {
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function HistoryTable({
  scans,
  selectedScanId,
  riskFilter,
  searchQuery,
  loading,
  onRiskFilterChange,
  onSearchQueryChange,
  onSelectScan,
  onDeleteScan,
}: HistoryTableProps) {
  return (
    <section className="card" aria-labelledby="history-heading">
      <div className="card-header">
        <div>
          <h2 id="history-heading" className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <History size={18} />
            <span>Analysis History</span>
          </h2>
          <p className="card-subtitle">
            Private to your account. Click any scan record to revisit its full risk report.
          </p>
        </div>
      </div>

      <div className="history-controls">
        <div className="filter-pills" role="group" aria-label="Filter scans by risk level">
          {RISK_FILTERS.map((level) => (
            <button
              key={level}
              type="button"
              className={`filter-pill ${riskFilter === level ? 'active' : ''}`}
              onClick={() => onRiskFilterChange(level)}
            >
              {level}
            </button>
          ))}
        </div>

        <input
          type="search"
          className="search-input"
          placeholder="Search URL or hostname..."
          value={searchQuery}
          onChange={(e) => onSearchQueryChange(e.target.value)}
          aria-label="Search scan history"
        />
      </div>

      {loading ? (
        <div className="empty-state">Loading your scan history...</div>
      ) : scans.length === 0 ? (
        <div className="empty-state">
          No scan records match the current filter. Analyze a URL above to create your first report.
        </div>
      ) : (
        <div className="history-table-wrap">
          <table className="history-table">
            <thead>
              <tr>
                <th>URL / Host</th>
                <th>Risk Score</th>
                <th>Risk Level</th>
                <th>Signals</th>
                <th>Scanned</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => {
                const flaggedCount = scan.findings.filter((f) => f.severity !== 'pass').length;
                const isSelected = scan.id === selectedScanId;
                return (
                  <tr
                    key={scan.id}
                    className={`history-row ${isSelected ? 'selected' : ''}`}
                    onClick={() => onSelectScan(scan)}
                  >
                    <td className="url-cell">
                      <div className="url-primary mono" title={scan.url}>
                        {scan.url}
                      </div>
                      <div className="url-secondary">{scan.hostname}</div>
                    </td>
                    <td>
                      <div className="score-bar-wrap">
                        <div className="score-bar-track">
                          <div
                            className="score-bar-fill"
                            style={{
                              width: `${scan.riskScore}%`,
                              backgroundColor: BAR_COLORS[scan.riskLevel],
                            }}
                          />
                        </div>
                        <span style={{ fontWeight: 600 }}>{scan.riskScore}</span>
                      </div>
                    </td>
                    <td>
                      <span className={`risk-badge risk-${scan.riskLevel}`}>{scan.riskLevel}</span>
                    </td>
                    <td>{flaggedCount} {flaggedCount === 1 ? 'flag' : 'flags'}</td>
                    <td style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {formatShortTime(scan.createdAt)}
                    </td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectScan(scan);
                        }}
                        title="Revisit report"
                      >
                        <ExternalLink size={14} />
                        <span>View</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger-ghost"
                        onClick={(e) => {
                          e.stopPropagation();
                          onDeleteScan(scan.id);
                        }}
                        title="Delete scan record"
                        aria-label={`Delete scan for ${scan.hostname}`}
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
