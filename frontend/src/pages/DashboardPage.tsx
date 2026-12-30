import { AlertCircle } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  analyzeUrlRequest,
  ApiError,
  deleteScanById,
  fetchScanById,
  fetchScans,
} from '../api/client';
import { HistoryTable } from '../components/HistoryTable';
import { Navbar } from '../components/Navbar';
import { RiskResultCard } from '../components/RiskResultCard';
import { UrlAnalyzerForm } from '../components/UrlAnalyzerForm';
import type { ScanRecord, ScanStats } from '../types';

const EMPTY_STATS: ScanStats = {
  totalScans: 0,
  averageScore: 0,
  byRiskLevel: { Low: 0, Medium: 0, High: 0, Critical: 0 },
};

export function DashboardPage() {
  const { scanId } = useParams<{ scanId?: string }>();
  const navigate = useNavigate();

  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [stats, setStats] = useState<ScanStats>(EMPTY_STATS);
  const [selectedScan, setSelectedScan] = useState<ScanRecord | null>(null);
  const [isHistoricalView, setIsHistoricalView] = useState(false);

  const [riskFilter, setRiskFilter] = useState('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');

  const [historyLoading, setHistoryLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchQuery);
    }, 180);
    return () => window.clearTimeout(timer);
  }, [searchQuery]);

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    setHistoryError(null);
    try {
      const data = await fetchScans({ riskLevel: riskFilter, q: debouncedQuery });
      setScans(data.scans);
      setStats(data.stats);
    } catch (err) {
      setHistoryError(
        err instanceof ApiError ? err.message : 'Unable to load scan history.'
      );
    } finally {
      setHistoryLoading(false);
    }
  }, [riskFilter, debouncedQuery]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    if (!scanId) return;
    let cancelled = false;

    const loadSpecificScan = async () => {
      try {
        const data = await fetchScanById(scanId);
        if (!cancelled) {
          setSelectedScan(data.scan);
          setIsHistoricalView(true);
        }
      } catch (err) {
        if (!cancelled) {
          setHistoryError(
            err instanceof ApiError ? err.message : 'Scan record could not be retrieved.'
          );
        }
      }
    };

    void loadSpecificScan();
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  const handleAnalyze = async (rawUrl: string) => {
    setAnalyzeError(null);
    if (!rawUrl.trim()) {
      setAnalyzeError('Please enter a URL to analyze.');
      return;
    }

    setAnalyzing(true);
    try {
      const { scan } = await analyzeUrlRequest(rawUrl);
      setSelectedScan(scan);
      setIsHistoricalView(false);
      if (scanId) {
        navigate('/dashboard', { replace: true });
      }
      await loadHistory();
    } catch (err) {
      setAnalyzeError(
        err instanceof ApiError ? err.message : 'URL analysis failed. Please try again.'
      );
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSelectScan = (scan: ScanRecord) => {
    setSelectedScan(scan);
    setIsHistoricalView(true);
    setAnalyzeError(null);
    navigate(`/dashboard/scans/${scan.id}`);
  };

  const handleDeleteScan = async (idToDelete: string) => {
    setHistoryError(null);
    try {
      await deleteScanById(idToDelete);
      if (selectedScan?.id === idToDelete) {
        setSelectedScan(null);
        setIsHistoricalView(false);
        if (scanId) {
          navigate('/dashboard', { replace: true });
        }
      }
      await loadHistory();
    } catch (err) {
      setHistoryError(
        err instanceof ApiError ? err.message : 'Failed to delete scan record.'
      );
    }
  };

  const highOrCriticalCount = stats.byRiskLevel.High + stats.byRiskLevel.Critical;

  return (
    <div className="app-shell">
      <Navbar />

      <main className="main-container">
        <section className="stats-grid" aria-label="Scan summary metrics">
          <div className="stat-card">
            <div className="stat-label">Total Scans</div>
            <div className="stat-value">{stats.totalScans}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Average Risk Score</div>
            <div className="stat-value">{stats.averageScore} / 100</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">High &amp; Critical Flags</div>
            <div className="stat-value" style={{ color: highOrCriticalCount > 0 ? 'var(--critical-text)' : undefined }}>
              {highOrCriticalCount}
            </div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Low Risk Verified</div>
            <div className="stat-value" style={{ color: 'var(--low-text)' }}>
              {stats.byRiskLevel.Low}
            </div>
          </div>
        </section>

        <UrlAnalyzerForm
          onAnalyze={handleAnalyze}
          analyzing={analyzing}
          error={analyzeError}
          onClearError={() => setAnalyzeError(null)}
        />

        {selectedScan && (
          <RiskResultCard
            scan={selectedScan}
            isHistorical={isHistoricalView}
            onRescan={handleAnalyze}
            rescanning={analyzing}
          />
        )}

        {historyError && (
          <div className="alert-banner alert-error" role="alert">
            <div className="alert-content">
              <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{historyError}</span>
            </div>
          </div>
        )}

        <HistoryTable
          scans={scans}
          selectedScanId={selectedScan?.id ?? null}
          riskFilter={riskFilter}
          searchQuery={searchQuery}
          loading={historyLoading}
          onRiskFilterChange={setRiskFilter}
          onSearchQueryChange={setSearchQuery}
          onSelectScan={handleSelectScan}
          onDeleteScan={handleDeleteScan}
        />
      </main>
    </div>
  );
}
