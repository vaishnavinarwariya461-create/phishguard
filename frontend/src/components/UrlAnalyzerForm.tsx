import { AlertCircle, Search, Sparkles } from 'lucide-react';
import React, { useState } from 'react';

interface UrlAnalyzerFormProps {
  onAnalyze: (url: string) => Promise<void>;
  analyzing: boolean;
  error: string | null;
  onClearError: () => void;
}

const SAMPLE_URLS = [
  { label: 'Safe (GitHub)', url: 'https://github.com/login' },
  { label: 'Shortener (bit.ly)', url: 'https://bit.ly/3xYzAbc' },
  { label: 'Lookalike (paypa1)', url: 'https://paypa1-account-verify.com/login' },
  { label: 'Critical (Raw IP + Spoof)', url: 'http://192.168.1.45/paypal-verify-login/account' },
];

export function UrlAnalyzerForm({
  onAnalyze,
  analyzing,
  error,
  onClearError,
}: UrlAnalyzerFormProps) {
  const [urlInput, setUrlInput] = useState('');

  const needsSchemePrefix =
    Boolean(error) &&
    urlInput.trim().length > 0 &&
    !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(urlInput.trim()) &&
    urlInput.trim().includes('.');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onAnalyze(urlInput);
  };

  const handleSampleClick = async (sampleUrl: string) => {
    onClearError();
    setUrlInput(sampleUrl);
    await onAnalyze(sampleUrl);
  };

  const handlePrefixHttps = async () => {
    const prefixed = `https://${urlInput.trim()}`;
    onClearError();
    setUrlInput(prefixed);
    await onAnalyze(prefixed);
  };

  return (
    <section className="card" aria-labelledby="analyzer-heading">
      <div className="card-header">
        <div>
          <h1 id="analyzer-heading" className="card-title">
            Analyze a URL for Phishing &amp; Security Risks
          </h1>
          <p className="card-subtitle">
            Inspects transport security, domain spoofing, suspicious TLDs, lexical lures, and payload patterns.
          </p>
        </div>
      </div>

      {error && (
        <div className="alert-banner alert-error" role="alert">
          <div className="alert-content">
            <AlertCircle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
          {needsSchemePrefix && (
            <button
              type="button"
              className="btn btn-secondary"
              style={{ height: 28, padding: '0 10px', fontSize: '0.76rem', whiteSpace: 'nowrap' }}
              onClick={handlePrefixHttps}
            >
              Use https://
            </button>
          )}
        </div>
      )}

      <form onSubmit={handleSubmit}>
        <label htmlFor="url-input" className="field-label" style={{ display: 'block', marginBottom: 8 }}>
          Target URL
        </label>
        <div className="analyze-form-row">
          <input
            id="url-input"
            type="text"
            className="analyze-input mono"
            placeholder="https://example.com/verify-account"
            value={urlInput}
            onChange={(e) => {
              setUrlInput(e.target.value);
              if (error) onClearError();
            }}
            disabled={analyzing}
            autoComplete="off"
            spellCheck={false}
          />
          <button type="submit" className="btn btn-primary analyze-btn" disabled={analyzing}>
            <Search size={17} />
            <span>{analyzing ? 'Analyzing...' : 'Analyze URL'}</span>
          </button>
        </div>
      </form>

      <div className="sample-row">
        <span className="sample-label" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
          <Sparkles size={13} /> Try sample:
        </span>
        {SAMPLE_URLS.map((sample) => (
          <button
            key={sample.url}
            type="button"
            className="sample-chip"
            onClick={() => handleSampleClick(sample.url)}
            disabled={analyzing}
          >
            {sample.label}
          </button>
        ))}
      </div>
    </section>
  );
}
