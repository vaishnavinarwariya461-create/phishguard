import { describe, expect, it } from 'vitest';
import { analyzeUrl, UrlValidationError } from '../src/analysis/urlAnalyzer.js';

describe('urlAnalyzer', () => {
  it('rejects empty, malformed, and dangerous non-http URLs', () => {
    const invalidInputs = [
      '',
      '   ',
      'not-a-valid-url',
      'example.com',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'ftp://files.example.com/archive.zip',
      'https://',
      'https://hello',
      'https://foo..bar.com',
    ];

    for (const input of invalidInputs) {
      expect(() => analyzeUrl(input)).toThrow(UrlValidationError);
    }
  });

  it('scores clean HTTPS URLs as Low risk with baseline verification', () => {
    const result = analyzeUrl('https://www.wikipedia.org/wiki/Phishing');
    expect(result.riskLevel).toBe('Low');
    expect(result.riskScore).toBeLessThan(25);
    expect(result.findings.some((f) => f.severity === 'pass')).toBe(true);
    expect(result.recommendations.length).toBeGreaterThan(0);
  });

  it('keeps official brand login URLs in Low risk', () => {
    const githubLogin = analyzeUrl('https://github.com/login');
    expect(githubLogin.riskLevel).toBe('Low');
    expect(githubLogin.riskScore).toBeLessThan(25);
  });

  it('flags URL shorteners as Medium risk', () => {
    const shortener = analyzeUrl('https://bit.ly/3xYzAbc');
    expect(shortener.riskScore).toBeGreaterThanOrEqual(25);
    expect(shortener.riskLevel).toBe('Medium');
    expect(shortener.findings.some((f) => f.id === 'url-shortener')).toBe(true);
  });

  it('flags raw IP phishing URLs as Critical risk', () => {
    const result = analyzeUrl('http://192.168.1.45/paypal-verify-login/account');
    expect(result.riskLevel).toBe('Critical');
    expect(result.riskScore).toBeGreaterThanOrEqual(75);
    expect(result.findings.some((f) => f.id === 'raw-ip-host')).toBe(true);
    expect(result.findings.some((f) => f.id === 'insecure-http')).toBe(true);
  });

  it('detects multi-signal brand impersonation and suspicious TLDs', () => {
    const result = analyzeUrl('https://secure-login.apple.support-verify.tk/auth/confirm');
    expect(result.riskLevel).toBe('Critical');
    expect(result.riskScore).toBeGreaterThanOrEqual(75);
    expect(result.findings.some((f) => f.id === 'suspicious-tld')).toBe(true);
    expect(result.findings.some((f) => f.id === 'brand-impersonation-apple')).toBe(true);
  });

  it('detects leetspeak typosquatting', () => {
    const result = analyzeUrl('https://paypa1-account-verify.com/login');
    expect(['High', 'Critical']).toContain(result.riskLevel);
    expect(result.findings.some((f) => f.id === 'brand-impersonation-paypal')).toBe(true);
  });

  it('detects embedded @ authority spoofing and punycode', () => {
    const atSpoof = analyzeUrl('https://google.com@evil-login.tk/verify');
    expect(atSpoof.riskLevel).toBe('Critical');
    expect(atSpoof.findings.some((f) => f.id === 'embedded-userinfo')).toBe(true);

    const puny = analyzeUrl('https://xn--pple-43d.com/signin');
    expect(puny.findings.some((f) => f.id === 'punycode-homograph')).toBe(true);
  });

  it('detects open redirect query parameters and executable downloads', () => {
    const redirect = analyzeUrl('https://example.org/auth?redirect=https://evil.tk/login');
    expect(redirect.findings.some((f) => f.id === 'open-redirect-param')).toBe(true);

    const exe = analyzeUrl('http://downloads.example.org/invoice-update.exe');
    expect(exe.findings.some((f) => f.id === 'executable-payload')).toBe(true);
    expect(exe.riskScore).toBeGreaterThanOrEqual(40);
  });
});
