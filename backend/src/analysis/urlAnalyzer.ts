import type { Finding, RiskLevel, UrlAnalysisResult, UrlMetadata } from '../types.js';

export class UrlValidationError extends Error {
  public readonly code = 'INVALID_URL';

  constructor(message: string) {
    super(message);
    this.name = 'UrlValidationError';
  }
}

const MAX_URL_LENGTH = 2048;

const SUSPICIOUS_TLDS = new Map<string, number>([
  ['tk', 16],
  ['ml', 16],
  ['ga', 16],
  ['cf', 16],
  ['gq', 16],
  ['zip', 18],
  ['mov', 18],
  ['top', 15],
  ['click', 15],
  ['work', 14],
  ['cam', 15],
  ['loan', 16],
  ['buzz', 15],
  ['rest', 14],
  ['icu', 15],
  ['cfd', 15],
  ['sbs', 15],
  ['xyz', 10],
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  'bl.ink',
  's.id',
]);

const BRAND_OFFICIAL_DOMAINS: Record<string, string[]> = {
  paypal: ['paypal.com', 'paypal.me'],
  apple: ['apple.com', 'icloud.com'],
  microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'],
  google: ['google.com', 'gmail.com', 'youtube.com', 'googleapis.com'],
  amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'aws.amazon.com'],
  netflix: ['netflix.com'],
  github: ['github.com', 'github.io'],
  instagram: ['instagram.com'],
  facebook: ['facebook.com', 'fb.com', 'messenger.com'],
  linkedin: ['linkedin.com'],
  dropbox: ['dropbox.com'],
  chase: ['chase.com'],
  wellsfargo: ['wellsfargo.com'],
  bankofamerica: ['bankofamerica.com'],
  coinbase: ['coinbase.com'],
  binance: ['binance.com'],
  stripe: ['stripe.com'],
  dhl: ['dhl.com'],
  fedex: ['fedex.com'],
  hdfc: ['hdfcbank.com'],
  icici: ['icicibank.com'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi'],
};

const PHISHING_KEYWORDS = [
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'secure',
  'security',
  'account',
  'update',
  'confirm',
  'wallet',
  'banking',
  'password',
  'credential',
  'suspend',
  'suspended',
  'locked',
  'urgent',
  'webscr',
  'auth',
  'recover',
  'billing',
  'invoice',
  'unlock',
];

const REDIRECT_PARAM_KEYS = new Set([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'url',
  'return',
  'return_to',
  'returnto',
  'dest',
  'destination',
  'continue',
  'target',
  'goto',
]);

const EXECUTABLE_EXTENSIONS = [
  '.exe',
  '.scr',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.apk',
  '.dmg',
  '.iso',
  '.msi',
  '.hta',
  '.jar',
];

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'co.in',
  'org.in',
  'net.in',
  'com.au',
  'net.au',
  'co.jp',
  'com.br',
]);

function isIpv4(hostname: string): boolean {
  const parts = hostname.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

function isObfuscatedIp(hostname: string): boolean {
  return /^(0x[0-9a-f]+|\d+)$/i.test(hostname) || (hostname.startsWith('[') && hostname.endsWith(']'));
}

function extractRegistrableDomain(hostname: string): { registrableDomain: string; tld: string; subdomainDepth: number } {
  if (isIpv4(hostname) || isObfuscatedIp(hostname)) {
    return { registrableDomain: hostname, tld: '', subdomainDepth: 0 };
  }
  const labels = hostname.toLowerCase().split('.').filter(Boolean);
  if (labels.length <= 2) {
    return {
      registrableDomain: labels.join('.'),
      tld: labels[labels.length - 1] ?? '',
      subdomainDepth: 0,
    };
  }
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    const registrable = labels.slice(-3).join('.');
    return {
      registrableDomain: registrable,
      tld: lastTwo,
      subdomainDepth: Math.max(0, labels.length - 3),
    };
  }
  return {
    registrableDomain: lastTwo,
    tld: labels[labels.length - 1] ?? '',
    subdomainDepth: Math.max(0, labels.length - 2),
  };
}

function normalizeLookalike(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function shannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function classifyRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 25) return 'Medium';
  return 'Low';
}

export function validateAndParseUrl(rawInput: unknown): { parsed: URL; trimmed: string } {
  if (typeof rawInput !== 'string') {
    throw new UrlValidationError('URL must be a non-empty text string.');
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new UrlValidationError('Please enter a URL to analyze.');
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    throw new UrlValidationError(`URL exceeds maximum allowed length of ${MAX_URL_LENGTH} characters.`);
  }

  if (/[\u0000-\u001F\u007F\s]/.test(trimmed)) {
    throw new UrlValidationError('URL contains invalid whitespace or control characters.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new UrlValidationError('Invalid URL format. Include a valid scheme such as https:// or http://.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new UrlValidationError(`Unsupported protocol "${parsed.protocol}". Only http:// and https:// URLs are supported.`);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    throw new UrlValidationError('URL must include a valid hostname.');
  }

  if (hostname.startsWith('.') || hostname.endsWith('.') || hostname.includes('..')) {
    throw new UrlValidationError('URL hostname is malformed.');
  }

  const isIp = isIpv4(hostname) || isObfuscatedIp(hostname);
  if (!isIp) {
    const labels = hostname.split('.');
    if (labels.length < 2) {
      throw new UrlValidationError('URL must contain a valid domain name with a top-level domain (e.g. https://example.com).');
    }
    const tld = labels[labels.length - 1];
    if (!/^[a-z0-9-]{2,63}$/i.test(tld) && !tld.startsWith('xn--')) {
      throw new UrlValidationError('URL contains an invalid top-level domain.');
    }
  }

  return { parsed, trimmed };
}

export function analyzeUrl(rawInput: unknown): UrlAnalysisResult {
  const { parsed, trimmed } = validateAndParseUrl(rawInput);

  const hostname = parsed.hostname.toLowerCase();
  const isIp = isIpv4(hostname) || isObfuscatedIp(hostname);
  const { registrableDomain, tld, subdomainDepth } = extractRegistrableDomain(hostname);
  const usesHttps = parsed.protocol === 'https:';
  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--')) || /[^\x00-\x7F]/.test(hostname);

  const findings: Finding[] = [];
  const recommendations = new Set<string>();
  let totalScore = 0;

  const addFinding = (finding: Finding, recommendation?: string) => {
    findings.push(finding);
    totalScore += finding.scoreImpact;
    if (recommendation) {
      recommendations.add(recommendation);
    }
  };

  // 1. Transport protocol check
  if (!usesHttps) {
    addFinding(
      {
        id: 'insecure-http',
        title: 'Unencrypted HTTP Transport',
        category: 'transport',
        severity: 'medium',
        scoreImpact: 18,
        description: 'The URL uses plain HTTP instead of HTTPS, exposing any submitted credentials or session tokens to interception.',
      },
      'Avoid entering sensitive information or credentials on plain HTTP pages without TLS encryption.'
    );
  } else {
    findings.push({
      id: 'https-present',
      title: 'HTTPS Encryption Enabled',
      category: 'baseline',
      severity: 'pass',
      scoreImpact: 0,
      description: 'Uses encrypted HTTPS transport (note: valid TLS certificates are also used by many phishing sites).',
    });
  }

  // 2. Raw or obfuscated IP address
  if (isIp) {
    addFinding(
      {
        id: 'raw-ip-host',
        title: 'Raw IP Address Hostname',
        category: 'domain',
        severity: 'critical',
        scoreImpact: 35,
        description: `The destination resolves directly to IP literal "${hostname}" instead of a registered domain name, bypassing domain reputation checks.`,
      },
      'Legitimate login portals rarely serve users via raw IP addresses. Do not submit credentials to this host.'
    );
  }

  // 3. Embedded credentials / '@' authority trick
  const authoritySection = trimmed.slice(parsed.protocol.length + 2).split(/[/?#]/)[0] ?? '';
  if (parsed.username || parsed.password || authoritySection.includes('@')) {
    const userinfoPart = authoritySection.split('@')[0]?.toLowerCase() ?? '';
    const looksLikeDomainSpoof = userinfoPart.includes('.') || Object.keys(BRAND_OFFICIAL_DOMAINS).some((b) => userinfoPart.includes(b));
    addFinding(
      {
        id: 'embedded-userinfo',
        title: looksLikeDomainSpoof
          ? 'Authority Domain Spoofing via "@" Symbol'
          : 'Embedded "@" Authority Obfuscation',
        category: 'lexical',
        severity: 'critical',
        scoreImpact: looksLikeDomainSpoof ? 50 : 35,
        description: looksLikeDomainSpoof
          ? `The URL places "${userinfoPart}" before "@" to impersonate a trusted domain while actually connecting to "${hostname}".`
          : 'The URL contains an "@" symbol in the authority section, which browsers interpret as userinfo to disguise the real host.',
      },
      'Inspect the segment after the "@" symbol carefully—browsers connect to the domain after "@", not before it.'
    );
  }

  // 4. IDN Homograph / Punycode
  if (hasPunycode) {
    addFinding(
      {
        id: 'punycode-homograph',
        title: 'Punycode / Internationalized Domain Detected',
        category: 'impersonation',
        severity: 'high',
        scoreImpact: 28,
        description: 'The hostname uses Punycode ("xn--") or non-ASCII characters, a common vector for homograph spoofing attacks.',
      },
      'Verify every character of the domain in Punycode form before trusting the site.'
    );
  }

  // 5. URL Shorteners
  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(registrableDomain)) {
    addFinding(
      {
        id: 'url-shortener',
        title: 'URL Shortening Service Detected',
        category: 'domain',
        severity: 'medium',
        scoreImpact: 26,
        description: `Domain "${registrableDomain}" is a link shortener that conceals the true final destination until redirection.`,
      },
      'Expand shortened links using a URL preview/expander tool before clicking.'
    );
  }

  // 6. High-risk / abused TLD
  if (!isIp && SUSPICIOUS_TLDS.has(tld)) {
    const impact = SUSPICIOUS_TLDS.get(tld) ?? 15;
    addFinding(
      {
        id: 'suspicious-tld',
        title: `High-Abuse Top-Level Domain (.${tld})`,
        category: 'domain',
        severity: 'medium',
        scoreImpact: impact,
        description: `The ".${tld}" top-level domain is disproportionately associated with disposable phishing and malware campaigns.`,
      },
      `Verify the organization's official domain—exercise extra caution on ".${tld}" domains requesting logins.`
    );
  }

  // 7. Brand impersonation & typosquatting
  const normalizedHostname = normalizeLookalike(hostname);
  const fullPathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  let matchedBrandImpersonation = false;

  for (const [brand, officialDomains] of Object.entries(BRAND_OFFICIAL_DOMAINS)) {
    const isOfficial = officialDomains.some(
      (official) => hostname === official || hostname.endsWith(`.${official}`)
    );
    if (isOfficial) continue;

    if (hostname.includes(brand) || normalizedHostname.includes(brand)) {
      matchedBrandImpersonation = true;
      addFinding(
        {
          id: `brand-impersonation-${brand}`,
          title: `Potential "${brand}" Brand Impersonation`,
          category: 'impersonation',
          severity: 'critical',
          scoreImpact: 35,
          description: `Hostname "${hostname}" references or mimics "${brand}", but the registrable domain "${registrableDomain}" is not an official ${brand} domain.`,
        },
        `Navigate directly to the official ${brand} domain (${officialDomains[0]}) using a saved bookmark instead of this link.`
      );
      break;
    }

    if (fullPathAndQuery.includes(brand)) {
      matchedBrandImpersonation = true;
      addFinding(
        {
          id: `brand-path-${brand}`,
          title: `Brand Reference "${brand}" in External Path`,
          category: 'impersonation',
          severity: 'high',
          scoreImpact: 22,
          description: `The URL path or query references "${brand}" while hosted on an unrelated domain "${registrableDomain}".`,
        },
        `Confirm whether "${registrableDomain}" is authorized to represent ${brand} before entering account details.`
      );
      break;
    }
  }

  // 8. Excessive subdomain depth
  if (!isIp && subdomainDepth >= 2 && !(subdomainDepth === 1 && hostname.startsWith('www.'))) {
    const impact = subdomainDepth >= 3 ? 20 : 14;
    addFinding(
      {
        id: 'deep-subdomains',
        title: 'Excessive Subdomain Nesting',
        category: 'domain',
        severity: 'medium',
        scoreImpact: impact,
        description: `Detected ${subdomainDepth} subdomain levels before "${registrableDomain}", which can obscure the true owning domain.`,
      },
      'Read the domain right-to-left before the first "/" to identify the actual registered owner.'
    );
  }

  // 9. Phishing / credential-harvesting keywords
  const searchSpace = `${hostname} ${parsed.pathname} ${parsed.search}`.toLowerCase();
  const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => {
    const regex = new RegExp(`(^|[^a-z0-9])${kw}([^a-z0-9]|$)`, 'i');
    return regex.test(searchSpace);
  });

  if (matchedKeywords.length >= 3) {
    addFinding(
      {
        id: 'phishing-keywords-high',
        title: 'Multiple Credential/Urgency Keywords',
        category: 'lexical',
        severity: 'high',
        scoreImpact: 26,
        description: `Found ${matchedKeywords.length} high-risk keywords (${matchedKeywords.slice(0, 5).join(', ')}), typical of credential-harvesting lures.`,
      },
      'Treat links combining urgency or account-verification keywords with unfamiliar domains as high phishing risk.'
    );
  } else if (matchedKeywords.length === 2) {
    addFinding(
      {
        id: 'phishing-keywords-medium',
        title: 'Suspicious Account-Action Keywords',
        category: 'lexical',
        severity: 'medium',
        scoreImpact: 18,
        description: `Detected multiple sensitive keywords in the URL (${matchedKeywords.join(', ')}).`,
      },
      'Verify via the service’s official app or homepage rather than following verification links.'
    );
  } else if (matchedKeywords.length === 1 && !matchedBrandImpersonation) {
    addFinding(
      {
        id: 'phishing-keyword-single',
        title: 'Authentication Keyword Present',
        category: 'lexical',
        severity: 'low',
        scoreImpact: 8,
        description: `URL includes authentication keyword "${matchedKeywords[0]}". Common on login pages, though worth verifying the domain.`,
      }
    );
  }

  // 10. Excessive hyphens in hostname
  const hyphenCount = (hostname.match(/-/g) ?? []).length;
  if (hyphenCount >= 3) {
    addFinding(
      {
        id: 'excessive-hyphens',
        title: 'Excessive Hyphens in Hostname',
        category: 'lexical',
        severity: 'medium',
        scoreImpact: 16,
        description: `Hostname contains ${hyphenCount} hyphens, a frequent indicator of synthetic lookalike domains.`,
      },
      'Check the domain carefully for hyphenated brand spoofing.'
    );
  } else if (hyphenCount === 2) {
    addFinding(
      {
        id: 'multiple-hyphens',
        title: 'Multiple Hyphens in Hostname',
        category: 'lexical',
        severity: 'low',
        scoreImpact: 8,
        description: 'Hostname contains multiple hyphens, which is occasionally used in spoofed domains.',
      }
    );
  }

  // 11. URL Length, double-slash path, encoding, and open redirect parameters
  if (trimmed.length > 120) {
    addFinding(
      {
        id: 'very-long-url',
        title: 'Unusually Long URL',
        category: 'lexical',
        severity: 'medium',
        scoreImpact: 14,
        description: `URL is ${trimmed.length} characters long, which can hide misleading query parameters or redirects.`,
      }
    );
  } else if (trimmed.length > 75) {
    addFinding(
      {
        id: 'long-url',
        title: 'Elevated URL Length',
        category: 'lexical',
        severity: 'low',
        scoreImpact: 7,
        description: `URL length (${trimmed.length} chars) is longer than typical navigation links.`,
      }
    );
  }

  if (parsed.pathname.includes('//')) {
    addFinding(
      {
        id: 'double-slash-path',
        title: 'Double-Slash Path Obfuscation',
        category: 'lexical',
        severity: 'medium',
        scoreImpact: 12,
        description: 'Path contains "//", sometimes used to confuse URL parsers or mask open redirects.',
      }
    );
  }

  const encodedMatches = trimmed.match(/%[0-9a-f]{2}/gi) ?? [];
  if (encodedMatches.length >= 5) {
    addFinding(
      {
        id: 'heavy-percent-encoding',
        title: 'Heavy URL Percent-Encoding',
        category: 'lexical',
        severity: 'medium',
        scoreImpact: 10,
        description: `Detected ${encodedMatches.length} percent-encoded byte sequences, which may conceal destination URLs or payloads.`,
      }
    );
  }

  let hasOpenRedirect = false;
  for (const [key, value] of parsed.searchParams.entries()) {
    if (REDIRECT_PARAM_KEYS.has(key.toLowerCase()) && /^https?:\/\//i.test(value.trim())) {
      hasOpenRedirect = true;
      break;
    }
  }
  if (hasOpenRedirect) {
    addFinding(
      {
        id: 'open-redirect-param',
        title: 'External Redirect Query Parameter',
        category: 'payload',
        severity: 'medium',
        scoreImpact: 15,
        description: 'Query string passes an external URL inside a redirect parameter, which can bounce visitors from trusted domains to malicious sites.',
      },
      'Check where the redirect parameter points before clicking through.'
    );
  }

  // 12. Non-standard port
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    addFinding(
      {
        id: 'non-standard-port',
        title: `Non-Standard Port (:${parsed.port})`,
        category: 'transport',
        severity: 'medium',
        scoreImpact: 14,
        description: `URL specifies explicit port :${parsed.port}, uncommon for legitimate public web applications.`,
      },
      'Avoid trusting public login links running on non-standard ports.'
    );
  }

  // 13. Executable or dangerous download extension
  const lowerPath = parsed.pathname.toLowerCase();
  const dangerousExt = EXECUTABLE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
  if (dangerousExt) {
    addFinding(
      {
        id: 'executable-payload',
        title: `Direct Executable/Installer Link (${dangerousExt})`,
        category: 'payload',
        severity: 'high',
        scoreImpact: 26,
        description: `URL path ends with "${dangerousExt}", indicating a direct binary or script download.`,
      },
      'Do not download or execute binaries from untrusted links; verify file checksums from official vendor portals.'
    );
  }

  // 14. High hostname entropy (DGA heuristic)
  const primaryLabel = !isIp ? registrableDomain.split('.')[0] ?? '' : '';
  if (primaryLabel.length >= 12 && shannonEntropy(primaryLabel) >= 3.7) {
    addFinding(
      {
        id: 'high-domain-entropy',
        title: 'High Hostname Randomness',
        category: 'domain',
        severity: 'medium',
        scoreImpact: 12,
        description: `Primary domain label "${primaryLabel}" exhibits high character entropy, typical of algorithmically generated phishing domains.`,
      }
    );
  }

  const riskScore = Math.min(100, Math.max(0, totalScore));
  const riskLevel = classifyRiskLevel(riskScore);

  if (findings.filter((f) => f.severity !== 'pass').length === 0) {
    findings.push({
      id: 'clean-structure',
      title: 'Clean URL Structure',
      category: 'baseline',
      severity: 'pass',
      scoreImpact: 0,
      description: 'No common phishing patterns (IP host, suspicious TLD, brand spoofing, homographs, or credential lures) were detected.',
    });
  }

  if (recommendations.size === 0) {
    if (riskScore < 25) {
      recommendations.add('No strong phishing indicators detected. Still confirm the domain matches your intended destination before signing in.');
    } else {
      recommendations.add('Exercise caution and independently verify the domain ownership before submitting any data.');
    }
  }

  const metadata: UrlMetadata = {
    scheme: parsed.protocol.replace(':', ''),
    hostname,
    registrableDomain,
    tld,
    port: parsed.port || null,
    pathname: parsed.pathname || '/',
    queryParamCount: Array.from(parsed.searchParams.keys()).length,
    subdomainDepth,
    urlLength: trimmed.length,
    usesHttps,
    isIpAddress: isIp,
    hasPunycode,
  };

  return {
    url: trimmed,
    normalizedUrl: parsed.toString(),
    hostname,
    riskScore,
    riskLevel,
    findings,
    recommendations: Array.from(recommendations),
    metadata,
  };
}
