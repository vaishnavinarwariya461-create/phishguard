import type { ScanRecord, ScanStats, UserPublic } from '../types';

export class ApiError extends Error {
  public readonly status: number;
  public readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    credentials: 'include',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  let data: Record<string, unknown> = {};
  try {
    data = (await response.json()) as Record<string, unknown>;
  } catch {
    data = {};
  }

  if (!response.ok) {
    const message =
      typeof data.error === 'string'
        ? data.error
        : `Request failed with status ${response.status}`;
    const code = typeof data.code === 'string' ? data.code : undefined;
    throw new ApiError(message, response.status, code);
  }

  return data as T;
}

export function fetchMe(): Promise<{ user: UserPublic }> {
  return request<{ user: UserPublic }>('/api/auth/me');
}

export function registerUser(payload: {
  name: string;
  email: string;
  password: string;
}): Promise<{ user: UserPublic }> {
  return request<{ user: UserPublic }>('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function loginUser(payload: {
  email: string;
  password: string;
}): Promise<{ user: UserPublic }> {
  return request<{ user: UserPublic }>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function logoutUser(): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>('/api/auth/logout', {
    method: 'POST',
  });
}

export function analyzeUrlRequest(url: string): Promise<{ scan: ScanRecord }> {
  return request<{ scan: ScanRecord }>('/api/analyze', {
    method: 'POST',
    body: JSON.stringify({ url }),
  });
}

export function fetchScans(params?: {
  riskLevel?: string;
  q?: string;
}): Promise<{ scans: ScanRecord[]; stats: ScanStats }> {
  const query = new URLSearchParams();
  if (params?.riskLevel && params.riskLevel !== 'All') {
    query.set('riskLevel', params.riskLevel);
  }
  if (params?.q && params.q.trim()) {
    query.set('q', params.q.trim());
  }
  const suffix = query.toString() ? `?${query.toString()}` : '';
  return request<{ scans: ScanRecord[]; stats: ScanStats }>(`/api/scans${suffix}`);
}

export function fetchScanById(id: string): Promise<{ scan: ScanRecord }> {
  return request<{ scan: ScanRecord }>(`/api/scans/${encodeURIComponent(id)}`);
}

export function deleteScanById(id: string): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>(`/api/scans/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}
