import { fromBase64Url, signHmacSha256, timingSafeEqualBytes, toBase64Url } from './crypto.js';

export const SESSION_COOKIE_NAME = 'phishguard_session';
export const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

export interface SessionTokenPayload {
  sid: string;
  uid: string;
  email: string;
  exp: number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export async function createSignedSessionToken(
  payload: SessionTokenPayload,
  secret: string
): Promise<string> {
  const encodedPayload = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const signature = await signHmacSha256(encodedPayload, secret);
  return `${encodedPayload}.${toBase64Url(signature)}`;
}

export async function verifySignedSessionToken(
  token: string,
  secret: string
): Promise<SessionTokenPayload | null> {
  const parts = token.split('.');
  if (parts.length !== 2) return null;

  const [encodedPayload, encodedSig] = parts;
  if (!encodedPayload || !encodedSig) return null;

  const providedSig = fromBase64Url(encodedSig);
  if (!providedSig) return null;

  const expectedSig = await signHmacSha256(encodedPayload, secret);
  const sigValid = await timingSafeEqualBytes(providedSig, expectedSig);
  if (!sigValid) return null;

  const payloadBytes = fromBase64Url(encodedPayload);
  if (!payloadBytes) return null;

  try {
    const parsed = JSON.parse(decoder.decode(payloadBytes)) as Partial<SessionTokenPayload>;
    if (
      typeof parsed.sid !== 'string' ||
      typeof parsed.uid !== 'string' ||
      typeof parsed.email !== 'string' ||
      typeof parsed.exp !== 'number'
    ) {
      return null;
    }

    if (Date.now() >= parsed.exp) {
      return null;
    }

    return parsed as SessionTokenPayload;
  } catch {
    return null;
  }
}

export function buildSessionCookie(token: string, isSecure: boolean, maxAgeSeconds = SESSION_TTL_SECONDS): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${token}`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isSecure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

export function buildClearedSessionCookie(isSecure: boolean): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    'Max-Age=0',
  ];
  if (isSecure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}
