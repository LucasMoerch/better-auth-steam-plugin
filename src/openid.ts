// No node:crypto or Buffer here, so this runs on edge runtimes too.

export const OPENID_NS = 'http://specs.openid.net/auth/2.0';
/** Where Steam's OpenID lives. Steam always reports this as op_endpoint. */
export const STEAM_OPENID_ENDPOINT = 'https://steamcommunity.com/openid/login';
const IDENTIFIER_SELECT = 'http://specs.openid.net/auth/2.0/identifier_select';

const CLAIMED_ID_RE = /^https:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/;

// Steam signs all of these. If any is missing from openid.signed, an attacker
// could swap that field and check_authentication would still say is_valid:true.
const REQUIRED_SIGNED_FIELDS = [
  'op_endpoint',
  'claimed_id',
  'identity',
  'return_to',
  'response_nonce',
  'assoc_handle',
];

const VERIFY_TIMEOUT_MS = 10_000;

export type OpenIdEndpoints = {
  /** Where the browser is sent and where assertions are verified. */
  endpoint: string;
  /** Absolute URL of our callback. Only origin and path are compared. */
  callbackUrl: string;
};

function base64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

export function createState(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

export function buildLoginUrl(
  endpoints: OpenIdEndpoints,
  realm: string,
  state: string,
): URL {
  const returnTo = new URL(endpoints.callbackUrl);
  returnTo.search = '';
  returnTo.hash = '';
  returnTo.searchParams.set('state', state);

  const url = new URL(endpoints.endpoint);
  url.searchParams.set('openid.ns', OPENID_NS);
  url.searchParams.set('openid.mode', 'checkid_setup');
  url.searchParams.set('openid.return_to', returnTo.toString());
  url.searchParams.set('openid.realm', realm);
  url.searchParams.set('openid.identity', IDENTIFIER_SELECT);
  url.searchParams.set('openid.claimed_id', IDENTIFIER_SELECT);
  return url;
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function sameOriginAndPath(a: URL, b: URL): boolean {
  return a.origin === b.origin && a.pathname === b.pathname;
}

export type AssertionError =
  | 'cancelled'
  | 'invalid_assertion'
  | 'invalid_return_to'
  | 'invalid_state'
  | 'invalid_steam_id';

export type AssertionCheck =
  { ok: true; steamId: string } | { ok: false; error: AssertionError };

/**
 * Local checks on a positive assertion, run before asking Steam to verify the
 * signature. check_authentication only proves Steam signed these fields; it
 * says nothing about who the assertion was meant for. Without the return_to
 * and state checks, any site with Steam login could replay its users'
 * assertions here, or a logged-in victim could be fed an attacker's assertion
 * and end up with the attacker's Steam account linked.
 */
export function checkAssertion(
  params: URLSearchParams,
  endpoints: OpenIdEndpoints,
  expectedState: string | undefined,
): AssertionCheck {
  // We read one value per key but forward every openid.* value to Steam. A
  // repeated key could make us check one claimed_id while Steam verifies
  // another, so any repeat is rejected outright.
  const seen = new Set<string>();
  for (const key of params.keys()) {
    if (!key.startsWith('openid.') && key !== 'state') continue;
    if (seen.has(key)) return { ok: false, error: 'invalid_assertion' };
    seen.add(key);
  }

  const mode = params.get('openid.mode');
  if (mode === 'cancel') return { ok: false, error: 'cancelled' };
  if (mode !== 'id_res' || params.get('openid.ns') !== OPENID_NS) {
    return { ok: false, error: 'invalid_assertion' };
  }
  // Pinned to Steam even when `endpoint` points at a proxy or mock, because
  // real Steam always reports its own URL here.
  if (params.get('openid.op_endpoint') !== STEAM_OPENID_ENDPOINT) {
    return { ok: false, error: 'invalid_assertion' };
  }

  let returnTo: URL;
  try {
    returnTo = new URL(params.get('openid.return_to') ?? '');
  } catch {
    return { ok: false, error: 'invalid_return_to' };
  }
  if (!sameOriginAndPath(returnTo, new URL(endpoints.callbackUrl))) {
    return { ok: false, error: 'invalid_return_to' };
  }

  // The state must appear in the signed return_to, in the actual request URL,
  // and in this browser's cookie.
  const signedState = returnTo.searchParams.get('state');
  const requestState = params.get('state');
  if (
    !signedState ||
    !requestState ||
    !expectedState ||
    !safeEqual(signedState, requestState) ||
    !safeEqual(signedState, expectedState)
  ) {
    return { ok: false, error: 'invalid_state' };
  }

  const signed = new Set((params.get('openid.signed') ?? '').split(','));
  if (!REQUIRED_SIGNED_FIELDS.every((field) => signed.has(field))) {
    return { ok: false, error: 'invalid_assertion' };
  }

  const claimedId = params.get('openid.claimed_id') ?? '';
  if (claimedId !== params.get('openid.identity')) {
    return { ok: false, error: 'invalid_assertion' };
  }

  const match = CLAIMED_ID_RE.exec(claimedId);
  if (!match) return { ok: false, error: 'invalid_steam_id' };

  return { ok: true, steamId: match[1]! };
}

/** The check_authentication request body: only the openid.* params. */
export function buildVerificationBody(
  params: URLSearchParams,
): URLSearchParams {
  const body = new URLSearchParams();
  for (const [key, value] of params) {
    if (key.startsWith('openid.')) body.append(key, value);
  }
  body.set('openid.mode', 'check_authentication');
  return body;
}

/** Parses Steam's key:value response instead of substring matching it. */
export function isVerificationValid(body: string): boolean {
  for (const line of body.split('\n')) {
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    if (line.slice(0, idx).trim() === 'is_valid') {
      return line.slice(idx + 1).trim() === 'true';
    }
  }
  return false;
}

/** Asks Steam whether it really signed this assertion. */
export async function verifyWithSteam(
  params: URLSearchParams,
  endpoint: string,
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  const res = await fetchFn(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: buildVerificationBody(params),
    signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS),
  });
  if (!res.ok) return false;
  return isVerificationValid(await res.text());
}
