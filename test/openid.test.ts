import { describe, expect, it } from 'vitest';
import {
  buildLoginUrl,
  buildVerificationBody,
  checkAssertion,
  createState,
  isVerificationValid,
  OPENID_NS,
  STEAM_OPENID_ENDPOINT,
} from '../src/openid';

const endpoints = {
  endpoint: STEAM_OPENID_ENDPOINT,
  callbackUrl: 'https://example.com/api/auth/steam/callback',
};
const STEAM_ID = '76561198000000001';
const CLAIMED = `https://steamcommunity.com/openid/id/${STEAM_ID}`;

// Mirrors what Steam appends to our return_to after a successful login.
function assertion(state: string, overrides: Record<string, string> = {}) {
  const params = new URLSearchParams({
    state,
    'openid.ns': OPENID_NS,
    'openid.mode': 'id_res',
    'openid.op_endpoint': STEAM_OPENID_ENDPOINT,
    'openid.claimed_id': CLAIMED,
    'openid.identity': CLAIMED,
    'openid.return_to': `${endpoints.callbackUrl}?state=${state}`,
    'openid.response_nonce': '2026-12-15T10:00:00ZabcDEF',
    'openid.assoc_handle': '1234567890',
    'openid.signed':
      'signed,op_endpoint,claimed_id,identity,return_to,response_nonce,assoc_handle',
    'openid.sig': 'c2lnbmF0dXJl',
  });
  for (const [k, v] of Object.entries(overrides)) params.set(k, v);
  return params;
}

describe('buildLoginUrl', () => {
  it('puts the state in return_to and sets the realm', () => {
    const url = buildLoginUrl(endpoints, 'https://example.com', 'abc');
    const returnTo = new URL(url.searchParams.get('openid.return_to')!);
    expect(returnTo.origin + returnTo.pathname).toBe(endpoints.callbackUrl);
    expect(returnTo.searchParams.get('state')).toBe('abc');
    expect(url.searchParams.get('openid.realm')).toBe('https://example.com');
    expect(url.origin + url.pathname).toBe(STEAM_OPENID_ENDPOINT);
  });

  it('creates unguessable states', () => {
    const a = createState();
    expect(a.length).toBeGreaterThanOrEqual(43);
    expect(a).not.toBe(createState());
  });
});

describe('checkAssertion', () => {
  const state = 'state-abc';
  const run = (params: URLSearchParams, ...expected: [string?]) =>
    checkAssertion(params, endpoints, expected.length ? expected[0] : state);

  it('accepts a valid assertion', () => {
    expect(run(assertion(state))).toEqual({ ok: true, steamId: STEAM_ID });
  });

  it('reports a cancelled login', () => {
    expect(run(assertion(state, { 'openid.mode': 'cancel' }))).toEqual({
      ok: false,
      error: 'cancelled',
    });
  });

  it('rejects an assertion issued for another site', () => {
    const params = assertion(state, {
      'openid.return_to': `https://evil.example/steam/callback?state=${state}`,
    });
    expect(run(params)).toMatchObject({ error: 'invalid_return_to' });
  });

  it('rejects when the browser did not start this login', () => {
    expect(run(assertion(state), undefined)).toMatchObject({
      error: 'invalid_state',
    });
    expect(run(assertion(state), 'victim-state')).toMatchObject({
      error: 'invalid_state',
    });
  });

  it('rejects a request state that differs from the signed return_to', () => {
    expect(run(assertion(state, { state: 'other' }), 'other')).toMatchObject({
      error: 'invalid_state',
    });
  });

  it('rejects when claimed_id is not signed', () => {
    const params = assertion(state, {
      'openid.signed':
        'signed,op_endpoint,identity,return_to,response_nonce,assoc_handle',
    });
    expect(run(params)).toMatchObject({ error: 'invalid_assertion' });
  });

  it('rejects a different op_endpoint', () => {
    const params = assertion(state, {
      'openid.op_endpoint': 'https://evil.example/openid/login',
    });
    expect(run(params)).toMatchObject({ error: 'invalid_assertion' });
  });

  it('rejects claimed_id that differs from identity', () => {
    const params = assertion(state, {
      'openid.identity':
        'https://steamcommunity.com/openid/id/76561198000000002',
    });
    expect(run(params)).toMatchObject({ error: 'invalid_assertion' });
  });

  it('rejects a claimed_id that only contains a Steam URL', () => {
    const sneaky = `https://evil.example/?${CLAIMED}`;
    const params = assertion(state, {
      'openid.claimed_id': sneaky,
      'openid.identity': sneaky,
    });
    expect(run(params)).toMatchObject({ error: 'invalid_steam_id' });
  });
});

describe('buildVerificationBody', () => {
  it('forwards only openid params and switches the mode', () => {
    const body = buildVerificationBody(assertion('s'));
    expect(body.get('openid.mode')).toBe('check_authentication');
    expect(body.has('state')).toBe(false);
    expect(body.get('openid.sig')).toBe('c2lnbmF0dXJl');
  });
});

describe('isVerificationValid', () => {
  it('parses the key:value body', () => {
    expect(isVerificationValid(`ns:${OPENID_NS}\nis_valid:true\n`)).toBe(true);
    expect(isVerificationValid(`ns:${OPENID_NS}\nis_valid:false\n`)).toBe(
      false,
    );
    expect(isVerificationValid('invalidate_handle:is_valid:true\n')).toBe(
      false,
    );
    expect(isVerificationValid('')).toBe(false);
  });
});
