import { betterAuth, type BetterAuthOptions } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import {
  APIError,
  createAuthMiddleware,
  getSessionFromCtx,
} from 'better-auth/api';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { steam, type SteamOptions } from '../src/index';
import { OPENID_NS, STEAM_OPENID_ENDPOINT } from '../src/openid';

const BASE = 'http://localhost:3000';
const STEAM_A = '76561198000000001';
const STEAM_B = '76561198000000002';
const PROXY = 'https://steam-proxy.example/openid/login';

type Row = Record<string, any>;
type Db = { user: Row[]; session: Row[]; account: Row[]; verification: Row[] };

/** A minimal browser: keeps cookies between requests, never follows redirects. */
class Browser {
  cookies = new Map<string, string>();

  constructor(
    private base = BASE,
    /** Behave like a client that ignores cookie deletion. */
    private ignoreDeletes = false,
  ) {}

  absorb(res: Response) {
    for (const header of res.headers.getSetCookie()) {
      const [pair, ...attrs] = header.split(';');
      const [name, ...rest] = pair!.split('=');
      const value = rest.join('=');
      const expired = attrs.some((a) => /^\s*max-age=0\s*$/i.test(a));
      if (expired || value === '') {
        if (!this.ignoreDeletes) this.cookies.delete(name!.trim());
      } else {
        this.cookies.set(name!.trim(), value);
      }
    }
  }

  get header() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  async request(auth: Auth, path: string, init: RequestInit = {}) {
    const headers = new Headers(init.headers);
    if (this.cookies.size) headers.set('cookie', this.header);
    if (init.method === 'POST') {
      headers.set('origin', new URL(this.base).origin);
      headers.set('content-type', 'application/json');
    }
    const res = await auth.handler(
      new Request(path.startsWith('http') ? path : `${this.base}${path}`, {
        ...init,
        headers,
      }),
    );
    this.absorb(res);
    return res;
  }
}

/** What Steam would append to return_to after the user approves. */
function steamResponse(loginUrl: string, steamId: string): string {
  const login = new URL(loginUrl);
  const returnTo = login.searchParams.get('openid.return_to')!;
  const claimed = `https://steamcommunity.com/openid/id/${steamId}`;
  const url = new URL(returnTo);
  const params: Record<string, string> = {
    'openid.ns': OPENID_NS,
    'openid.mode': 'id_res',
    'openid.op_endpoint': STEAM_OPENID_ENDPOINT,
    'openid.claimed_id': claimed,
    'openid.identity': claimed,
    'openid.return_to': returnTo,
    'openid.response_nonce': `${new Date().toISOString()}nonce`,
    'openid.assoc_handle': '1234567890',
    'openid.signed':
      'signed,op_endpoint,claimed_id,identity,return_to,response_nonce,assoc_handle',
    'openid.sig': 'c2ln',
  };
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  return url.toString();
}

let steamSaysValid = true;
let profileFails = false;
const verifications: { url: string; body: URLSearchParams }[] = [];

const steamFetch = vi.fn(
  async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(
      input instanceof Request ? input.url : input.toString(),
    );
    if (
      (url.toString() === STEAM_OPENID_ENDPOINT || url.toString() === PROXY) &&
      init?.method === 'POST'
    ) {
      verifications.push({
        url: url.toString(),
        body: new URLSearchParams(init.body as URLSearchParams),
      });
      return new Response(`ns:${OPENID_NS}\nis_valid:${steamSaysValid}\n`);
    }
    if (url.pathname.includes('GetPlayerSummaries')) {
      if (profileFails) return new Response('nope', { status: 500 });
      const id = url.searchParams.get('steamids')!;
      return Response.json({
        response: {
          players: [
            {
              steamid: id,
              personaname: `persona-${id.slice(-1)}`,
              profileurl: `https://steamcommunity.com/profiles/${id}`,
              avatar: 'a.jpg',
              avatarmedium: 'am.jpg',
              avatarfull: `https://avatars.example/${id}.jpg`,
            },
          ],
        },
      });
    }
    throw new Error(`unexpected fetch ${url}`);
  },
) as unknown as typeof fetch;

function makeAuth(
  db: Db,
  options: SteamOptions = {},
  extra: Partial<BetterAuthOptions> = {},
) {
  return betterAuth({
    baseURL: BASE,
    secret: 'test-secret-that-is-long-enough-1234567890',
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    ...extra,
    // Better Auth skips origin checks under NODE_ENV=test; keep production behaviour.
    advanced: { disableOriginCheck: false, ...extra.advanced },
    plugins: [steam({ apiKey: 'key', fetch: steamFetch, ...options })],
  });
}
type Auth = ReturnType<typeof makeAuth>;

function emptyDb(): Db {
  return { user: [], session: [], account: [], verification: [] };
}

function legacyUser(db: Db, steamId: string) {
  db.user.push({
    id: 'legacy',
    name: 'Old',
    email: 'old@example.com',
    emailVerified: true,
    steamId,
    createdAt: new Date(),
    updatedAt: new Date(),
  });
}

async function startSignIn(
  auth: Auth,
  browser: Browser,
  body: Record<string, unknown> = {},
  path = '/api/auth/sign-in/steam',
) {
  const res = await browser.request(auth, path, {
    method: 'POST',
    body: JSON.stringify({ callbackURL: '/dashboard', ...body }),
  });
  expect(res.status).toBe(200);
  const json = (await res.json()) as { url: string; redirect: boolean };
  return json.url;
}

async function completeLogin(
  auth: Auth,
  browser: Browser,
  loginUrl: string,
  steamId: string,
) {
  return browser.request(auth, steamResponse(loginUrl, steamId));
}

async function sessionUser(auth: Auth, browser: Browser) {
  const session = await auth.api.getSession({
    headers: new Headers({ cookie: browser.header }),
    query: { disableCookieCache: true },
  });
  return session?.user as Row | undefined;
}

async function signUpWithEmail(auth: Auth, email: string) {
  const browser = new Browser();
  const res = await browser.request(auth, '/api/auth/sign-up/email', {
    method: 'POST',
    body: JSON.stringify({ email, password: 'password1234', name: email }),
  });
  expect(res.status).toBe(200);
  return browser;
}

async function startLink(auth: Auth, browser: Browser) {
  const res = await browser.request(auth, '/api/auth/link-steam', {
    method: 'POST',
    body: JSON.stringify({
      callbackURL: '/settings',
      errorCallbackURL: '/settings',
    }),
  });
  expect(res.status).toBe(200);
  return ((await res.json()) as { url: string }).url;
}

/** Better Auth 1.7 takes the account row id; 1.6 takes the provider id. */
async function unlinkProvider(
  auth: Auth,
  browser: Browser,
  db: Db,
  providerId: string,
) {
  const row = db.account.find((a) => a.providerId === providerId)!;
  const res = await browser.request(auth, '/api/auth/unlink-account', {
    method: 'POST',
    body: JSON.stringify({ accountId: row.id }),
  });
  if (res.status !== 400) return res;
  return browser.request(auth, '/api/auth/unlink-account', {
    method: 'POST',
    body: JSON.stringify({ providerId }),
  });
}

const unlinkSteam = (auth: Auth, browser: Browser, db: Db) =>
  unlinkProvider(auth, browser, db, 'steam');

beforeEach(() => {
  steamSaysValid = true;
  profileFails = false;
  verifications.length = 0;
});

describe('sign in with Steam', () => {
  it('creates a user, account and session on first login', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser();

    const url = await startSignIn(auth, browser, {
      newUserCallbackURL: '/welcome',
    });
    expect(url.startsWith(STEAM_OPENID_ENDPOINT)).toBe(true);

    const res = await completeLogin(auth, browser, url, STEAM_A);
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/welcome');

    expect(db.user).toHaveLength(1);
    expect(db.user[0]).toMatchObject({
      steamId: STEAM_A,
      name: 'persona-1',
      image: `https://avatars.example/${STEAM_A}.jpg`,
    });
    expect(db.account[0]).toMatchObject({
      providerId: 'steam',
      accountId: STEAM_A,
      userId: db.user[0]!.id,
    });
    expect((await sessionUser(auth, browser))?.id).toBe(db.user[0]!.id);

    expect(verifications).toHaveLength(1);
    expect(verifications[0]!.body.get('openid.mode')).toBe(
      'check_authentication',
    );
    expect(verifications[0]!.body.has('state')).toBe(false);
  });

  it('signs an existing Steam user back in and keeps their edited name', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const first = new Browser();
    await completeLogin(auth, first, await startSignIn(auth, first), STEAM_A);
    db.user[0]!.name = 'Edited in app';

    const second = new Browser();
    const res = await completeLogin(
      auth,
      second,
      await startSignIn(auth, second, { newUserCallbackURL: '/welcome' }),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/dashboard');
    expect(db.user).toHaveLength(1);
    expect(db.account).toHaveLength(1);
    expect(db.user[0]!.name).toBe('Edited in app');
    expect((await sessionUser(auth, second))?.id).toBe(db.user[0]!.id);
  });

  it('falls back to the SteamID as name when the profile lookup fails', async () => {
    profileFails = true;
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser();
    await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser),
      STEAM_A,
    );
    expect(db.user[0]).toMatchObject({ name: STEAM_A, steamId: STEAM_A });
  });

  it('does not sign in a user that has steamId but no account row', async () => {
    const db = emptyDb();
    legacyUser(db, STEAM_A);
    const auth = makeAuth(db);
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser, { errorCallbackURL: '/login' }),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/login?error=account_not_linked');
    expect(db.account).toHaveLength(0);
  });

  it('migrates a legacy steamId user when migrateLegacySteamIds is on', async () => {
    const db = emptyDb();
    legacyUser(db, STEAM_A);
    const auth = makeAuth(db, { migrateLegacySteamIds: true });
    const browser = new Browser();
    await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser),
      STEAM_A,
    );
    expect(db.user).toHaveLength(1);
    expect(db.account[0]).toMatchObject({
      userId: 'legacy',
      accountId: STEAM_A,
    });
    expect((await sessionUser(auth, browser))?.id).toBe('legacy');
  });

  it('honours disableSignUp', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, { disableSignUp: true });
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser, { errorCallbackURL: '/login' }),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/login?error=signup_disabled');
    expect(db.user).toHaveLength(0);
  });

  it('uses mapProfileToUser and calls onSuccess', async () => {
    const db = emptyDb();
    const onSuccess = vi.fn();
    const auth = makeAuth(db, {
      mapProfileToUser: ({ steamId, profile, action }) =>
        action === 'sign-up'
          ? { name: profile?.personaname, email: `${steamId}@steam.invalid` }
          : {},
      onSuccess,
    });
    const browser = new Browser();
    await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser),
      STEAM_A,
    );
    expect(db.user[0]).toMatchObject({ email: `${STEAM_A}@steam.invalid` });
    expect(onSuccess).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'sign-up', steamId: STEAM_A }),
    );
  });

  it('still signs in when onSuccess throws', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, {
      onSuccess: () => {
        throw new Error('boom');
      },
    });
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/dashboard');
  });

  it('redirects with internal_error when mapProfileToUser throws', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, {
      mapProfileToUser: () => {
        throw new Error('boom');
      },
    });
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser, { errorCallbackURL: '/login' }),
      STEAM_A,
    );
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/login?error=internal_error');
  });

  it('turns an APIError from another plugin into an error redirect', async () => {
    const db = emptyDb();
    const auth = makeAuth(
      db,
      {},
      {
        databaseHooks: {
          session: {
            create: {
              before: async () => {
                // What the admin plugin does for a banned user.
                throw new APIError('FORBIDDEN', {
                  message: 'banned',
                  code: 'BANNED_USER',
                });
              },
            },
          },
        },
      },
    );
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser, { errorCallbackURL: '/login' }),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/login?error=banned_user');
  });

  it('signs in as the winner when a concurrent first login created the user', async () => {
    const db = emptyDb();
    const auth = makeAuth(
      db,
      {
        // Runs between our lookup and our insert: another request finishes
        // its sign-up right there.
        mapProfileToUser: ({ action }) => {
          if (action === 'sign-up') {
            db.user.push({
              id: 'winner',
              name: 'w',
              emailVerified: false,
              steamId: STEAM_A,
              createdAt: new Date(),
              updatedAt: new Date(),
            });
            db.account.push({
              id: 'acc',
              userId: 'winner',
              providerId: 'steam',
              accountId: STEAM_A,
              createdAt: new Date(),
              updatedAt: new Date(),
            });
          }
          return {};
        },
      },
      {
        databaseHooks: {
          user: {
            create: {
              // Stands in for the unique index rejecting our insert.
              before: async () => {
                throw new Error(
                  'duplicate key value violates unique constraint',
                );
              },
            },
          },
        },
      },
    );
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/dashboard');
    expect((await sessionUser(auth, browser))?.id).toBe('winner');
    expect(db.user).toHaveLength(1);
  });

  it('returns the URL without redirecting when disableRedirect is set', async () => {
    const auth = makeAuth(emptyDb());
    const res = await new Browser().request(auth, '/api/auth/sign-in/steam', {
      method: 'POST',
      body: JSON.stringify({ disableRedirect: true }),
    });
    const json = (await res.json()) as { url: string; redirect: boolean };
    expect(json.redirect).toBe(false);
    expect(json.url.startsWith(STEAM_OPENID_ENDPOINT)).toBe(true);
  });
});

describe('rejections', () => {
  it('rejects when Steam does not confirm the signature', async () => {
    steamSaysValid = false;
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser, { errorCallbackURL: '/login' }),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/login?error=invalid_assertion');
    expect(db.user).toHaveLength(0);
  });

  it('rejects a callback in a browser that did not start the login', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const url = await startSignIn(auth, new Browser());
    // The victim opens the attacker's completed callback URL.
    const victim = new Browser();
    const res = await completeLogin(auth, victim, url, STEAM_A);
    expect(res.headers.get('location')).toContain('error=invalid_state');
    expect(db.user).toHaveLength(0);
  });

  it('rejects a replay even from a client that keeps the old state cookie', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser(BASE, true);
    const callback = steamResponse(await startSignIn(auth, browser), STEAM_A);
    expect(
      (await browser.request(auth, callback)).headers.get('location'),
    ).toBe('/dashboard');
    const replay = await browser.request(auth, callback);
    expect(replay.headers.get('location')).toContain('error=invalid_state');
    expect(db.session).toHaveLength(1);
  });

  it('rejects an expired state', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser();
    const url = await startSignIn(auth, browser);
    db.verification[0]!.expiresAt = new Date(Date.now() - 1000);
    const res = await completeLogin(auth, browser, url, STEAM_A);
    expect(res.headers.get('location')).toContain('error=invalid_state');
  });

  it('rejects a tampered state cookie', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser();
    const url = await startSignIn(auth, browser);
    const name = [...browser.cookies.keys()].find((k) =>
      k.endsWith('steam_state'),
    )!;
    browser.cookies.set(name, `x${browser.cookies.get(name)}`);
    const res = await completeLogin(auth, browser, url, STEAM_A);
    expect(res.headers.get('location')).toContain('error=invalid_state');
    expect(db.user).toHaveLength(0);
  });

  it('rejects an assertion meant for another site', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser();
    const callback = new URL(
      steamResponse(await startSignIn(auth, browser), STEAM_A),
    );
    const state = callback.searchParams.get('state');
    callback.searchParams.set(
      'openid.return_to',
      `https://evil.example/steam/callback?state=${state}`,
    );
    const res = await browser.request(auth, callback.toString());
    expect(res.headers.get('location')).toContain('error=invalid_return_to');
    expect(db.user).toHaveLength(0);
  });

  it('rejects repeated openid params with a redirect and never asks Steam', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = new Browser();
    const callback = new URL(
      steamResponse(
        await startSignIn(auth, browser, { errorCallbackURL: '/login' }),
        STEAM_A,
      ),
    );
    const victim = `https://steamcommunity.com/openid/id/${STEAM_B}`;
    const params = new URLSearchParams();
    params.append('openid.claimed_id', victim);
    params.append('openid.identity', victim);
    for (const [k, v] of callback.searchParams) params.append(k, v);
    callback.search = params.toString();

    const res = await browser.request(auth, callback.toString());
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/login?error=invalid_assertion');
    expect(verifications).toHaveLength(0);
    expect(db.user).toHaveLength(0);
  });

  it('reports a cancelled login', async () => {
    const auth = makeAuth(emptyDb());
    const browser = new Browser();
    const callback = new URL(
      steamResponse(
        await startSignIn(auth, browser, { errorCallbackURL: '/login' }),
        STEAM_A,
      ),
    );
    callback.searchParams.set('openid.mode', 'cancel');
    const res = await browser.request(auth, callback.toString());
    expect(res.headers.get('location')).toBe('/login?error=cancelled');
  });

  it('keeps a fragment in errorCallbackURL after the error code', async () => {
    const auth = makeAuth(emptyDb());
    const browser = new Browser();
    const callback = new URL(
      steamResponse(
        await startSignIn(auth, browser, {
          errorCallbackURL: `${BASE}/login?x=1#top`,
        }),
        STEAM_A,
      ),
    );
    callback.searchParams.set('openid.mode', 'cancel');
    const res = await browser.request(auth, callback.toString());
    expect(res.headers.get('location')).toBe(
      `${BASE}/login?x=1&error=cancelled#top`,
    );
  });

  it('rejects untrusted callback URLs up front', async () => {
    const auth = makeAuth(emptyDb());
    const res = await new Browser().request(auth, '/api/auth/sign-in/steam', {
      method: 'POST',
      body: JSON.stringify({ callbackURL: 'https://evil.example/' }),
    });
    expect(res.status).toBe(403);
  });
});

describe('configurations', () => {
  it('works with a custom basePath', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, {}, { basePath: '/auth' });
    const browser = new Browser();
    const url = await startSignIn(auth, browser, {}, '/auth/sign-in/steam');
    expect(
      new URL(new URL(url).searchParams.get('openid.return_to')!).pathname,
    ).toBe('/auth/steam/callback');
    const res = await completeLogin(auth, browser, url, STEAM_A);
    expect(res.headers.get('location')).toBe('/dashboard');
    expect(db.user).toHaveLength(1);
  });

  it('works with https and secure cookie prefixes', async () => {
    const db = emptyDb();
    const base = 'https://app.example';
    const auth = makeAuth(db, {}, { baseURL: base });
    const browser = new Browser(base);
    const url = await startSignIn(auth, browser);
    expect([...browser.cookies.keys()]).toContain(
      '__Host-better-auth.steam_state',
    );
    const res = await completeLogin(auth, browser, url, STEAM_A);
    expect(res.headers.get('location')).toBe('/dashboard');
  });

  it('works with a baseURL that is not normalised', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, {}, { baseURL: 'http://LOCALHOST:3000/' });
    const browser = new Browser();
    const res = await completeLogin(
      auth,
      browser,
      await startSignIn(auth, browser),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/dashboard');
  });

  it('sends the browser and verification through openIdEndpoint', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, { openIdEndpoint: PROXY });
    const browser = new Browser();
    const url = await startSignIn(auth, browser);
    expect(url.startsWith(PROXY)).toBe(true);
    // Steam still reports its own op_endpoint through the proxy.
    const res = await completeLogin(auth, browser, url, STEAM_A);
    expect(res.headers.get('location')).toBe('/dashboard');
    expect(verifications[0]!.url).toBe(PROXY);
  });
});

describe('linking Steam to a signed-in user', () => {
  it('links Steam to the current user', async () => {
    const db = emptyDb();
    const onSuccess = vi.fn();
    const auth = makeAuth(db, { onSuccess });
    const browser = await signUpWithEmail(auth, 'a@example.com');
    const userId = db.user[0]!.id;

    const res = await completeLogin(
      auth,
      browser,
      await startLink(auth, browser),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/settings');
    expect(db.user).toHaveLength(1);
    expect(db.user[0]).toMatchObject({
      steamId: STEAM_A,
      name: 'a@example.com',
    });
    expect(db.account.find((a) => a.providerId === 'steam')).toMatchObject({
      userId,
      accountId: STEAM_A,
    });
    expect(onSuccess).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'link' }),
    );
  });

  it('refreshes the cookie cache so the session shows steamId at once', async () => {
    const db = emptyDb();
    const auth = makeAuth(
      db,
      {},
      { session: { cookieCache: { enabled: true, maxAge: 300 } } },
    );
    const browser = await signUpWithEmail(auth, 'a@example.com');
    await completeLogin(auth, browser, await startLink(auth, browser), STEAM_A);
    const cached = await auth.api.getSession({
      headers: new Headers({ cookie: browser.header }),
    });
    expect((cached?.user as Row).steamId).toBe(STEAM_A);
  });

  it('requires a session to start linking', async () => {
    const auth = makeAuth(emptyDb());
    const res = await new Browser().request(auth, '/api/auth/link-steam', {
      method: 'POST',
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(401);
  });

  // An app hook that reads the session is a documented pattern. It fills
  // ctx.context.session from the cookie cache before our code runs.
  const cachedSessionApp = {
    session: { cookieCache: { enabled: true, maxAge: 300 } },
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        await getSessionFromCtx(ctx);
      }),
    },
  } satisfies Partial<BetterAuthOptions>;

  it('rejects linking with a session revoked behind the cookie cache', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, {}, cachedSessionApp);
    const browser = await signUpWithEmail(auth, 'a@example.com');
    const url = await startLink(auth, browser);
    db.session.length = 0; // "sign out everywhere"

    // A query param must not be able to switch the cookie cache back on.
    const callback = new URL(steamResponse(url, STEAM_A));
    callback.searchParams.set('disableCookieCache', '');
    const res = await browser.request(auth, callback.toString());
    expect(res.headers.get('location')).toBe(
      '/settings?error=session_mismatch',
    );
    expect(db.account.some((a) => a.providerId === 'steam')).toBe(false);
  });

  it('refuses to start linking with a revoked session', async () => {
    const db = emptyDb();
    const auth = makeAuth(db, {}, cachedSessionApp);
    const browser = await signUpWithEmail(auth, 'a@example.com');
    db.session.length = 0;
    const res = await browser.request(auth, '/api/auth/link-steam', {
      method: 'POST',
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(401);
  });

  it('refuses a second Steam account on the same user', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = await signUpWithEmail(auth, 'a@example.com');
    await completeLogin(auth, browser, await startLink(auth, browser), STEAM_A);
    const res = await completeLogin(
      auth,
      browser,
      await startLink(auth, browser),
      STEAM_B,
    );
    expect(res.headers.get('location')).toBe(
      '/settings?error=steam_already_linked',
    );
    expect(db.user[0]!.steamId).toBe(STEAM_A);
    expect(db.account.filter((a) => a.providerId === 'steam')).toHaveLength(1);
  });

  it('refuses a Steam account that belongs to someone else', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const steamUser = new Browser();
    await completeLogin(
      auth,
      steamUser,
      await startSignIn(auth, steamUser),
      STEAM_A,
    );
    const other = await signUpWithEmail(auth, 'b@example.com');
    const res = await completeLogin(
      auth,
      other,
      await startLink(auth, other),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe(
      '/settings?error=account_already_linked_to_different_user',
    );
  });

  it('refuses a Steam ID a legacy user already holds without an account row', async () => {
    const db = emptyDb();
    legacyUser(db, STEAM_A);
    const auth = makeAuth(db);
    const other = await signUpWithEmail(auth, 'c@example.com');
    const res = await completeLogin(
      auth,
      other,
      await startLink(auth, other),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe(
      '/settings?error=account_already_linked_to_different_user',
    );
    expect(db.account.some((a) => a.providerId === 'steam')).toBe(false);
  });

  it('refuses to link if the session changed mid-flow', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const alice = await signUpWithEmail(auth, 'alice@example.com');
    const url = await startLink(auth, alice);

    const bob = await signUpWithEmail(auth, 'bob@example.com');
    // Alice's state cookie, Bob's session.
    const stateName = [...alice.cookies.keys()].find((k) =>
      k.endsWith('steam_state'),
    )!;
    bob.cookies.set(stateName, alice.cookies.get(stateName)!);

    const res = await completeLogin(auth, bob, url, STEAM_B);
    expect(res.headers.get('location')).toBe(
      '/settings?error=session_mismatch',
    );
    expect(db.account.some((a) => a.providerId === 'steam')).toBe(false);
  });

  it('unlinking Steam clears steamId and Steam no longer signs into that user', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = await signUpWithEmail(auth, 'a@example.com');
    const userId = db.user[0]!.id;
    await completeLogin(auth, browser, await startLink(auth, browser), STEAM_A);

    expect((await unlinkSteam(auth, browser, db)).status).toBe(200);
    expect(db.user[0]!.steamId).toBeNull();
    expect((await sessionUser(auth, browser))?.steamId).toBeNull();

    const later = new Browser();
    await completeLogin(auth, later, await startSignIn(auth, later), STEAM_A);
    const signedIn = await sessionUser(auth, later);
    expect(signedIn?.id).toBeDefined();
    expect(signedIn?.id).not.toBe(userId);
  });

  it('unlinking another provider leaves a steamId without a Steam row alone', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = await signUpWithEmail(auth, 'a@example.com');
    const userId = db.user[0]!.id;
    // A steamId from before this plugin, plus some other OAuth account.
    db.user[0]!.steamId = STEAM_A;
    db.account.push({
      id: 'gh-row',
      userId,
      providerId: 'github',
      accountId: 'gh-1',
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    expect((await unlinkProvider(auth, browser, db, 'github')).status).toBe(
      200,
    );
    expect(db.account.some((a) => a.providerId === 'github')).toBe(false);
    expect(db.user[0]!.steamId).toBe(STEAM_A);
  });

  it('gives steamId back when the account row cannot be written', async () => {
    const db = emptyDb();
    const auth = makeAuth(
      db,
      {},
      {
        databaseHooks: {
          account: {
            create: {
              before: async (account) => {
                if (account.providerId === 'steam') throw new Error('db down');
              },
            },
          },
        },
      },
    );
    const browser = await signUpWithEmail(auth, 'a@example.com');
    const res = await completeLogin(
      auth,
      browser,
      await startLink(auth, browser),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/settings?error=internal_error');
    expect(db.user[0]!.steamId ?? null).toBeNull();
    expect(db.account.some((a) => a.providerId === 'steam')).toBe(false);

    // And the same user can link once the database is healthy again.
    expect((await sessionUser(auth, browser))?.steamId ?? null).toBeNull();
  });
  it('never leaves steamId without its Steam row, whatever the unlink body says', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = await signUpWithEmail(auth, 'a@example.com');
    await completeLogin(auth, browser, await startLink(auth, browser), STEAM_A);
    const row = db.account.find((a) => a.providerId === 'steam')!;

    // 1.7 deletes by row id and ignores providerId; 1.6 matches on both.
    await browser.request(auth, '/api/auth/unlink-account', {
      method: 'POST',
      body: JSON.stringify({ accountId: row.id, providerId: 'credential' }),
    });

    const stillLinked = db.account.some(
      (a) => a.providerId === 'steam' && a.accountId === STEAM_A,
    );
    expect(db.user[0]!.steamId ?? null).toBe(stillLinked ? STEAM_A : null);
  });

  it('lets a verified link replace a steamId that has no Steam row', async () => {
    const db = emptyDb();
    const auth = makeAuth(db);
    const browser = await signUpWithEmail(auth, 'a@example.com');
    db.user[0]!.steamId = STEAM_A;

    const res = await completeLogin(
      auth,
      browser,
      await startLink(auth, browser),
      STEAM_B,
    );
    expect(res.headers.get('location')).toBe('/settings');
    expect(db.user[0]!.steamId).toBe(STEAM_B);
    expect(
      db.account
        .filter((a) => a.providerId === 'steam')
        .map((a) => a.accountId),
    ).toEqual([STEAM_B]);
  });
});

describe('state cookie', () => {
  it('is host-only with the __Host- prefix on https, even across subdomains', async () => {
    const db = emptyDb();
    const base = 'https://app.example.com';
    const auth = betterAuth({
      baseURL: base,
      secret: 'test-secret-that-is-long-enough-1234567890',
      database: memoryAdapter(db),
      advanced: {
        disableOriginCheck: false,
        crossSubDomainCookies: { enabled: true, domain: 'example.com' },
      },
      plugins: [steam({ apiKey: 'key', fetch: steamFetch })],
    }) as unknown as Auth;
    const browser = new Browser(base);
    const res = await browser.request(auth, '/api/auth/sign-in/steam', {
      method: 'POST',
      body: JSON.stringify({ callbackURL: '/dashboard' }),
    });
    expect(res.status).toBe(200);
    const header = res.headers
      .getSetCookie()
      .find((h) => h.includes('steam_state'))!;
    expect(header).toMatch(/^__Host-better-auth\.steam_state=/);
    expect(header).toMatch(/;\s*Path=\/(;|$)/i);
    expect(header).toMatch(/;\s*Secure/i);
    expect(header).not.toMatch(/domain=/i);

    const { url } = (await res.json()) as { url: string };
    const done = await completeLogin(auth, browser, url, STEAM_A);
    expect(done.headers.get('location')).toBe('/dashboard');
    expect(db.user[0]!.steamId).toBe(STEAM_A);
  });
});
