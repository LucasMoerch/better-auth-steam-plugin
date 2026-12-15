// Runs the plugin against a real SQL database with Better Auth's own
// migrations, so the generated schema (nullable unique steamId) and the
// kysely adapter are covered, not just the in-memory adapter.
import { betterAuth, type BetterAuthOptions } from 'better-auth';
import { getMigrations } from 'better-auth/db/migration';
import { describe, expect, it } from 'vitest';
import { steam } from '../src/index';
import { OPENID_NS, STEAM_OPENID_ENDPOINT } from '../src/openid';

const BASE = 'http://localhost:3000';
const STEAM_A = '76561198000000001';
const STEAM_B = '76561198000000002';

const sqlite = await import('node:sqlite').catch(() => null);

type Row = Record<string, unknown>;
type Db = InstanceType<NonNullable<typeof sqlite>['DatabaseSync']>;

const steamFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : input.toString());
  if (url.toString() === STEAM_OPENID_ENDPOINT && init?.method === 'POST') {
    return new Response(`ns:${OPENID_NS}\nis_valid:true\n`);
  }
  throw new Error(`unexpected fetch ${url}`);
}) as typeof fetch;

async function setup(extra: Partial<BetterAuthOptions> = {}) {
  const db = new sqlite!.DatabaseSync(':memory:');
  const options = {
    baseURL: BASE,
    secret: 'test-secret-that-is-long-enough-1234567890',
    database: db,
    emailAndPassword: { enabled: true },
    ...extra,
    advanced: { disableOriginCheck: false },
    plugins: [steam({ fetch: steamFetch })],
  } satisfies BetterAuthOptions;
  const { runMigrations } = await getMigrations(options);
  await runMigrations();
  // Better Auth always creates email as NOT NULL; relax it the way the
  // README tells apps to, so a Steam-only sign-up can be stored.
  relaxEmail(db);
  return { db, auth: betterAuth(options) };
}

/** SQLite cannot drop NOT NULL in place, so rebuild the user table. */
function relaxEmail(db: Db) {
  const { sql } = db
    .prepare(`select sql from sqlite_master where name = 'user'`)
    .get() as { sql: string };
  const relaxed = sql
    .replace(/"email" text not null/i, '"email" text')
    .replace(/^create table "user"/i, 'create table "user_new"');
  db.exec('pragma foreign_keys = off');
  db.exec(relaxed);
  db.exec('insert into "user_new" select * from "user"');
  db.exec('drop table "user"');
  db.exec('alter table "user_new" rename to "user"');
  db.exec('pragma foreign_keys = on');
}

type Auth = Awaited<ReturnType<typeof setup>>['auth'];

class Browser {
  cookies = new Map<string, string>();

  async request(auth: Auth, path: string, init: RequestInit = {}) {
    const headers = new Headers(init.headers);
    if (this.cookies.size) {
      headers.set(
        'cookie',
        [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
      );
    }
    if (init.method === 'POST') {
      headers.set('origin', BASE);
      headers.set('content-type', 'application/json');
    }
    const res = await auth.handler(
      new Request(path.startsWith('http') ? path : `${BASE}${path}`, {
        ...init,
        headers,
      }),
    );
    for (const header of res.headers.getSetCookie()) {
      const [pair] = header.split(';');
      const [name, ...rest] = pair!.split('=');
      const value = rest.join('=');
      if (value === '' || /max-age=0/i.test(header)) {
        this.cookies.delete(name!.trim());
      } else {
        this.cookies.set(name!.trim(), value);
      }
    }
    return res;
  }

  async start(auth: Auth, path: string) {
    const res = await this.request(auth, path, {
      method: 'POST',
      body: JSON.stringify({
        callbackURL: '/done',
        errorCallbackURL: '/failed',
      }),
    });
    expect(res.status).toBe(200);
    return ((await res.json()) as { url: string }).url;
  }

  async finish(auth: Auth, loginUrl: string, steamId: string) {
    const returnTo = new URL(loginUrl).searchParams.get('openid.return_to')!;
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
    return this.request(auth, url.toString());
  }
}

const rows = (db: Db, query: string, ...args: (string | number)[]) =>
  db.prepare(query).all(...args) as Row[];

describe.skipIf(!sqlite)('with a real SQLite database', () => {
  it('signs up, signs in again, links, refuses duplicates and unlinks', async () => {
    const { db, auth } = await setup();

    // Sign-up with no email.
    const steamUser = new Browser();
    let res = await steamUser.finish(
      auth,
      await steamUser.start(auth, '/api/auth/sign-in/steam'),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/done');
    const [created] = rows(db, `select * from "user"`);
    expect(created).toMatchObject({ steamId: STEAM_A, email: null });

    // Second sign-in finds the same user.
    const again = new Browser();
    res = await again.finish(
      auth,
      await again.start(auth, '/api/auth/sign-in/steam'),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe('/done');
    expect(rows(db, `select id from "user"`)).toHaveLength(1);

    // An email user links Steam B, then cannot take Steam A.
    const alice = new Browser();
    res = await alice.request(auth, '/api/auth/sign-up/email', {
      method: 'POST',
      body: JSON.stringify({
        email: 'alice@example.com',
        password: 'password1234',
        name: 'Alice',
      }),
    });
    expect(res.status).toBe(200);
    res = await alice.finish(
      auth,
      await alice.start(auth, '/api/auth/link-steam'),
      STEAM_B,
    );
    expect(res.headers.get('location')).toBe('/done');
    const [aliceRow] = rows(
      db,
      `select * from "user" where email = ?`,
      'alice@example.com',
    );
    expect(aliceRow!.steamId).toBe(STEAM_B);

    const thief = new Browser();
    await thief.request(auth, '/api/auth/sign-up/email', {
      method: 'POST',
      body: JSON.stringify({
        email: 'eve@example.com',
        password: 'password1234',
        name: 'Eve',
      }),
    });
    res = await thief.finish(
      auth,
      await thief.start(auth, '/api/auth/link-steam'),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe(
      '/failed?error=account_already_linked_to_different_user',
    );

    // The unique index is real, not just a check in the plugin.
    expect(() =>
      db
        .prepare(`update "user" set "steamId" = ? where email = ?`)
        .run(STEAM_A, 'eve@example.com'),
    ).toThrow(/unique/i);

    // Unlink with whichever body this Better Auth version takes.
    const [steamRow] = rows(
      db,
      `select id from account where "userId" = ? and "providerId" = 'steam'`,
      aliceRow!.id as string,
    );
    res = await alice.request(auth, '/api/auth/unlink-account', {
      method: 'POST',
      body: JSON.stringify({ accountId: steamRow!.id }),
    });
    if (res.status === 400) {
      res = await alice.request(auth, '/api/auth/unlink-account', {
        method: 'POST',
        body: JSON.stringify({ providerId: 'steam' }),
      });
    }
    expect(res.status).toBe(200);
    const [afterUnlink] = rows(
      db,
      `select "steamId" from "user" where id = ?`,
      aliceRow!.id as string,
    );
    expect(afterUnlink!.steamId).toBeNull();
  });

  it('removes the user again when the account row fails on sign-up', async () => {
    // The kysely adapter runs without transactions unless told otherwise,
    // so the user row is already written when the account insert throws.
    const { db, auth } = await setup({
      databaseHooks: {
        account: {
          create: {
            before: async (account) => {
              if (account.providerId === 'steam') throw new Error('db down');
            },
          },
        },
      },
    });
    const browser = new Browser();
    const res = await browser.finish(
      auth,
      await browser.start(auth, '/api/auth/sign-in/steam'),
      STEAM_A,
    );
    expect(res.headers.get('location')).toBe(
      '/failed?error=unable_to_create_user',
    );
    expect(rows(db, `select id from "user"`)).toHaveLength(0);
    expect(rows(db, `select id from account`)).toHaveLength(0);
  });
});
