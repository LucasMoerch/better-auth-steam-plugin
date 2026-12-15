import type {
  BetterAuthPlugin,
  GenericEndpointContext,
  User,
} from 'better-auth';
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
  getSessionFromCtx,
  isAPIError,
} from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import * as z from 'zod';
import {
  buildLoginUrl,
  checkAssertion,
  createState,
  STEAM_OPENID_ENDPOINT,
  verifyWithSteam,
} from './openid';
import { fetchSteamProfile, type SteamProfile } from './profile';

export type { SteamProfile } from './profile';
export { STEAM_OPENID_ENDPOINT } from './openid';

export const STEAM_PROVIDER_ID = 'steam';

export type SteamAction = 'sign-up' | 'sign-in' | 'link';

export type SteamProfileContext = {
  steamId: string;
  /** null when no apiKey is configured or Steam's Web API failed. */
  profile: SteamProfile | null;
  action: SteamAction;
};

export type SteamOptions = {
  /**
   * Steam Web API key (https://steamcommunity.com/dev/apikey). Without it the
   * plugin still signs users in, but only knows their SteamID64.
   */
  apiKey?: string;
  /**
   * Which user fields to write. Called on sign-up, on every sign-in and on
   * link. The default sets name and image from the Steam profile on sign-up
   * only. `steamId` is always set.
   *
   * Steam never shares an email address, see the README.
   */
  mapProfileToUser?: (
    ctx: SteamProfileContext,
  ) => Record<string, unknown> | Promise<Record<string, unknown>>;
  /** Refuse to create new users; only existing Steam accounts can sign in. */
  disableSignUp?: boolean;
  /**
   * Let a user row that already has `steamId` but no Steam account row sign
   * in, creating the account row on the fly. Only for migrating from a
   * hand-rolled Steam login; leave it off otherwise.
   */
  migrateLegacySteamIds?: boolean;
  /** Runs after a successful sign-in, sign-up or link. Errors are logged, not thrown. */
  onSuccess?: (
    ctx: SteamProfileContext & { user: User & Record<string, unknown> },
  ) => void | Promise<void>;
  /**
   * Where to send the browser and verify assertions, e.g. a local mock.
   * Assertions must still report Steam's own URL as op_endpoint.
   */
  openIdEndpoint?: string;
  /** Override fetch, mainly for tests. */
  fetch?: typeof fetch;
};

const STATE_TTL_SECONDS = 600;
const STATE_COOKIE = 'steam_state';
const UNLINK_FLAG = 'steamUnlink';

type UnlinkFlag = { userId: string; steamIds: string[] };

/** Kept server-side in the verification table, keyed by the state. */
type StateData = {
  cb?: string;
  ecb?: string;
  ncb?: string;
  /** user id when linking */
  link?: string;
};

const stateIdentifier = (state: string) => `steam-openid:${state}`;

function parseStateData(value: string): StateData | null {
  try {
    const data = JSON.parse(value);
    return data && typeof data === 'object' ? data : null;
  } catch {
    return null;
  }
}

/** Adds ?error=code to an absolute or relative URL, keeping any fragment last. */
function withError(url: string, code: string): string {
  const absolute = /^[a-z][a-z0-9+.-]*:/i.test(url);
  const parsed = new URL(url, 'http://relative.invalid');
  parsed.searchParams.set('error', code);
  return absolute
    ? parsed.toString()
    : `${parsed.pathname}${parsed.search}${parsed.hash}`;
}

function isRedirect(err: unknown): boolean {
  return isAPIError(err) && err.statusCode >= 300 && err.statusCode < 400;
}

function defaultMapProfileToUser({
  steamId,
  profile,
  action,
}: SteamProfileContext): Record<string, unknown> {
  if (action !== 'sign-up') return {};
  return {
    name: profile?.personaname ?? steamId,
    image: profile?.avatarfull,
  };
}

function stripReserved(fields: Record<string, unknown>) {
  const { id: _id, steamId: _steamId, ...rest } = fields;
  return rest;
}

function callbackUrl(baseURL: string): string {
  return new URL(`${baseURL.replace(/\/+$/, '')}/steam/callback`).toString();
}

const startBody = z.object({
  /** Where to go after success. Relative or a trusted origin. Default "/". */
  callbackURL: z.string().optional(),
  /** Where to go on failure, with ?error=<code>. */
  errorCallbackURL: z.string().optional(),
  /** Where to go after a sign-up instead of callbackURL. */
  newUserCallbackURL: z.string().optional(),
  /** Return the Steam URL without the client redirecting to it. */
  disableRedirect: z.boolean().optional(),
});

export const steam = (options: SteamOptions = {}) => {
  const endpoint = options.openIdEndpoint ?? STEAM_OPENID_ENDPOINT;
  const fetchFn = options.fetch ?? fetch;
  const mapProfileToUser = options.mapProfileToUser ?? defaultMapProfileToUser;

  return {
    id: 'steam',

    schema: {
      user: {
        fields: {
          steamId: {
            type: 'string',
            required: false,
            unique: true,
            input: false,
          },
        },
      },
    },

    hooks: {
      before: [
        {
          // Better Auth's own /unlink-account only removes the account row.
          // Note which Steam rows the user has now, so the after hook can
          // tell whether this request removed the one behind their steamId.
          // The request body is no help: 1.6 and 1.7 take different fields,
          // and 1.7 ignores a providerId sent alongside the row id.
          matcher: (ctx) => ctx.path === '/unlink-account',
          handler: createAuthMiddleware(async (ctx) => {
            const session = await getSessionFromCtx(
              { ...ctx, query: {} } as typeof ctx,
              { disableCookieCache: true },
            );
            if (!session) return;
            const accounts = await ctx.context.internalAdapter.findAccounts(
              session.user.id,
            );
            const steamIds = accounts
              .filter((a) => a.providerId === STEAM_PROVIDER_ID)
              .map((a) => a.accountId);
            if (!steamIds.length) return;
            const flag: UnlinkFlag = { userId: session.user.id, steamIds };
            return { context: { [UNLINK_FLAG]: flag } };
          }),
        },
      ],
      after: [
        {
          matcher: (ctx) => ctx.path === '/unlink-account',
          handler: createAuthMiddleware(async (ctx) => {
            const flag = (ctx as unknown as Record<string, unknown>)[
              UNLINK_FLAG
            ] as UnlinkFlag | undefined;
            if (!flag) return;
            const returned = ctx.context.returned;
            if (returned instanceof Error || isAPIError(returned)) return;

            const adapter = ctx.context.internalAdapter;
            const user = await adapter.findUserById(flag.userId);
            const current = (user as { steamId?: unknown } | null)?.steamId;
            if (current == null) return;
            const steamId = String(current);
            // Only act if the row backing steamId existed before and is gone
            // now; anything else means another provider was unlinked.
            if (!flag.steamIds.includes(steamId)) return;
            const remaining = await adapter.findAccounts(flag.userId);
            if (
              remaining.some(
                (a) =>
                  a.providerId === STEAM_PROVIDER_ID && a.accountId === steamId,
              )
            ) {
              return;
            }
            let updated: User | null;
            try {
              updated = await adapter.updateUser(flag.userId, {
                steamId: null,
              });
            } catch (err) {
              // The row is already gone. The link flow treats a steamId
              // without a row as replaceable, so the user is not stuck.
              ctx.context.logger.error(
                'Unable to clear steamId after unlinking Steam',
                err,
              );
              return;
            }
            const session = await getSessionFromCtx(
              { ...ctx, query: {} } as typeof ctx,
              { disableCookieCache: true },
            );
            if (updated && session?.user.id === flag.userId) {
              await setSessionCookie(ctx, {
                session: session.session,
                user: updated,
              });
            }
          }),
        },
      ],
    },

    endpoints: {
      /**
       * POST /sign-in/steam
       * Client: authClient.signIn.steam({ callbackURL })
       */
      signInSteam: createAuthEndpoint(
        '/sign-in/steam',
        { method: 'POST', body: startBody },
        async (ctx) => {
          const url = await startLogin(ctx, endpoint, ctx.body);
          return ctx.json({ url, redirect: !ctx.body.disableRedirect });
        },
      ),

      /**
       * POST /link-steam (requires a session that is still valid in the DB)
       * Client: authClient.linkSteam({ callbackURL })
       */
      linkSteam: createAuthEndpoint(
        '/link-steam',
        {
          method: 'POST',
          body: startBody.omit({ newUserCallbackURL: true }),
        },
        async (ctx) => {
          const current = await sessionFromDatabase(ctx);
          if (!current) {
            throw new APIError('UNAUTHORIZED', { message: 'Unauthorized' });
          }
          const url = await startLogin(ctx, endpoint, {
            ...ctx.body,
            link: current.user.id,
          });
          return ctx.json({ url, redirect: !ctx.body.disableRedirect });
        },
      ),

      /** GET /steam/callback, where Steam sends the browser back. */
      steamCallback: createAuthEndpoint(
        '/steam/callback',
        {
          method: 'GET',
          // Accept repeated keys so checkAssertion can reject them with a
          // redirect instead of the request failing validation as JSON.
          query: z
            .record(z.string(), z.union([z.string(), z.array(z.string())]))
            .optional(),
          metadata: { isAction: false },
        },
        async (ctx) => {
          const adapter = ctx.context.internalAdapter;
          const stateCookie = stateCookieFor(ctx);
          const cookieState =
            (await ctx.getSignedCookie(stateCookie.name, ctx.context.secret)) ||
            undefined;
          ctx.setCookie(stateCookie.name, '', {
            ...stateCookie.attributes,
            maxAge: 0,
          });

          // Consume the server-side state now, so it works exactly once even
          // if a client ignores the cookie deletion above.
          let state: StateData | null = null;
          if (cookieState) {
            const record = await consumeVerification(
              ctx,
              stateIdentifier(cookieState),
            );
            if (record && new Date(record.expiresAt) > new Date()) {
              state = parseStateData(record.value);
            }
          }

          const defaultErrorURL =
            ctx.context.options.onAPIError?.errorURL ??
            `${ctx.context.baseURL}/error`;
          const fail = (code: string): never => {
            throw ctx.redirect(
              withError(state?.ecb ?? state?.cb ?? defaultErrorURL, code),
            );
          };

          const params = requestParams(ctx);
          const check = checkAssertion(
            params,
            { endpoint, callbackUrl: callbackUrl(ctx.context.baseURL) },
            state ? cookieState : undefined,
          );
          if (!check.ok) {
            if (check.error !== 'cancelled') {
              ctx.context.logger.warn(
                `Rejected Steam OpenID response: ${check.error}`,
              );
            }
            return fail(check.error);
          }
          if (!state) return fail('invalid_state');

          let valid = false;
          try {
            valid = await verifyWithSteam(params, endpoint, fetchFn);
          } catch (err) {
            ctx.context.logger.error('Steam OpenID verification failed', err);
          }
          if (!valid) return fail('invalid_assertion');

          const steamId = check.steamId;

          try {
            const profile = options.apiKey
              ? await fetchSteamProfile(options.apiKey, steamId, fetchFn)
              : null;
            const account = await findSteamAccount(ctx, steamId);
            const findUserBySteamId = (id: string) =>
              ctx.context.adapter.findOne<User>({
                model: 'user',
                where: [{ field: 'steamId', value: id }],
              });
            const runOnSuccess = async (user: User, action: SteamAction) => {
              if (!options.onSuccess) return;
              try {
                await options.onSuccess({ steamId, profile, action, user });
              } catch (err) {
                ctx.context.logger.error('Steam onSuccess hook failed', err);
              }
            };

            // --- Linking to the signed-in user ---
            if (state.link) {
              // Straight from the database: not the cookie cache, and not
              // ctx.context.session, which an app's before hook may already
              // have filled from the cookie cache.
              const session = await sessionFromDatabase(ctx);
              if (!session || session.user.id !== state.link) {
                return fail('session_mismatch');
              }
              const userId = session.user.id;
              const ownSteam = (await adapter.findAccounts(userId)).filter(
                (a) => a.providerId === STEAM_PROVIDER_ID,
              );
              const currentSteamId = (session.user as { steamId?: unknown })
                .steamId;
              // A steamId with no Steam row behind it proves nothing (a
              // failed cleanup, or a value from before this plugin), so a
              // verified link may replace it. A real linked row may not be.
              if (ownSteam.some((a) => a.accountId !== steamId)) {
                return fail('steam_already_linked');
              }
              const owner = await findUserBySteamId(steamId);
              if (
                (account && account.userId !== userId) ||
                (owner && owner.id !== userId)
              ) {
                return fail('account_already_linked_to_different_user');
              }

              const mapped = await mapProfileToUser({
                steamId,
                profile,
                action: 'link',
              });
              // Claim steamId first: with a unique index the database decides
              // between two users linking the same Steam account at once.
              let user: User | null;
              try {
                user = await adapter.updateUser(userId, { steamId });
              } catch (err) {
                ctx.context.logger.error('Unable to link Steam account', err);
                return fail('account_already_linked_to_different_user');
              }
              if (!ownSteam.length) {
                try {
                  await adapter.linkAccount({
                    userId,
                    providerId: STEAM_PROVIDER_ID,
                    accountId: steamId,
                  });
                } catch (err) {
                  // Without the account row this user would hold a steamId
                  // that Steam login refuses, so give the claim back.
                  await adapter
                    .updateUser(userId, { steamId: currentSteamId ?? null })
                    .catch((revertErr: unknown) =>
                      ctx.context.logger.error(
                        'Unable to revert steamId after a failed link',
                        revertErr,
                      ),
                    );
                  throw err;
                }
              }
              const extra = stripReserved(mapped);
              if (Object.keys(extra).length > 0) {
                user = (await adapter.updateUser(userId, extra)) ?? user;
              }
              // Refresh the cookie cache so the session shows steamId now.
              await setSessionCookie(ctx, {
                session: session.session,
                user: user ?? session.user,
              });
              await runOnSuccess(user ?? session.user, 'link');
              throw ctx.redirect(state.cb ?? '/');
            }

            // --- Sign in or sign up ---
            let user: User | null = null;
            let action: SteamAction = 'sign-in';

            if (account) {
              user = await adapter.findUserById(account.userId);
              if (!user) return fail('user_not_found');
            } else {
              const legacy = await findUserBySteamId(steamId);
              if (legacy) {
                // Without an account row this Steam login was never linked
                // (or was unlinked), so do not hand out a session for it.
                if (!options.migrateLegacySteamIds) {
                  return fail('account_not_linked');
                }
                await adapter.linkAccount({
                  userId: legacy.id,
                  providerId: STEAM_PROVIDER_ID,
                  accountId: steamId,
                });
                user = legacy;
              }
            }

            if (!user) {
              if (options.disableSignUp) return fail('signup_disabled');
              const mapped = await mapProfileToUser({
                steamId,
                profile,
                action: 'sign-up',
              });
              // Pick the id up front so a half-finished sign-up (an adapter
              // without transactions, where the account insert fails after
              // the user insert) can be cleaned up without guessing which
              // row is ours. false means the database assigns ids.
              const newId = ctx.context.generateId({ model: 'user' });
              try {
                const created = await adapter.createOAuthUser(
                  {
                    name: steamId,
                    emailVerified: false,
                    ...stripReserved(mapped),
                    ...(typeof newId === 'string' ? { id: newId } : {}),
                    steamId,
                    // Steam has no email; the user table must allow that or
                    // mapProfileToUser must supply one (see README).
                  } as unknown as Parameters<typeof adapter.createOAuthUser>[0],
                  { providerId: STEAM_PROVIDER_ID, accountId: steamId },
                );
                user = created.user;
                action = 'sign-up';
              } catch (err) {
                // Lost a race with a concurrent first login? Then sign in.
                const winner = await findSteamAccount(ctx, steamId);
                user = winner
                  ? await adapter.findUserById(winner.userId)
                  : null;
                if (!user) {
                  if (typeof newId === 'string') {
                    await removeOrphan(ctx, newId);
                  }
                  if (isAPIError(err)) throw err;
                  ctx.context.logger.error('Unable to create Steam user', err);
                  return fail('unable_to_create_user');
                }
              }
            }

            if (action === 'sign-in') {
              const mapped = stripReserved(
                await mapProfileToUser({ steamId, profile, action }),
              );
              const current = (user as { steamId?: unknown }).steamId;
              if (
                Object.keys(mapped).length > 0 ||
                current == null ||
                String(current) !== steamId
              ) {
                user =
                  (await adapter.updateUser(user.id, { ...mapped, steamId })) ??
                  user;
              }
            }

            const session = await adapter.createSession(user.id);
            if (!session) return fail('unable_to_create_session');
            await setSessionCookie(ctx, { session, user });
            await runOnSuccess(user, action);

            throw ctx.redirect(
              (action === 'sign-up' ? state.ncb : undefined) ?? state.cb ?? '/',
            );
          } catch (err) {
            if (isRedirect(err)) throw err;
            // e.g. the admin plugin refusing a banned user, or a DB error.
            const code =
              isAPIError(err) && typeof err.body?.code === 'string'
                ? err.body.code.toLowerCase()
                : 'internal_error';
            if (code === 'internal_error') {
              ctx.context.logger.error('Steam callback failed', err);
            }
            return fail(code);
          }
        },
      ),
    },
  } satisfies BetterAuthPlugin;
};

/**
 * The current session, looked up by its token in the database (or secondary
 * storage), so a revoked session is never accepted from a cache.
 */
async function sessionFromDatabase(ctx: GenericEndpointContext) {
  const token = await ctx.getSignedCookie(
    ctx.context.authCookies.sessionToken.name,
    ctx.context.secret,
  );
  if (!token) return null;
  const found = await ctx.context.internalAdapter.findSession(token);
  if (!found || new Date(found.session.expiresAt) <= new Date()) return null;
  return found;
}

/** Deletes a user this request created if it never got its account row. */
async function removeOrphan(ctx: GenericEndpointContext, userId: string) {
  const adapter = ctx.context.internalAdapter;
  try {
    if (!(await adapter.findUserById(userId))) return;
    if ((await adapter.findAccounts(userId)).length > 0) return;
    await adapter.deleteUser(userId);
  } catch (err) {
    ctx.context.logger.error('Unable to remove half-created Steam user', err);
  }
}

function findSteamAccount(ctx: GenericEndpointContext, steamId: string) {
  return ctx.context.adapter.findOne<{ id: string; userId: string }>({
    model: 'account',
    where: [
      { field: 'accountId', value: steamId },
      { field: 'providerId', value: STEAM_PROVIDER_ID },
    ],
  });
}

type VerificationRecord = { value: string; expiresAt: Date | string };

/**
 * Reads and deletes a verification row. Better Auth 1.7 can do that
 * atomically; on 1.6 two concurrent requests could both read it first.
 */
async function consumeVerification(
  ctx: GenericEndpointContext,
  identifier: string,
): Promise<VerificationRecord | null> {
  const adapter = ctx.context
    .internalAdapter as typeof ctx.context.internalAdapter & {
    consumeVerificationValue?: (
      id: string,
    ) => Promise<VerificationRecord | null>;
  };
  if (typeof adapter.consumeVerificationValue === 'function') {
    return adapter.consumeVerificationValue(identifier);
  }
  const record = await adapter.findVerificationValue(identifier);
  if (record) await adapter.deleteVerificationByIdentifier(identifier);
  return record;
}

function requestParams(ctx: {
  request?: Request;
  query?: Record<string, string | string[]>;
}): URLSearchParams {
  if (ctx.request) return new URL(ctx.request.url).searchParams;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(ctx.query ?? {})) {
    for (const v of Array.isArray(value) ? value : [value]) {
      params.append(key, v);
    }
  }
  return params;
}

/**
 * The state cookie never needs to leave the host that serves the callback, so
 * on https it gets the __Host- prefix even when the app shares its session
 * cookie across subdomains. That stops a sibling subdomain from planting its
 * own state and logging the browser into someone else's Steam account.
 */
function stateCookieFor(ctx: {
  context: Pick<StartContext['context'], 'createAuthCookie'>;
}) {
  const base = ctx.context.createAuthCookie(STATE_COOKIE);
  const { domain: _domain, ...attributes } = base.attributes;
  const secure = attributes.secure === true;
  return {
    name: secure ? base.name.replace(/^(__Secure-)?/, '__Host-') : base.name,
    attributes: {
      ...attributes,
      path: '/',
      // Steam redirects back cross-site; Strict would drop this cookie.
      sameSite: 'lax' as const,
    },
  };
}

type StartContext = {
  context: {
    baseURL: string;
    secret: string;
    createAuthCookie: (
      name: string,
      attrs?: { maxAge?: number },
    ) => { name: string; attributes: Record<string, unknown> };
    internalAdapter: {
      createVerificationValue: (data: {
        identifier: string;
        value: string;
        expiresAt: Date;
      }) => Promise<unknown>;
    };
  };
  setSignedCookie: (
    name: string,
    value: string,
    secret: string,
    attrs?: Record<string, unknown>,
  ) => Promise<string>;
};

async function startLogin(
  ctx: StartContext,
  endpoint: string,
  opts: {
    callbackURL?: string;
    errorCallbackURL?: string;
    newUserCallbackURL?: string;
    link?: string;
  },
): Promise<string> {
  const state = createState();
  const data: StateData = {
    cb: opts.callbackURL,
    ecb: opts.errorCallbackURL,
    ncb: opts.newUserCallbackURL,
    link: opts.link,
  };
  await ctx.context.internalAdapter.createVerificationValue({
    identifier: stateIdentifier(state),
    value: JSON.stringify(data),
    expiresAt: new Date(Date.now() + STATE_TTL_SECONDS * 1000),
  });

  const cookie = stateCookieFor(ctx);
  await ctx.setSignedCookie(cookie.name, state, ctx.context.secret, {
    ...cookie.attributes,
    maxAge: STATE_TTL_SECONDS,
  });

  return buildLoginUrl(
    { endpoint, callbackUrl: callbackUrl(ctx.context.baseURL) },
    new URL(ctx.context.baseURL).origin,
    state,
  ).toString();
}
