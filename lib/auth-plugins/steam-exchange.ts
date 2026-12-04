import type { BetterAuthPlugin } from 'better-auth';
import { createAuthEndpoint, APIError } from 'better-auth/api';
import { z } from 'zod';
import { makeSignature } from 'better-auth/crypto';
import { safeCallbackUrl } from '../safe-callback-url';

type MaybeCookie = {
  name: string;
  value: string;
  options: Record<string, unknown>;
};

type CookieOptionsLike = Record<string, unknown>;

/**
 * Steam exchange plugin
 *
 * Purpose:
 * - Provide a **server-only** endpoint your Steam OpenID callback can call to create a
 *   Better Auth session and set cookies using Better Auth's own cookie helpers.
 *
 * Why:
 * - Avoid hand-signing `better-auth.session_token` cookies (brittle across environments).
 * - Ensure cookie naming/prefixing, secure attributes, and signing format match Better Auth.
 *
 * Security model:
 * - Your Steam callback generates a short-lived "exchange token" and stores it server-side
 *   (DB/redis/kv) and then calls this endpoint with that token.
 * - This endpoint verifies the exchange token, resolves it to a userId, consumes it (one-time),
 *   and then creates the Better Auth session.
 */
export type SteamExchangeOptions = {
  /**
   * Verify and consume an exchange token.
   * Must return null if the token is invalid or expired.
   * Must be one-time use (consume on success).
   */
  consumeExchangeToken: (token: string) => Promise<{ userId: string } | null>;

  /**
   * Optional extra validation (e.g., ensure user exists, enforce bans, etc.)
   */
  validateUserId?: (userId: string) => Promise<void> | void;
};

function sanitizeRedirectTarget(input: string | undefined): string {
  // Allow only safe relative redirects to prevent open-redirect attacks.
  return safeCallbackUrl(input, '/');
}

export const steamExchangePlugin = (
  opts: SteamExchangeOptions,
): BetterAuthPlugin => {
  return {
    id: 'steam-exchange',

    endpoints: {
      /**
       * GET /steam/exchange?token=...&callbackURL=/en/dashboard
       *
       * - Consumes one-time token
       * - Creates Better Auth session
       * - Sets Better Auth cookies
       * - Redirects to callbackURL (relative-only)
       */
      steamExchange: createAuthEndpoint(
        '/steam/exchange',
        {
          method: 'GET',
          query: z.object({
            token: z.string().min(1),
            callbackURL: z.string().optional(),
          }),
        },
        async (ctx) => {
          const token = ctx.query.token;

          // 1) Resolve and consume the one-time token
          const resolved = await opts.consumeExchangeToken(token);
          if (!resolved?.userId) {
            throw new APIError('UNAUTHORIZED', {
              message: 'Invalid or expired exchange token.',
            });
          }

          // 2) Optional extra validation hook
          if (opts.validateUserId) {
            await opts.validateUserId(resolved.userId);
          }

          // 3) Create a Better Auth session using internal adapter
          const session = await ctx.context.internalAdapter.createSession(
            resolved.userId,
          );

          // 4) Better Auth expects `session_token` cookies to be signed:
          //    `${token}.${base64(hmac_sha256(token, secret))}`
          const signature = await makeSignature(
            session.token,
            ctx.context.secret,
          );
          const signedToken = `${session.token}.${signature}`;

          // 5) Get the correct cookie name + attributes from Better Auth, then set the cookie.
          //    `createAuthCookie` is a getter for cookie config (name/attributes), not a signer.
          const rawCookie = ctx.context.createAuthCookie(
            'session_token',
          ) as unknown;

          const sessionCookie = rawCookie as Partial<MaybeCookie> & {
            options?: unknown;
            attributes?: unknown;
          };

          const options: CookieOptionsLike =
            (sessionCookie.options as CookieOptionsLike | undefined) ??
            (sessionCookie.attributes as CookieOptionsLike | undefined) ??
            {};

          const name = sessionCookie.name as string;

          ctx.setCookie(name, signedToken, options);

          // Clear any pre-existing cookieCache (`session_data` + chunked `.0`/`.1`
          // cookies) and `dont_remember` cookie so a prior account's session state
          // cannot shadow or alter the freshly minted Steam session.
          const { sessionData, dontRememberToken } = ctx.context.authCookies;
          ctx.setCookie(sessionData.name, '', {
            ...sessionData.attributes,
            maxAge: 0,
          });
          ctx.setCookie(dontRememberToken.name, '', {
            ...dontRememberToken.attributes,
            maxAge: 0,
          });

          const rawCookieHeader = ctx.headers?.get('cookie') ?? '';
          if (rawCookieHeader) {
            const chunkPrefix = `${sessionData.name}.`;
            for (const part of rawCookieHeader.split(';')) {
              const cookieName = part.split('=')[0]?.trim();
              if (cookieName && cookieName.startsWith(chunkPrefix)) {
                ctx.setCookie(cookieName, '', {
                  ...sessionData.attributes,
                  maxAge: 0,
                });
              }
            }
          }

          // 6) Server-side redirect after cookies are set (relative-only)
          const redirectTo = sanitizeRedirectTarget(ctx.query.callbackURL);

          return ctx.redirect(redirectTo);
        },
      ),
    },
  };
};
