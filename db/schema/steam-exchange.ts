import {
  index,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

/**
 * One-time exchange tokens used to bridge a custom Steam OpenID flow to Better Auth.
 *
 * Flow (high level):
 * 1) `/api/steam/callback` verifies Steam OpenID and resolves/creates an app user.
 * 2) It creates a short-lived exchange token, stores it here, then sends the browser to a
 *    Better Auth plugin endpoint that consumes the token and issues a Better Auth session cookie.
 *
 * Security properties:
 * - Token should be random, unguessable, and single-use.
 * - Tokens must expire quickly (minutes).
 * - Consuming must be atomic (delete-on-consume or mark as consumed).
 */
export const steamAuthExchange = pgTable(
  'steam_auth_exchange',
  {
    /**
     * The opaque one-time token (store a hash instead if you want additional safety).
     * Keep it unique so we can look it up quickly.
     */
    token: text('token').notNull(),

    /** The app user that has been authenticated with Steam */
    userId: text('user_id').notNull(),

    /**
     * ISO timestamp when this token expires.
     * You should generate tokens with a short TTL (e.g. 5 minutes).
     */
    expiresAt: timestamp('expires_at', {
      withTimezone: true,
      mode: 'date',
    }).notNull(),

    /** When the token was created */
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'date' })
      .notNull()
      .defaultNow(),
  },
  (t) => ({
    tokenUnique: uniqueIndex('steam_auth_exchange_token_unique').on(t.token),
    userIdIdx: index('steam_auth_exchange_user_id_idx').on(t.userId),
    expiresAtIdx: index('steam_auth_exchange_expires_at_idx').on(t.expiresAt),
  }),
);

export type SteamAuthExchange = typeof steamAuthExchange.$inferSelect;
export type NewSteamAuthExchange = typeof steamAuthExchange.$inferInsert;
