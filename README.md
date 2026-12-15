# better-auth-steam-plugin

Steam sign-in and account linking for [Better Auth](https://www.better-auth.com).

Steam still uses OpenID 2.0, which Better Auth's OAuth helpers do not speak. This plugin handles the OpenID round trip inside Better Auth, so users, accounts and sessions go through Better Auth's own adapter and hooks.

Built for and used in production by [CSPump](https://cs-pump.com).

## Requirements

- Better Auth 1.6, or 1.7.3 and later. 1.7.0 to 1.7.2 made `account.issuer` a required column, which no Steam account row can fill.
- Node 20 or later (ESM only). No Node-only APIs, so edge runtimes work too.
- `baseURL` set in your Better Auth config (or `BETTER_AUTH_URL`). Without it Better Auth guesses the URL from the first request, and Steam's return URL would be built from that guess.

## Install

```bash
pnpm add better-auth-steam-plugin
```

## Steam does not share an email address

Better Auth's default user table has `email` as `NOT NULL`. Decide how to handle that before you set up the plugin, or every Steam sign-up fails with `unable_to_create_user`:

- **Recommended:** make `email` nullable in your schema and ask for it later, for example in an onboarding step.
- **Or** return a placeholder from `mapProfileToUser` on sign-up. Use a domain that your email sign-up refuses. Otherwise anyone can register `<steamid>@your-placeholder` with a password first, and that Steam user can never sign up.

```ts
steam({
  mapProfileToUser: ({ steamId, profile, action }) =>
    action === 'sign-up'
      ? {
          name: profile?.personaname ?? steamId,
          image: profile?.avatarfull,
          email: `${steamId}@steam.invalid`, // block this domain in email sign-up
        }
      : {},
});
```

## Server

```ts
import { betterAuth } from 'better-auth';
import { steam } from 'better-auth-steam-plugin';

export const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL,
  // ...
  plugins: [
    steam({
      apiKey: process.env.STEAM_WEB_API_KEY, // optional, for name and avatar
    }),
  ],
});
```

Then add the `steamId` column (nullable, unique) to your user table:

```bash
npx auth@latest generate   # or migrate
```

A nullable unique column allows many `NULL`s on Postgres, MySQL and SQLite. SQL Server and some MongoDB setups treat `NULL` as a value and allow only one, so there you need a filtered or partial unique index instead.

## Client

```ts
import { createAuthClient } from 'better-auth/react';
import { steamClient } from 'better-auth-steam-plugin/client';

export const authClient = createAuthClient({ plugins: [steamClient()] });

// Sign in (creates the user on first login)
await authClient.signIn.steam({
  callbackURL: '/dashboard',
  newUserCallbackURL: '/welcome', // optional
  errorCallbackURL: '/login', // optional, gets ?error=<code>
});

// Link Steam to the signed-in user
await authClient.linkSteam({ callbackURL: '/settings' });

// Unlink with Better Auth's own endpoint; this plugin also clears user.steamId.
// Better Auth 1.7+: pass the account row id (from authClient.listAccounts()).
await authClient.unlinkAccount({ accountId: steamAccount.id });
// Better Auth 1.6: await authClient.unlinkAccount({ providerId: 'steam' });
```

Sign-in and link both navigate the browser to Steam. Pass `disableRedirect: true` to get the URL back instead.

Callback URLs are checked against `trustedOrigins` like every other Better Auth endpoint.

## Options

| Option                  | Default                                   | Description                                                                                                                                                                                  |
| ----------------------- | ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apiKey`                | none                                      | [Steam Web API key](https://steamcommunity.com/dev/apikey). Without it the plugin only knows the SteamID64.                                                                                  |
| `mapProfileToUser`      | name and image on sign-up only            | `({ steamId, profile, action }) => fields`. `action` is `'sign-up'`, `'sign-in'` or `'link'`. `profile` is `null` without an API key or if Steam's API fails. Return `{}` to change nothing. |
| `disableSignUp`         | `false`                                   | Only existing Steam accounts can sign in.                                                                                                                                                    |
| `migrateLegacySteamIds` | `false`                                   | Let a user with `steamId` set but no Steam account row sign in. Only for moving from a hand-rolled Steam login, see below.                                                                   |
| `onSuccess`             | none                                      | `({ user, steamId, profile, action }) => void`, after a successful sign-in, sign-up or link. Errors are logged, not thrown.                                                                  |
| `openIdEndpoint`        | `https://steamcommunity.com/openid/login` | Where the browser is sent and assertions are verified, for a proxy or a local mock. Assertions must still name Steam's own URL as `op_endpoint`.                                             |
| `fetch`                 | global `fetch`                            | Mainly for tests.                                                                                                                                                                            |

Better Auth's `databaseHooks.user.create` and friends run as usual, so sign-up side effects belong there.

### Migrating from your own Steam login

Turn on `migrateLegacySteamIds` only if every existing `steamId` value came from a Steam login you verified. If users could ever type in a Steam ID (to show an inventory, say), the option hands their account to whoever owns that Steam ID. Move typed IDs to a separate column before you add this plugin, and leave the option off.

With the option on, a sign-in for a `steamId` that has no account row creates the row and signs that user in. Without it the sign-in fails with `account_not_linked`.

## Endpoints

| Method | Path                       | Notes                                                  |
| ------ | -------------------------- | ------------------------------------------------------ |
| POST   | `/api/auth/sign-in/steam`  | Returns `{ url, redirect }`                            |
| POST   | `/api/auth/link-steam`     | Requires a session that is still valid in the database |
| GET    | `/api/auth/steam/callback` | Steam redirects here; sets the session cookie          |

## Error codes

On failure the browser goes to `errorCallbackURL` (or `callbackURL`, or Better Auth's error page) with `?error=<code>`:

| Code                                                                                    | Meaning                                                                  |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `cancelled`                                                                             | The user cancelled on Steam.                                             |
| `invalid_state`                                                                         | The login was not started in this browser, was already used, or expired. |
| `invalid_return_to`, `invalid_assertion`                                                | Steam's response was not for this site, or Steam did not confirm it.     |
| `invalid_steam_id`                                                                      | Steam returned an identity that is not a SteamID64.                      |
| `signup_disabled`                                                                       | New user with `disableSignUp` on.                                        |
| `account_not_linked`                                                                    | A user has this `steamId` but no Steam account row.                      |
| `session_mismatch`                                                                      | Linking: the session ended or changed while the user was on Steam.       |
| `steam_already_linked`                                                                  | Linking: this user already has a different Steam account linked.         |
| `account_already_linked_to_different_user`                                              | Linking: this Steam account belongs to another user.                     |
| `internal_error`, `unable_to_create_user`, `unable_to_create_session`, `user_not_found` | Something failed on the server; details are logged.                      |

Errors raised by other plugins come through as their code in lower case, for example `banned_user` from the admin plugin.

## Security

Asking Steam to verify the signature (`check_authentication`) only proves that Steam signed the response. It does not prove the response was meant for your site or for this browser. The plugin also:

- Puts a random state in `return_to` and in a signed, httpOnly cookie, and requires both to match. That stops login CSRF, where a victim's browser is fed an attacker's Steam login and the attacker's Steam account ends up linked to the victim.
- Stores the state server-side and deletes it on first use, so a callback works once even for a client that ignores cookie deletion. It expires after 10 minutes. A login that is started and never finished leaves its row behind, like Better Auth's own verification rows; delete expired rows from the `verification` table now and then if that matters to you. On Better Auth 1.7+ the read and delete are atomic; on 1.6 two requests arriving at the same moment could both read it, which still requires the attacker to hold the victim's state cookie.
- Requires `return_to` to be this server's callback and `op_endpoint` to be Steam. That stops a different site that uses Steam login from replaying its users' logins here.
- Requires `claimed_id`, `identity`, `return_to`, `response_nonce`, `op_endpoint` and `assoc_handle` to be in the signed field list, `claimed_id` to equal `identity`, and rejects any repeated `openid.*` parameter.
- Accepts only a full `https://steamcommunity.com/openid/id/<17 digits>` claimed ID.
- For linking, looks the session up by its token in the database (not the cookie cache or a session another hook already loaded) at both ends, and requires it to be the same user who started.
- Refuses to link a Steam account that belongs to another user, or a second Steam account to the same user.
- Undoes its own half-finished writes: a link whose account row fails gives `steamId` back, and a sign-up that created the user but not the account row deletes that user. With transactions enabled in your adapter the sign-up case never happens.
- On unlink, clears `steamId` only when the Steam account row behind it is gone afterwards, not when another provider is unlinked. A `steamId` with no Steam row behind it (from before this plugin, or a failed cleanup) can be replaced by linking a Steam account.

The state cookie is always host-only (`__Host-` on https, even with `crossSubDomainCookies`), so a sibling subdomain cannot plant one. It is always `SameSite=Lax`, because Steam redirects back from another site. If you set `SameSite=Strict` for Better Auth's cookies, sign-in still works but linking does not, because the session cookie is not sent on that redirect.

Steam sign-in does not trigger Better Auth's two-factor plugin, which only guards email, username and phone number sign-in. That matches Better Auth's own social providers.

Found a problem? Please report it privately through GitHub security advisories, not in a public issue.

## License

MIT
