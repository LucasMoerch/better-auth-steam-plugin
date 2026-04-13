import { account, user } from '@/db/schema/auth';
import { steamAuthExchange } from '@/db/schema/steam-exchange';
import { db } from '@/lib/db';
import { storeInventoryForUser } from '@/lib/connections/store-inventory';
import { eq } from 'drizzle-orm';
import { getLocale } from 'next-intl/server';
import { NextRequest, NextResponse } from 'next/server';
import { logger } from '@/lib/logger';
import { safeFetch } from '@/lib/api';

const STEAM_VERIFY_URL =
  process.env.STEAM_URL?.replace(/\/$/, '') + '/openid/login';
const STEAM_API_KEY = process.env.STEAM_WEB_API_KEY!;
const BASE_URL = process.env.BASE_URL;

interface SteamProfile {
  steamid: string;
  personaname: string;
  avatarfull: string;
  profileurl: string;
}

async function getSteamUserData(steamId: string): Promise<SteamProfile | null> {
  const url = `https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v0002/?key=${STEAM_API_KEY}&steamids=${steamId}`;
  const res = await safeFetch(url);
  if (!res.ok) return null;
  const data = (await res.json()) as { response: { players: SteamProfile[] } };
  return data.response.players[0] ?? null;
}

function randomExchangeToken(): string {
  // Opaque, unguessable token. Stored in DB as-is (consider hashing if you want extra safety).
  // Uses Node's runtime randomUUID which is available in the Next.js Node runtime.
  return crypto.randomUUID();
}

// GET function to call at /api/steam/callback
export async function GET(request: NextRequest) {
  const params = Object.fromEntries(
    new URL(request.url).searchParams.entries(),
  ); // Retrieve params from url

  if (params['openid.mode'] !== 'id_res') {
    // If not successful
    return NextResponse.redirect(`${BASE_URL}/login?error=auth_failed`);
  }

  // Verify with Steam
  const verifyUrl = new URL(STEAM_VERIFY_URL);
  Object.entries(params).forEach(([k, v]) =>
    verifyUrl.searchParams.append(k, v),
  );
  verifyUrl.searchParams.set('openid.mode', 'check_authentication');
  const verifyBody = await (await safeFetch(verifyUrl.toString())).text();

  if (!verifyBody.includes('is_valid:true')) {
    return NextResponse.redirect(`${BASE_URL}/login?error=auth_failed`);
  }

  // Extract SteamID64
  const steamIdMatch = params['openid.claimed_id']?.match(
    /https:\/\/steamcommunity\.com\/openid\/id\/(\d+)/,
  );
  if (!steamIdMatch) {
    return NextResponse.redirect(`${BASE_URL}/login?error=invalid_steamid`);
  }
  const steamIdStr = steamIdMatch[1];
  const steamIdNum = BigInt(steamIdStr);

  // Fetch Steam profile
  const steamProfile = await getSteamUserData(steamIdStr);
  if (!steamProfile) {
    return NextResponse.redirect(`${BASE_URL}/login?error=no_profile`);
  }

  // Find or create user
  let appUser = await db.query.user.findFirst({
    where: eq(user.steamId, steamIdNum),
  });

  let isNewUser = false;

  if (!appUser) {
    isNewUser = true;
    [appUser] = await db
      .insert(user)
      .values({
        id: crypto.randomUUID(),
        name: steamProfile.personaname,
        email: null,
        image: steamProfile.avatarfull,
        steamId: steamIdNum,
        steamPersonaName: steamProfile.personaname,
        steamAvatarUrl: steamProfile.avatarfull,
        steamProfileUrl: steamProfile.profileurl,
      })
      .returning();
  } else {
    await db
      .update(user)
      .set({
        name: steamProfile.personaname,
        image: steamProfile.avatarfull,
        steamPersonaName: steamProfile.personaname,
        steamAvatarUrl: steamProfile.avatarfull,
        steamProfileUrl: steamProfile.profileurl,
      })
      .where(eq(user.steamId, steamIdNum));
  }

  // Fetch and store database at first login
  if (isNewUser) {
    try {
      const count = await storeInventoryForUser(appUser.id, steamIdNum);
      logger.info(`Stored ${count} inventory items for new user ${appUser.id}`);
    } catch (error) {
      // Do not block login if inventory is private or API is down
      logger.error({ error }, 'Failed to fetch inventory on first login');
    }
  }

  // Upsert Steam account record
  const existingAccount = await db.query.account.findFirst({
    where: eq(account.accountId, steamIdStr),
  });

  if (!existingAccount) {
    await db.insert(account).values({
      id: crypto.randomUUID(),
      accountId: steamIdStr,
      providerId: 'steam',
      userId: appUser.id,
      createdAt: new Date(),
      updatedAt: new Date(),
    });
  }

  const locale = await getLocale();

  // Create a short-lived, one-time exchange token and persist it.
  // This bridges the custom Steam OpenID flow to Better Auth, letting Better Auth
  // create the session and set cookies using its own cookie helpers.
  const token = randomExchangeToken();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000); // 5 minutes

  await db.insert(steamAuthExchange).values({
    token,
    userId: appUser.id,
    expiresAt,
  });

  // Redirect the browser to the Better Auth plugin endpoint that will:
  // - consume this exchange token (one-time)
  // - create a Better Auth session
  // - set Better Auth cookies
  // - redirect to the callbackURL
  //
  // IMPORTANT: the plugin sanitizes redirects to relative-only paths to prevent open redirects.
  // So we must pass a relative path here (not an absolute URL).
  const redirectTo = `/${locale}/dashboard`;
  const exchangeUrl = new URL(`${BASE_URL}/api/auth/steam/exchange`);
  exchangeUrl.searchParams.set('token', token);
  exchangeUrl.searchParams.set('callbackURL', redirectTo);

  return NextResponse.redirect(exchangeUrl);
}
