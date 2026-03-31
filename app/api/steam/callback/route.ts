import { account, user } from '@/db/schema/auth';
import { auth } from '@/lib/auth';
import { db } from '@/lib/db';
import { storeInventoryForUser } from '@/lib/connections/store-inventory';
import { eq, and, ne } from 'drizzle-orm';
import { getLocale } from 'next-intl/server';
import { NextRequest, NextResponse } from 'next/server';
import { session } from '@/db/schema/auth';
import { logger } from '@/lib/logger';

const STEAM_VERIFY_URL = process.env.STEAM_OPENID_URL!;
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
  const res = await fetch(url);
  if (!res.ok) return null;
  const data = (await res.json()) as { response: { players: SteamProfile[] } };
  return data.response.players[0] ?? null;
}

// We need to sign the cookie with HMAC-SHA256, as betterauth doesn't trust a raw session token
async function signCookieValue(value: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(value),
  );
  const b64 = btoa(String.fromCharCode(...new Uint8Array(signature)));
  return `${value}.${b64}`;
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
  const verifyBody = await (await fetch(verifyUrl.toString())).text();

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

  // Create session and sign cookie
  const ctx = await auth.$context;
  const newSession = await ctx.internalAdapter.createSession(appUser.id);

  // Delete all previous sessions for this user except the one just created
  await db
    .delete(session)
    .where(and(eq(session.userId, appUser.id), ne(session.id, newSession.id)));

  const signedToken = await signCookieValue(newSession.token, ctx.secret);
  const locale = await getLocale();

  const response = NextResponse.redirect(`${BASE_URL}/${locale}/dashboard`);
  response.cookies.set('better-auth.session_token', signedToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 30 * 24 * 60 * 60,
    path: '/',
  });
  return response;
}
