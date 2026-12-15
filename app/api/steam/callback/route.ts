import { account, emailSettings, user } from '@/db/schema/auth';
import { steamAuthExchange } from '@/db/schema/steam-exchange';
import { db } from '@/lib/db';
import { eq } from 'drizzle-orm';
import { getLocale } from 'next-intl/server';
import { NextRequest, NextResponse } from 'next/server';
import { revalidateTag } from 'next/cache';
import { userInventoryCacheTag } from '@/db/queries/inventory';
import { logger } from '@/lib/logger';
import { safeFetch } from '@/lib/api';
import { clearSessionDataCookies } from '@/lib/auth-cookie';
import { getFreshSession } from '@/lib/auth/session';
import { safeCallbackUrl } from '@/lib/safe-callback-url';
import { getBoss } from '@/lib/queue/boss';
import { SYNC_INVENTORY_FOR_USER_QUEUE } from '@/lib/queue/queues';
import env from '@/lib/env';
import {
  buildVerificationUrl,
  checkSteamAssertion,
  isVerificationValid,
  STEAM_STATE_COOKIE,
  STEAM_STATE_COOKIE_PATH,
} from '@/lib/steam/openid';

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
  return crypto.randomUUID();
}

export async function GET(request: NextRequest) {
  const response = await handleCallback(request);
  // The state is single use, whatever the outcome.
  response.cookies.set(STEAM_STATE_COOKIE, '', {
    httpOnly: true,
    sameSite: 'lax',
    secure: env.BASE_URL.startsWith('https://'),
    path: STEAM_STATE_COOKIE_PATH,
    maxAge: 0,
  });
  return response;
}

async function handleCallback(request: NextRequest): Promise<NextResponse> {
  const params = new URL(request.url).searchParams;
  const openIdConfig = { steamUrl: env.STEAM_URL, baseUrl: env.BASE_URL };

  // 1. Check the assertion was meant for us and for this browser
  const check = checkSteamAssertion(
    params,
    openIdConfig,
    request.cookies.get(STEAM_STATE_COOKIE)?.value,
  );
  if (!check.ok) {
    if (check.error !== 'not_id_res') {
      logger.warn({ reason: check.error }, 'Rejected Steam OpenID assertion');
    }
    const error =
      check.error === 'invalid_steamid' ? 'invalid_steamid' : 'auth_failed';
    return NextResponse.redirect(`${BASE_URL}/login?error=${error}`);
  }

  // 2. Have Steam verify the signature
  const verifyRes = await safeFetch(buildVerificationUrl(params, openIdConfig));
  if (!isVerificationValid(await verifyRes.text())) {
    return NextResponse.redirect(`${BASE_URL}/login?error=auth_failed`);
  }

  const steamIdStr = check.steamId;
  const steamIdNum = BigInt(steamIdStr);

  // 3. Fetch Steam profile
  const steamProfile = await getSteamUserData(steamIdStr);
  if (!steamProfile) {
    return NextResponse.redirect(`${BASE_URL}/login?error=no_profile`);
  }

  // 4. Check for an active Better Auth session (validate against Postgres on account link)
  const activeSession = await getFreshSession(request.headers);

  let appUser;

  if (activeSession) {
    // --- ACCOUNT LINKING FLOW ---
    appUser = activeSession.user;

    const existingSteamUser = await db.query.user.findFirst({
      where: { steamId: steamIdNum },
    });

    if (existingSteamUser && existingSteamUser.id !== appUser.id) {
      // Conflict: Steam account belongs to another user
      return NextResponse.redirect(
        `${BASE_URL}/settings?error=steam_already_linked`,
      );
    }

    // Update existing user's Steam columns
    await db
      .update(user)
      .set({
        steamId: steamIdNum,
        steamPersonaName: steamProfile.personaname,
        steamAvatarUrl: steamProfile.avatarfull,
        image: steamProfile.avatarfull,
        steamProfileUrl: steamProfile.profileurl,
        // Decide if you want to overwrite their primary `image` and `name` here
      })
      .where(eq(user.id, appUser.id));
  } else {
    appUser = await db.query.user.findFirst({
      where: { steamId: steamIdNum },
    });

    const ref = request.cookies.get('ref')?.value ?? null;

    if (!appUser) {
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
          referredBy: ref,
        })
        .returning();

      await db.insert(emailSettings).values({
        userId: appUser.id,
      });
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
  }

  try {
    const boss = await getBoss();
    await boss.send(
      SYNC_INVENTORY_FOR_USER_QUEUE,
      { userId: appUser.id, steamId: steamIdNum.toString() },
      { singletonKey: `inventory-sync-${appUser.id}` }, // collapses rapid duplicate triggers
    );
    logger.info(`Enqueued inventory sync for new user ${appUser.id}`);
  } catch (error) {
    logger.error({ error }, 'Failed to enqueue inventory sync on first login');
  }

  // 6. Upsert Steam account record
  const existingAccount = await db.query.account.findFirst({
    where: { accountId: steamIdStr },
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

  // 7. Routing
  if (activeSession) {
    // Since they are already logged in, we don't need an exchange token.
    // Clear Better Auth's cached session_data cookie and expire any cached empty
    // inventory so the next request reflects the newly linked Steam account immediately.
    revalidateTag(userInventoryCacheTag(appUser.id), { expire: 0 });
    const response = NextResponse.redirect(
      `${BASE_URL}/${locale}/settings?success=steam_linked`,
    );
    clearSessionDataCookies(response.cookies, {
      secure: BASE_URL?.startsWith('https://') ?? false,
      existingCookies: request.cookies,
    });
    return response;
  }

  // 8. Generate Exchange Token for unauthenticated users
  const token = randomExchangeToken();
  const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

  await db.insert(steamAuthExchange).values({
    token,
    userId: appUser.id,
    expiresAt,
  });

  const rawCallbackCookie = request.cookies.get('auth_callback_url')?.value;
  const redirectTo = safeCallbackUrl(rawCallbackCookie, `/${locale}/dashboard`);
  const exchangeUrl = new URL(`${BASE_URL}/api/auth/steam/exchange`);
  exchangeUrl.searchParams.set('token', token);
  exchangeUrl.searchParams.set('callbackURL', redirectTo);

  const response = NextResponse.redirect(exchangeUrl);
  if (rawCallbackCookie !== undefined) {
    response.cookies.set('auth_callback_url', '', {
      httpOnly: true,
      sameSite: 'lax',
      secure: BASE_URL?.startsWith('https://') ?? false,
      path: '/',
      maxAge: 0,
    });
  }

  return response;
}
