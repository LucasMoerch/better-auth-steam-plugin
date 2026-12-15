import env from '@/lib/env';
import { safeCallbackUrl } from '@/lib/safe-callback-url';
import {
  buildSteamLoginUrl,
  createSteamLoginState,
  STEAM_STATE_COOKIE,
  STEAM_STATE_COOKIE_PATH,
  STEAM_STATE_MAX_AGE_SECONDS,
} from '@/lib/steam/openid';
import { NextRequest, NextResponse } from 'next/server';

const AUTH_CALLBACK_COOKIE = 'auth_callback_url'; // Temp cookie to store where the user came from before Steam-login

export async function GET(request: NextRequest) {
  const isSecure = env.BASE_URL.startsWith('https://');

  // Ties the Steam response to this browser, so an assertion minted for
  // someone else cannot be completed here.
  const state = createSteamLoginState();
  const url = buildSteamLoginUrl(
    { steamUrl: env.STEAM_URL, baseUrl: env.BASE_URL },
    state,
  );

  const response = NextResponse.redirect(url);
  response.cookies.set(STEAM_STATE_COOKIE, state, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isSecure,
    path: STEAM_STATE_COOKIE_PATH,
    maxAge: STEAM_STATE_MAX_AGE_SECONDS,
  });

  const rawCallbackURL = request.nextUrl.searchParams.get('callbackURL');
  const validatedCallbackURL = rawCallbackURL
    ? safeCallbackUrl(rawCallbackURL, '')
    : '';

  if (validatedCallbackURL) {
    response.cookies.set(AUTH_CALLBACK_COOKIE, validatedCallbackURL, {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecure,
      path: '/',
      maxAge: 600,
    });
  } else if (request.cookies.has(AUTH_CALLBACK_COOKIE)) {
    response.cookies.set(AUTH_CALLBACK_COOKIE, '', {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecure,
      path: '/',
      maxAge: 0,
    });
  }

  return response;
}
