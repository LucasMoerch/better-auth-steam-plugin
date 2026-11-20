import env from '@/lib/env';
import { safeCallbackUrl } from '@/lib/safe-callback-url';
import { NextRequest, NextResponse } from 'next/server';

const AUTH_CALLBACK_COOKIE = 'auth_callback_url'; // Temp cookie to store where the user came from before Steam-login

export async function GET(request: NextRequest) {
  const url = new URL(env.STEAM_URL + '/openid/login');

  url.searchParams.set('openid.ns', 'http://specs.openid.net/auth/2.0');
  url.searchParams.set('openid.mode', 'checkid_setup');
  url.searchParams.set(
    'openid.return_to',
    `${env.BASE_URL}/api/steam/callback`,
  );
  url.searchParams.set('openid.realm', env.BASE_URL);
  url.searchParams.set(
    'openid.identity',
    'http://specs.openid.net/auth/2.0/identifier_select',
  );
  url.searchParams.set(
    'openid.claimed_id',
    'http://specs.openid.net/auth/2.0/identifier_select',
  );

  const response = NextResponse.redirect(url);
  const rawCallbackURL = request.nextUrl.searchParams.get('callbackURL');
  const validatedCallbackURL = rawCallbackURL
    ? safeCallbackUrl(rawCallbackURL, '')
    : '';
  const isSecure = env.BASE_URL.startsWith('https://');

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
