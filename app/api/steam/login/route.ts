import { NextRequest, NextResponse } from 'next/server';

const STEAM_OPENID_URL = process.env.STEAM_OPENID_URL!;
const BASE_URL = process.env.BASE_URL!;

export async function GET(request: NextRequest) {
  const url = new URL(STEAM_OPENID_URL);

  url.searchParams.set('openid.ns', 'http://specs.openid.net/auth/2.0');
  url.searchParams.set('openid.mode', 'checkid_setup');
  url.searchParams.set('openid.return_to', `${BASE_URL}/api/steam/callback`);
  url.searchParams.set('openid.realm', BASE_URL);
  url.searchParams.set(
    'openid.identity',
    'http://specs.openid.net/auth/2.0/identifier_select',
  );
  url.searchParams.set(
    'openid.claimed_id',
    'http://specs.openid.net/auth/2.0/identifier_select',
  );

  return NextResponse.redirect(url.toString());
}
