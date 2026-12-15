/** The fields of ISteamUser/GetPlayerSummaries this plugin cares about. */
export type SteamProfile = {
  steamid: string;
  personaname: string;
  profileurl: string;
  avatar: string;
  avatarmedium: string;
  avatarfull: string;
  communityvisibilitystate?: number;
  realname?: string;
  loccountrycode?: string;
};

const SUMMARIES_URL =
  'https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v0002/';

/**
 * Returns null on any failure. Steam's Web API is flaky enough that a profile
 * lookup should never be the reason a verified login fails.
 */
export async function fetchSteamProfile(
  apiKey: string,
  steamId: string,
  fetchFn: typeof fetch = fetch,
): Promise<SteamProfile | null> {
  try {
    const url = new URL(SUMMARIES_URL);
    url.searchParams.set('key', apiKey);
    url.searchParams.set('steamids', steamId);
    const res = await fetchFn(url, { signal: AbortSignal.timeout(5_000) });
    if (!res.ok) return null;
    const data = (await res.json()) as {
      response?: { players?: SteamProfile[] };
    };
    const player = data.response?.players?.[0];
    return player && player.steamid === steamId ? player : null;
  } catch {
    return null;
  }
}
