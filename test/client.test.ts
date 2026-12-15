import { createAuthClient } from 'better-auth/client';
import { describe, expect, it, vi } from 'vitest';
import { steamClient } from '../src/client';

function makeClient() {
  const calls: { path: string; method: string; body: unknown }[] = [];
  const client = createAuthClient({
    baseURL: 'http://localhost:3000',
    plugins: [steamClient()],
    fetchOptions: {
      customFetchImpl: vi.fn(async (input: RequestInfo | URL, init) => {
        calls.push({
          path: new URL(input.toString()).pathname,
          method: init?.method ?? 'GET',
          body: init?.body ? JSON.parse(String(init.body)) : undefined,
        });
        return Response.json({ url: 'https://steam', redirect: false });
      }) as unknown as typeof fetch,
    },
  });
  return { client, calls };
}

describe('steamClient', () => {
  it('exposes signIn.steam and linkSteam that POST to the plugin', async () => {
    const { client, calls } = makeClient();
    const signIn = await client.signIn.steam({
      callbackURL: '/dashboard',
      disableRedirect: true,
    });
    expect(signIn.data?.url).toBe('https://steam');
    await client.linkSteam({ callbackURL: '/settings', disableRedirect: true });

    expect(calls).toMatchObject([
      {
        path: '/api/auth/sign-in/steam',
        method: 'POST',
        body: { callbackURL: '/dashboard' },
      },
      { path: '/api/auth/link-steam', method: 'POST' },
    ]);
  });

  it('still POSTs when called with no arguments', async () => {
    const { client, calls } = makeClient();
    await client.signIn.steam();
    await client.linkSteam();
    expect(calls.map((c) => c.method)).toEqual(['POST', 'POST']);
  });
});
