import type { BetterAuthClientPlugin } from 'better-auth/client';
import type { steam } from './index';

/**
 * Adds `authClient.signIn.steam()` and `authClient.linkSteam()`. Both
 * navigate to Steam unless called with `disableRedirect: true`.
 */
export const steamClient = () =>
  ({
    id: 'steam',
    $InferServerPlugin: {} as ReturnType<typeof steam>,
    // Without this the client sends GET when called with no arguments.
    pathMethods: {
      '/sign-in/steam': 'POST',
      '/link-steam': 'POST',
    },
  }) satisfies BetterAuthClientPlugin;
