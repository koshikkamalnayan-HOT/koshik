import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import {
  exchangeGitHubOAuthCode,
  fetchGitHubViewer,
  getGitHubOAuthConfig,
} from "@/lib/github";
import {
  GITHUB_OAUTH_STATE_COOKIE,
  GITHUB_SESSION_COOKIE,
  buildSessionCookieOptions,
  sealGitHubSession,
  verifyOAuthState,
} from "@/lib/github/session";

export async function GET(request: Request) {
  const requestUrl = new URL(request.url);
  const config = getGitHubOAuthConfig(requestUrl.origin);

  if (!config.configured) {
    return NextResponse.json(config, { status: 503 });
  }

  const code = requestUrl.searchParams.get("code");
  const returnedState = requestUrl.searchParams.get("state");
  const oauthError = requestUrl.searchParams.get("error");

  const cookieStore = await cookies();
  const sealedStateCookie = cookieStore.get(GITHUB_OAUTH_STATE_COOKIE)?.value;

  const redirectToVerify = (query: string) => {
    const res = NextResponse.redirect(
      new URL(`/verify?${query}`, requestUrl.origin),
      { status: 302 }
    );
    res.cookies.delete(GITHUB_OAUTH_STATE_COOKIE);
    return res;
  };

  if (oauthError) {
    return redirectToVerify("github_error=oauth_denied");
  }

  if (!code || !verifyOAuthState(sealedStateCookie, returnedState)) {
    return redirectToVerify("github_error=invalid_state");
  }

  try {
    const redirectUri =
      config.callbackUrl || `${requestUrl.origin}/api/auth/github/callback`;
    const accessToken = await exchangeGitHubOAuthCode({
      code,
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      redirectUri,
    });
    const viewer = await fetchGitHubViewer(accessToken);
    const sealedSession = sealGitHubSession({
      accessToken,
      login: viewer.login,
      githubUserId: viewer.id,
    });

    const response = redirectToVerify("github=connected");
    response.cookies.set(
      GITHUB_SESSION_COOKIE,
      sealedSession,
      buildSessionCookieOptions(8 * 60 * 60)
    );
    return response;
  } catch {
    return redirectToVerify("github_error=token_exchange_failed");
  }
}
