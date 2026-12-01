import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { getGitHubOAuthConfig } from "@/lib/github";
import {
  GITHUB_OAUTH_STATE_COOKIE,
  buildSessionCookieOptions,
  sealOAuthState,
} from "@/lib/github/session";

export async function GET(request: Request) {
  const requestUrl = new URL(request.url);
  const config = getGitHubOAuthConfig(requestUrl.origin);

  if (!config.configured) {
    return NextResponse.json(config, { status: 503 });
  }

  const state = crypto.randomBytes(24).toString("hex");
  const redirectUri =
    config.callbackUrl || `${requestUrl.origin}/api/auth/github/callback`;

  const authorizeUrl = new URL("https://github.com/login/oauth/authorize");
  authorizeUrl.searchParams.set("client_id", config.clientId);
  authorizeUrl.searchParams.set("redirect_uri", redirectUri);
  authorizeUrl.searchParams.set("scope", "repo read:user");
  authorizeUrl.searchParams.set("state", state);

  const response = NextResponse.redirect(authorizeUrl.toString(), { status: 302 });
  response.cookies.set(
    GITHUB_OAUTH_STATE_COOKIE,
    sealOAuthState(state),
    buildSessionCookieOptions(600)
  );
  return response;
}
