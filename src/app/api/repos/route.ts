import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import { getGitHubOAuthConfig } from "@/lib/github";

export async function GET(request: Request) {
  const requestUrl = new URL(request.url);
  const { store, session, userId } = await getRequestOperatorContext();
  const repos = await store.listConnectedRepos(userId);
  const oauthConfig = getGitHubOAuthConfig(requestUrl.origin);

  return NextResponse.json({
    storageMode: store.mode,
    repos,
    githubAuth: {
      configured: oauthConfig.configured,
      connected: Boolean(session),
      login: session?.login ?? null,
      setupGuide: oauthConfig.configured ? null : oauthConfig,
    },
  });
}
