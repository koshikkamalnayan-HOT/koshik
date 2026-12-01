import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import {
  RepoAuthorizationError,
  listAuthorizedGitHubRepos,
  verifyGitHubRepoPermission,
} from "@/lib/github";

export async function GET() {
  const { session } = await getRequestOperatorContext();
  if (!session) {
    return NextResponse.json(
      { error: "GitHub OAuth session is required." },
      { status: 401 }
    );
  }

  try {
    const repos = await listAuthorizedGitHubRepos(session.accessToken);
    return NextResponse.json({ login: session.login, repos });
  } catch (error) {
    if (error instanceof RepoAuthorizationError) {
      return NextResponse.json(
        { error: error.message },
        { status: error.statusCode }
      );
    }
    return NextResponse.json(
      { error: "Failed to list GitHub repositories." },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const { store, session, userId } = await getRequestOperatorContext();
  if (!session) {
    return NextResponse.json(
      { error: "GitHub OAuth session is required." },
      { status: 401 }
    );
  }

  let body: { fullName?: unknown };
  try {
    body = (await request.json()) as { fullName?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  if (typeof body.fullName !== "string") {
    return NextResponse.json(
      { error: "Field 'fullName' ('owner/repo') is required." },
      { status: 400 }
    );
  }

  try {
    const verified = await verifyGitHubRepoPermission(
      session.accessToken,
      body.fullName
    );
    const repo = await store.upsertConnectedRepo({
      user_id: userId,
      provider: "github",
      repo_full_name_or_path: verified.fullName,
      default_branch: verified.defaultBranch,
      permission_level: verified.permissionLevel,
    });

    return NextResponse.json({ repo }, { status: 201 });
  } catch (error) {
    if (error instanceof RepoAuthorizationError) {
      return NextResponse.json(
        { error: error.message },
        { status: error.statusCode }
      );
    }
    return NextResponse.json(
      { error: "Failed to connect GitHub repository." },
      { status: 500 }
    );
  }
}
