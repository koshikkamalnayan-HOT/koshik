import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import {
  RepoAuthorizationError,
  validateLocalWorkspacePath,
} from "@/lib/github";

export async function POST(request: Request) {
  let body: { path?: unknown };
  try {
    body = (await request.json()) as { path?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  if (typeof body.path !== "string") {
    return NextResponse.json(
      { error: "Field 'path' is required and must be a string." },
      { status: 400 }
    );
  }

  try {
    const validated = await validateLocalWorkspacePath(body.path);
    const { store, userId } = await getRequestOperatorContext();
    const repo = await store.upsertConnectedRepo({
      user_id: userId,
      provider: "local",
      repo_full_name_or_path: validated.resolvedPath,
      default_branch: validated.defaultBranch,
      permission_level: "local-owner",
    });

    return NextResponse.json(
      {
        repo,
        detectedMarkers: validated.detectedMarkers,
      },
      { status: 201 }
    );
  } catch (error) {
    if (error instanceof RepoAuthorizationError) {
      return NextResponse.json(
        { error: error.message },
        { status: error.statusCode }
      );
    }
    return NextResponse.json(
      { error: "Failed to register local workspace." },
      { status: 500 }
    );
  }
}
