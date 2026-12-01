import { cookies } from "next/headers";
import {
  DEFAULT_LOCAL_USER_ID,
  createKoshikStore,
  resolveStorageMode,
  type KoshikStore,
} from "../db/store";
import {
  GITHUB_SESSION_COOKIE,
  resolveOperatorUserId,
  unsealGitHubSession,
  type GitHubSessionPayload,
} from "../github/session";

export interface RequestOperatorContext {
  store: KoshikStore;
  session: GitHubSessionPayload | null;
  userId: string;
}

/**
 * Resolves the active Koshik storage adapter, optional GitHub OAuth session
 * from the `HttpOnly` cookie, and deterministic operator UUID.
 */
export async function getRequestOperatorContext(): Promise<RequestOperatorContext> {
  const cookieStore = await cookies();
  const sealedSession = cookieStore.get(GITHUB_SESSION_COOKIE)?.value;
  const session = unsealGitHubSession(sealedSession);
  const store = createKoshikStore();

  const userId =
    resolveStorageMode() === "supabase"
      ? resolveOperatorUserId(session)
      : DEFAULT_LOCAL_USER_ID;

  return { store, session, userId };
}
