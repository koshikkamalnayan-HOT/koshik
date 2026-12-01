import { NextResponse } from "next/server";
import {
  GITHUB_OAUTH_STATE_COOKIE,
  GITHUB_SESSION_COOKIE,
} from "@/lib/github/session";

export async function POST() {
  const response = NextResponse.json({ ok: true });
  response.cookies.delete(GITHUB_SESSION_COOKIE);
  response.cookies.delete(GITHUB_OAUTH_STATE_COOKIE);
  return response;
}
