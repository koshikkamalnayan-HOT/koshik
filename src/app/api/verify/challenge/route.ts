import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import type { VerificationMethod } from "@/lib/types/security";
import {
  assertVerifiableDomain,
  buildAllMethodInstructions,
  generateVerificationToken,
} from "@/lib/verify";

const VALID_METHODS = new Set<VerificationMethod>([
  "dns-txt",
  "html-meta",
  "well-known",
]);

export async function POST(request: Request) {
  let body: { domain?: unknown; method?: unknown };
  try {
    body = (await request.json()) as { domain?: unknown; method?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  if (typeof body.domain !== "string") {
    return NextResponse.json(
      { error: "Field 'domain' is required and must be a string." },
      { status: 400 }
    );
  }

  const requestedMethod: VerificationMethod =
    typeof body.method === "string" &&
    VALID_METHODS.has(body.method as VerificationMethod)
      ? (body.method as VerificationMethod)
      : "dns-txt";

  let normalizedDomain: string;
  try {
    normalizedDomain = assertVerifiableDomain(body.domain);
  } catch (error) {
    return NextResponse.json(
      { error: (error as Error).message },
      { status: 400 }
    );
  }

  const token = generateVerificationToken();
  const expiresAtIso = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  const { store, userId } = await getRequestOperatorContext();
  const record = await store.upsertDomainChallenge({
    user_id: userId,
    domain: normalizedDomain,
    method: requestedMethod,
    token,
    expires_at: expiresAtIso,
  });

  const instructions = buildAllMethodInstructions(
    normalizedDomain,
    token,
    expiresAtIso
  );

  return NextResponse.json(
    {
      record,
      instructions,
    },
    { status: 201 }
  );
}
