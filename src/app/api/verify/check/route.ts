import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import type { VerificationMethod } from "@/lib/types/security";
import { assertVerifiableDomain, verifyDomainOwnership } from "@/lib/verify";

const VALID_METHODS = new Set<VerificationMethod>([
  "dns-txt",
  "html-meta",
  "well-known",
]);

export async function POST(request: Request) {
  let body: { domainId?: unknown; domain?: unknown; method?: unknown };
  try {
    body = (await request.json()) as {
      domainId?: unknown;
      domain?: unknown;
      method?: unknown;
    };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const { store, userId } = await getRequestOperatorContext();

  let record = null;
  if (typeof body.domainId === "string" && body.domainId.trim()) {
    record = await store.getDomainById(body.domainId.trim(), userId);
  } else if (typeof body.domain === "string" && body.domain.trim()) {
    try {
      const normalized = assertVerifiableDomain(body.domain);
      record = await store.getDomainByName(normalized, userId);
    } catch (error) {
      return NextResponse.json(
        { error: (error as Error).message },
        { status: 400 }
      );
    }
  } else {
    return NextResponse.json(
      { error: "Provide either 'domainId' or 'domain'." },
      { status: 400 }
    );
  }

  if (!record) {
    return NextResponse.json(
      {
        error:
          "No verification challenge found for this domain. Generate a challenge first.",
      },
      { status: 404 }
    );
  }

  const method: VerificationMethod =
    typeof body.method === "string" &&
    VALID_METHODS.has(body.method as VerificationMethod)
      ? (body.method as VerificationMethod)
      : record.method;

  const result = await verifyDomainOwnership({
    domain: record.domain,
    method,
    token: record.token,
    expiresAtIso: record.expires_at,
  });

  const isExpired = Date.now() > Date.parse(record.expires_at);
  const nextStatus = result.verified
    ? "verified"
    : isExpired
      ? "expired"
      : "failed";

  const verifiedExpiryIso = new Date(
    Date.now() + 90 * 24 * 60 * 60 * 1000
  ).toISOString();

  const updatedRecord = await store.updateDomainVerification(record.id, userId, {
    method,
    status: nextStatus,
    verified_at: result.verified ? result.checkedAtIso : null,
    ...(result.verified ? { expires_at: verifiedExpiryIso } : {}),
  });

  return NextResponse.json(
    {
      result,
      record: updatedRecord,
    },
    { status: result.verified ? 200 : 422 }
  );
}
