import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import {
  assertOwnershipVerified,
  runPassiveUrlAudit,
} from "@/lib/scanners/url";
import type { VerificationResult } from "@/lib/types/security";
import { SsrfBlockedError } from "@/lib/verify/ssrf-guard";

export async function POST(request: Request) {
  let body: { domainId?: unknown };
  try {
    body = (await request.json()) as { domainId?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  if (typeof body.domainId !== "string" || !body.domainId.trim()) {
    return NextResponse.json(
      { error: "Field 'domainId' is required." },
      { status: 400 }
    );
  }

  const { store, userId } = await getRequestOperatorContext();
  const domainRecord = await store.getDomainById(body.domainId.trim(), userId);

  if (!domainRecord) {
    return NextResponse.json(
      { error: "Domain record not found." },
      { status: 404 }
    );
  }

  const isExpired =
    domainRecord.status === "expired" ||
    Date.now() > Date.parse(domainRecord.expires_at);
  const isVerified =
    domainRecord.status === "verified" &&
    Boolean(domainRecord.verified_at) &&
    !isExpired;

  const ownershipProof: VerificationResult = {
    verified: isVerified,
    domain: domainRecord.domain,
    method: domainRecord.method,
    checkedAtIso: domainRecord.verified_at ?? new Date().toISOString(),
    reason:
      domainRecord.status !== "verified"
        ? `Domain "${domainRecord.domain}" is not verified (status: ${domainRecord.status}). Verify ownership first.`
        : isExpired
          ? `Domain verification for "${domainRecord.domain}" has expired. Re-verify ownership before scanning.`
          : undefined,
  };

  try {
    assertOwnershipVerified(ownershipProof);
  } catch (error) {
    return NextResponse.json(
      { error: (error as Error).message },
      { status: 403 }
    );
  }

  try {
    const audit = await runPassiveUrlAudit({
      targetUrl: `https://${domainRecord.domain}/`,
      ownershipProof,
    });

    const scanRun = await store.createScanRun({
      user_id: userId,
      target_type: "domain",
      target_id: domainRecord.id,
      status: "completed",
      score: audit.scoreSummary.score,
      completed_at: audit.scannedAtIso,
      summary_json: {
        domain: domainRecord.domain,
        targetUrl: audit.targetUrl,
        finalUrl: audit.finalUrl,
        httpStatus: audit.httpStatus,
        mode: audit.mode,
        scoreSummary: audit.scoreSummary,
        headersPresent: audit.headersPresent,
        cookies: audit.cookies,
        cors: audit.cors,
        tls: audit.tlsDetails,
        serverFingerprint: audit.serverFingerprint,
      },
    });

    const findings = await store.insertFindings(
      audit.findings.map((finding) => ({
        scan_run_id: scanRun.id,
        severity: finding.severity,
        owasp_category: finding.owasp2025 ?? null,
        rule_id: finding.ruleId,
        file_path: finding.location.file,
        line_start: finding.location.startLine,
        title: finding.title,
        status: "open",
        evidence_json: {
          tool: finding.tool,
          cweId: finding.cweId ?? null,
          description: finding.description,
          remediationSummary: finding.remediationSummary ?? null,
        },
      }))
    );

    return NextResponse.json(
      {
        scanRun,
        findings,
        scoreSummary: audit.scoreSummary,
        report: audit,
      },
      { status: 201 }
    );
  } catch (error) {
    if (error instanceof SsrfBlockedError) {
      return NextResponse.json(
        { error: `Scan blocked by SSRF guard: ${error.message}` },
        { status: 403 }
      );
    }

    const message = (error as Error).message || "Passive URL scan failed.";
    await store.createScanRun({
      user_id: userId,
      target_type: "domain",
      target_id: domainRecord.id,
      status: "failed",
      score: null,
      completed_at: new Date().toISOString(),
      summary_json: {
        domain: domainRecord.domain,
        error: message,
      },
    });

    return NextResponse.json({ error: message }, { status: 502 });
  }
}
