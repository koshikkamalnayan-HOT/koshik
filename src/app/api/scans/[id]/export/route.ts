import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import {
  buildContentDispositionHeader,
  buildSafeReportFilename,
  formatExecutiveMarkdownReport,
  formatJsonExport,
  formatSarifExport,
  type ExportFormat,
} from "@/lib/reports/export";

const ALLOWED_FORMATS = new Set<ExportFormat>(["md", "json", "sarif"]);

export async function GET(
  request: Request,
  ctx: { params: Promise<{ id: string }> }
) {
  const { id } = await ctx.params;
  const scanId = id?.trim();
  if (!scanId) {
    return NextResponse.json({ error: "Scan ID is required." }, { status: 400 });
  }

  const requestUrl = new URL(request.url);
  const rawFormat = (requestUrl.searchParams.get("format") ?? "md")
    .trim()
    .toLowerCase();

  if (!ALLOWED_FORMATS.has(rawFormat as ExportFormat)) {
    return NextResponse.json(
      { error: "Query parameter 'format' must be one of: md, json, sarif." },
      { status: 400 }
    );
  }
  const format = rawFormat as ExportFormat;

  const { store, userId } = await getRequestOperatorContext();
  const scanRun = await store.getScanRunById(scanId, userId);
  if (!scanRun) {
    return NextResponse.json({ error: "Scan run not found." }, { status: 404 });
  }

  const [findings, targetRecord] = await Promise.all([
    store.listFindingsByRunId(scanRun.id, userId),
    scanRun.target_type === "domain"
      ? store.getDomainById(scanRun.target_id, userId)
      : store.getConnectedRepoById(scanRun.target_id, userId),
  ]);

  const summary = (scanRun.summary_json ?? {}) as {
    domain?: string;
    repo?: string;
  };
  const targetLabel =
    summary.domain ??
    summary.repo ??
    (targetRecord && "domain" in targetRecord
      ? targetRecord.domain
      : targetRecord && "repo_full_name_or_path" in targetRecord
        ? targetRecord.repo_full_name_or_path
        : scanRun.target_id);

  const filename = buildSafeReportFilename(targetLabel, scanRun.id, format);
  const commonHeaders = {
    "Content-Disposition": buildContentDispositionHeader(filename),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  };

  if (format === "md") {
    const markdown = formatExecutiveMarkdownReport(
      scanRun,
      findings,
      targetLabel
    );
    return new NextResponse(markdown, {
      status: 200,
      headers: {
        ...commonHeaders,
        "Content-Type": "text/markdown; charset=utf-8",
      },
    });
  }

  if (format === "sarif") {
    const sarif = formatSarifExport(scanRun, findings);
    return new NextResponse(JSON.stringify(sarif, null, 2), {
      status: 200,
      headers: {
        ...commonHeaders,
        "Content-Type": "application/sarif+json; charset=utf-8",
      },
    });
  }

  const jsonReport = formatJsonExport(scanRun, findings, targetLabel);
  return new NextResponse(JSON.stringify(jsonReport, null, 2), {
    status: 200,
    headers: {
      ...commonHeaders,
      "Content-Type": "application/json; charset=utf-8",
    },
  });
}
