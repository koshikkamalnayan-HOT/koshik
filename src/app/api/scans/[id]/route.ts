import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";

export async function GET(
  _request: Request,
  ctx: { params: Promise<{ id: string }> }
) {
  const { id } = await ctx.params;
  const cleanId = id?.trim();
  if (!cleanId) {
    return NextResponse.json({ error: "Scan ID is required." }, { status: 400 });
  }

  const { store, userId } = await getRequestOperatorContext();
  const scanRun = await store.getScanRunById(cleanId, userId);
  if (!scanRun) {
    return NextResponse.json({ error: "Scan run not found." }, { status: 404 });
  }

  const [findings, target] = await Promise.all([
    store.listFindingsByRunId(scanRun.id, userId),
    scanRun.target_type === "domain"
      ? store.getDomainById(scanRun.target_id, userId)
      : store.getConnectedRepoById(scanRun.target_id, userId),
  ]);

  return NextResponse.json({
    scanRun,
    findings,
    target,
  });
}
