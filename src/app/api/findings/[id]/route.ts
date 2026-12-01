import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import type { FindingTriageStatus } from "@/lib/db/types";

const ALLOWED_STATUSES = new Set<FindingTriageStatus>([
  "open",
  "in_progress",
  "resolved",
  "false_positive",
]);

export async function PATCH(
  request: Request,
  ctx: { params: Promise<{ id: string }> }
) {
  const { id } = await ctx.params;
  const findingId = id?.trim();
  if (!findingId) {
    return NextResponse.json(
      { error: "Finding ID is required." },
      { status: 400 }
    );
  }

  let body: { status?: unknown };
  try {
    body = (await request.json()) as { status?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  if (
    typeof body.status !== "string" ||
    !ALLOWED_STATUSES.has(body.status as FindingTriageStatus)
  ) {
    return NextResponse.json(
      {
        error:
          "Field 'status' must be one of: open, in_progress, resolved, false_positive.",
      },
      { status: 400 }
    );
  }

  const { store, userId } = await getRequestOperatorContext();
  const updated = await store.updateFindingStatus(
    userId,
    findingId,
    body.status as FindingTriageStatus
  );

  if (!updated) {
    return NextResponse.json(
      { error: "Finding not found or not accessible." },
      { status: 404 }
    );
  }

  return NextResponse.json(updated);
}
