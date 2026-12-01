import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";

export async function GET() {
  const { store, userId } = await getRequestOperatorContext();
  const summary = await store.getDashboardSummary(userId);
  return NextResponse.json(summary);
}
