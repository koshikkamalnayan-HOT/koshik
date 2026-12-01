import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import { buildAllMethodInstructions } from "@/lib/verify";

export async function GET() {
  const { store, userId } = await getRequestOperatorContext();
  const records = await store.listDomains(userId);

  const domains = records.map((record) => ({
    ...record,
    instructions: buildAllMethodInstructions(
      record.domain,
      record.token,
      record.expires_at
    ),
  }));

  return NextResponse.json({
    storageMode: store.mode,
    domains,
  });
}
