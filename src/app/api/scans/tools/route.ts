import { NextResponse, connection } from "next/server";
import { detectAvailableTools } from "@/lib/scanners/code/runners/detect";

export async function GET() {
  await connection();
  const tools = await detectAvailableTools();
  return NextResponse.json({
    builtin: {
      tool: "koshik-builtin",
      available: true,
      version: "1.0.0",
      description:
        "Zero-dependency static auditor (secrets, SAST sinks, SQL/RLS checks, dependency hygiene)",
    },
    tools,
  });
}
