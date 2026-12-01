import { Suspense } from "react";
import { ScanReportView } from "@/components/ScanReportView";

async function ScanReportLoader({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <ScanReportView scanId={id} />;
}

export default function ScanDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  return (
    <Suspense
      fallback={
        <main className="mx-auto flex w-full max-w-6xl flex-1 items-center justify-center px-6 py-16 font-mono text-sm text-zinc-400">
          Loading Koshik Scan Report...
        </main>
      }
    >
      <ScanReportLoader params={params} />
    </Suspense>
  );
}
