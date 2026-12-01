import { Suspense } from "react";
import { DashboardClient } from "@/components/DashboardClient";

export default function DashboardPage() {
  return (
    <Suspense
      fallback={
        <main className="mx-auto flex w-full max-w-6xl flex-1 items-center justify-center px-6 py-16 font-mono text-sm text-zinc-400">
          Loading Koshik Command Center...
        </main>
      }
    >
      <DashboardClient />
    </Suspense>
  );
}
