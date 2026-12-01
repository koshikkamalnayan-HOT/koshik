import { Suspense } from "react";
import { VerifyConsole } from "@/components/VerifyConsole";

export default function VerifyPage() {
  return (
    <Suspense
      fallback={
        <main className="mx-auto flex w-full max-w-6xl flex-1 items-center justify-center px-6 py-16 font-mono text-sm text-zinc-400">
          Loading Koshik Verification Console...
        </main>
      }
    >
      <VerifyConsole />
    </Suspense>
  );
}
