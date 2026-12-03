"use client";

import { useEffect, useState } from "react";

// C2 Command (Classic) — embedded github-C2-style console, powered by the goc2 adapter.
// The top bar includes the React Payload Generator (with callback address override, 9 platform formats, and an evasion loader)—
// Classic its own builder panel is a reference-project shell (backend stub); the usable generator is the React version.
import { TerminalIcon, PackageIcon, XIcon } from "lucide-react";

import { C2AgentBuilder } from "../toolbox/_components/c2-shell-panel";

export default function C2Page() {
  const [genOpen, setGenOpen] = useState(false);

  // Esc closes the generator dialog
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setGenOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="flex h-[calc(100vh-56px)] flex-col">
      <div className="flex items-center gap-2 border-b border-zinc-800 px-4 py-2">
        <TerminalIcon className="size-4" />
        <span className="text-sm font-semibold">C2 Command</span>
        <span className="text-xs text-zinc-500">Classic Console · goc2 channel</span>
        <button
          className="ml-auto flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
          onClick={() => setGenOpen(true)}
        >
          <PackageIcon className="size-3.5" /> Payload Generator
        </button>
      </div>
      <iframe
        src="/api/tools/c2/classic/page"
        className="min-h-0 w-full flex-1 border-0"
        title="FORANG C2 Classic"
      />
      {genOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70" onClick={() => setGenOpen(false)}>
          <div className="relative max-h-[92vh] w-[min(1100px,94vw)] overflow-auto rounded-lg border border-zinc-700 bg-zinc-900 p-4 shadow-2xl" onClick={(e) => e.stopPropagation()}>
            <button
              className="absolute right-3 top-3 rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
              onClick={() => setGenOpen(false)}
              aria-label="Close"
            >
              <XIcon className="size-4" />
            </button>
            <C2AgentBuilder />
          </div>
        </div>
      )}
    </div>
  );
}
