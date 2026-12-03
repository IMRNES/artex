"use client";

// Standalone Webshell module, split out from the toolbox subpage.
import { ShieldIcon } from "lucide-react";

import WebshellConsole from "../toolbox/_components/webshell-console";

export default function WebshellPage() {
  return (
    <div className="space-y-4 p-4">
      <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
        <ShieldIcon className="size-5" /> Webshell
      </h1>
      <WebshellConsole />
    </div>
  );
}
