import type { Metadata } from "next";
import { Suspense } from "react";
import { ModuleTabs } from "@/components/intel/tabs";
import { Gate } from "@/components/shell/me";

export const metadata: Metadata = { title: "Threat Actors" };

export default function Page() {
  return <Gate perm="intel.read"><Suspense><ModuleTabs title="Threat Actors" description="Actor profiles, with the malware they use." tabs={[["actors", "Actors", "actors"], ["malware", "Malware", "malware"]]} /></Suspense></Gate>;
}
