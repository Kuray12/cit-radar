import type { Metadata } from "next";
import { Suspense } from "react";
import { ModuleTabs } from "@/components/intel/tabs";
import { Gate } from "@/components/shell/me";

export const metadata: Metadata = { title: "Ransomware" };

export default function Page() {
  return <Gate perm="intel.read"><Suspense><ModuleTabs title="Ransomware" description="Victims claimed on leak sites, and the groups behind the claims." tabs={[["victims", "Victims", "ransomware"], ["groups", "Groups", "ransomware-groups"]]} /></Suspense></Gate>;
}
