import type { Metadata } from "next";
import { Suspense } from "react";
import { ModuleTabs } from "@/components/intel/tabs";
import { Gate } from "@/components/shell/me";

export const metadata: Metadata = { title: "Vulnerabilities" };

export default function Page() {
  return <Gate perm="intel.read"><Suspense><ModuleTabs title="Vulnerabilities" description="CVE records with exploitation evidence, and GitHub security advisories." tabs={[["cve", "CVE", "vulnerabilities"], ["advisories", "GitHub Security Advisories", "advisories"]]} /></Suspense></Gate>;
}
