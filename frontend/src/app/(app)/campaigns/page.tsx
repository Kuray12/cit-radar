import type { Metadata } from "next";
import { Suspense } from "react";
import { ModuleList } from "@/components/intel/list";
import { Gate } from "@/components/shell/me";

export const metadata: Metadata = { title: "Campaign Monitoring" };

export default function Page() {
  return <Gate perm="intel.read"><Suspense><ModuleList module="campaigns" /></Suspense></Gate>;
}
