"use client";

import { Suspense } from "react";
import { ModuleList } from "@/components/intel/list";
import { Gate } from "@/components/shell/me";

export default function Page() {
  return <Gate perm="intel.read"><Suspense><ModuleList module="incidents" /></Suspense></Gate>;
}
