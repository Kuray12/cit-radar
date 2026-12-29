"use client";

import { t } from "@/lib/i18n";
import { Suspense } from "react";
import { ModuleTabs } from "@/components/intel/tabs";
import { Gate } from "@/components/shell/me";

export default function Page() {
  return <Gate perm="intel.read"><Suspense><ModuleTabs title={t("Ransomware")} description={t("Victims claimed on leak sites, and the groups behind the claims.")} tabs={[["victims", t("Victims"), "ransomware"], ["groups", t("Groups"), "ransomware-groups"]]} /></Suspense></Gate>;
}
