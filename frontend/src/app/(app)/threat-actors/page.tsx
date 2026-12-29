"use client";

import { t } from "@/lib/i18n";
import { Suspense } from "react";
import { ModuleTabs } from "@/components/intel/tabs";
import { Gate } from "@/components/shell/me";

export default function Page() {
  return <Gate perm="intel.read"><Suspense><ModuleTabs title={t("Threat Actors")} description={t("Actor profiles, with the malware they use.")} tabs={[["actors", t("Actors"), "actors"], ["malware", t("Malware"), "malware"]]} /></Suspense></Gate>;
}
