"use client";

import { t } from "@/lib/i18n";
import { Mfa, PasswordForm, Profile, Sessions } from "@/components/settings/account";
import { useMe } from "@/components/shell/me";
import { PageHeader } from "@/components/ui";

export default function Page() {
  const me = useMe();
  if (me.user.must_change_password) return <div className="mx-auto max-w-md"><PageHeader title={t("Change your password")} /><PasswordForm forced /></div>;
  if (me.mfa_setup_required) return <div className="mx-auto max-w-md"><PageHeader title={t("Set up MFA")} /><Mfa me={me} /></div>;
  return <><PageHeader title={t("Profile and security")} /><div className="grid gap-3 lg:grid-cols-2"><Profile me={me} /><PasswordForm forced={false} /><Mfa me={me} /><Sessions /></div></>;
}
