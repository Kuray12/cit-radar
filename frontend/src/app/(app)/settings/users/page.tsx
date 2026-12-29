"use client";

import { Suspense } from "react";
import { Roles, UserList } from "@/components/settings/users";
import { Gate } from "@/components/shell/me";
import { PageHeader, Tabs } from "@/components/ui";
import { useTab } from "@/lib/hooks";

const TABS = [["users", "Users"], ["roles", "Roles"]] as const;
function View() {
  const [tab, setTab] = useTab(TABS);
  return <><Tabs label="Users and roles" tabs={TABS} value={tab} onChange={setTab} />{tab === "users" ? <UserList /> : <Roles />}</>;
}
export default function Page() { return <Gate perm="users.read"><PageHeader title="Users & RBAC" description="Accounts are created here by an administrator. There is no self-registration." /><Suspense><View /></Suspense></Gate>; }
