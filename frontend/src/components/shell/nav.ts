import { t } from "@/lib/i18n";
import {
  BarChart3, Bell, BellRing, Biohazard, Bot, Boxes, Bug, CalendarClock, Database, FileClock, FilePlus2, FileText, Fish, Home, KeyRound, LayoutTemplate, Lock, Newspaper, PlugZap, Radar,
  Settings, Share2, ShieldAlert, Siren, SlidersHorizontal, Sword, Target, Users, UsersRound, type LucideIcon,
} from "lucide-react";

export interface NavItem { href: string; label: string; icon: LucideIcon; perm: string; badge?: boolean; count?: "assets" }
export const NAV: { group: string | null; items: NavItem[] }[] = [
  { group: null, items: [{ href: "/dashboard", label: t("Dashboard"), icon: Home, perm: "intel.read" }] },
  { group: t("Threat Intelligence"), items: [
    { href: "/vulnerabilities", label: t("Vulnerabilities"), icon: ShieldAlert, perm: "intel.read" },
    { href: "/ransomware", label: t("Ransomware"), icon: Biohazard, perm: "intel.read" },
    { href: "/phishing", label: t("Phishing"), icon: Fish, perm: "intel.read" },
    { href: "/cyber-attacks", label: t("Cyber Attacks"), icon: Sword, perm: "intel.read" },
    { href: "/news", label: t("Cybersecurity News"), icon: Newspaper, perm: "intel.read" },
    { href: "/iocs", label: t("IOC Database"), icon: Database, perm: "intel.read" },
    { href: "/threat-actors", label: t("Threat Actors"), icon: UsersRound, perm: "intel.read" },
    { href: "/campaigns", label: t("Campaign Monitoring"), icon: Target, perm: "intel.read" },
    { href: "/correlation", label: t("Intelligence Correlation"), icon: Share2, perm: "intel.read" },
  ] },
  { group: t("Assets"), items: [
    { href: "/assets", label: t("Customers & Assets"), icon: Boxes, perm: "assets.read" },
    { href: "/assets/alerts", label: t("Asset Alerts"), icon: Siren, perm: "assets.read", count: "assets" },
  ] },
  { group: t("Report Center"), items: [
    { href: "/reports/generate", label: t("Generate Report"), icon: FilePlus2, perm: "reports.generate" },
    { href: "/reports/history", label: t("Report History"), icon: FileClock, perm: "reports.read" },
    { href: "/reports/templates", label: t("Report Templates"), icon: LayoutTemplate, perm: "reports.read" },
    { href: "/reports/scheduled", label: t("Scheduled Reports"), icon: CalendarClock, perm: "reports.read" },
  ] },
  { group: t("AI Intelligence"), items: [{ href: "/assistant", label: t("AI Assistant"), icon: Bot, perm: "ai.use", badge: true }] },
  { group: t("Integration"), items: [
    { href: "/integration/sources", label: t("Intelligence Sources"), icon: Radar, perm: "integration.manage" },
    { href: "/integration/ai", label: t("AI Integration"), icon: PlugZap, perm: "integration.manage" },
    { href: "/integration/notifications", label: t("Notification Channels"), icon: BellRing, perm: "integration.manage" },
    { href: "/integration/api-keys", label: t("API Keys"), icon: KeyRound, perm: "integration.manage" },
  ] },
  { group: t("Settings"), items: [
    { href: "/settings/general", label: t("General"), icon: Settings, perm: "settings.manage" },
    { href: "/settings/users", label: t("Users & RBAC"), icon: Users, perm: "users.read" },
    { href: "/settings/security", label: t("Security"), icon: Lock, perm: "settings.manage" },
    { href: "/settings/ai", label: t("AI Settings"), icon: SlidersHorizontal, perm: "ai.settings.read" },
    { href: "/settings/audit", label: t("Audit Logs"), icon: FileText, perm: "audit.read" },
  ] },
];
export const TYPE_ICON: Record<string, LucideIcon> = {
  vulnerability: ShieldAlert, advisory: Bug, ransomware_group: Biohazard, victim: Biohazard, phishing: Fish, incident: Sword, news: Newspaper, ioc: Database, actor: UsersRound,
  malware: Bug, campaign: Target, kev: KeyRound, statistic: BarChart3, relationship: Share2, notification: Bell,
};
