import {
  BarChart3, Bell, Biohazard, Bot, Bug, CalendarClock, Database, FileClock, FilePlus2, FileText, Fish, Home, KeyRound, LayoutTemplate, Lock, Newspaper, PlugZap, Radar,
  Settings, Share2, ShieldAlert, SlidersHorizontal, Sword, Target, Users, UsersRound, type LucideIcon,
} from "lucide-react";

export interface NavItem { href: string; label: string; icon: LucideIcon; perm: string; badge?: boolean }
export const NAV: { group: string | null; items: NavItem[] }[] = [
  { group: null, items: [{ href: "/dashboard", label: "Dashboard", icon: Home, perm: "intel.read" }] },
  { group: "Threat Intelligence", items: [
    { href: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert, perm: "intel.read" },
    { href: "/ransomware", label: "Ransomware", icon: Biohazard, perm: "intel.read" },
    { href: "/phishing", label: "Phishing", icon: Fish, perm: "intel.read" },
    { href: "/cyber-attacks", label: "Cyber Attacks", icon: Sword, perm: "intel.read" },
    { href: "/news", label: "Cybersecurity News", icon: Newspaper, perm: "intel.read" },
    { href: "/iocs", label: "IOC Database", icon: Database, perm: "intel.read" },
    { href: "/threat-actors", label: "Threat Actors", icon: UsersRound, perm: "intel.read" },
    { href: "/campaigns", label: "Campaign Monitoring", icon: Target, perm: "intel.read" },
    { href: "/correlation", label: "Intelligence Correlation", icon: Share2, perm: "intel.read" },
  ] },
  { group: "Report Center", items: [
    { href: "/reports/generate", label: "Generate Report", icon: FilePlus2, perm: "reports.generate" },
    { href: "/reports/history", label: "Report History", icon: FileClock, perm: "reports.read" },
    { href: "/reports/templates", label: "Report Templates", icon: LayoutTemplate, perm: "reports.read" },
    { href: "/reports/scheduled", label: "Scheduled Reports", icon: CalendarClock, perm: "reports.read" },
  ] },
  { group: "AI Intelligence", items: [{ href: "/assistant", label: "AI Assistant", icon: Bot, perm: "ai.use", badge: true }] },
  { group: "Integration", items: [
    { href: "/integration/sources", label: "Intelligence Sources", icon: Radar, perm: "sources.read" },
    { href: "/integration/ai", label: "AI Integration", icon: PlugZap, perm: "ai.settings.read" },
  ] },
  { group: "Settings", items: [
    { href: "/settings/general", label: "General", icon: Settings, perm: "settings.manage" },
    { href: "/settings/users", label: "Users & RBAC", icon: Users, perm: "users.read" },
    { href: "/settings/security", label: "Security", icon: Lock, perm: "settings.manage" },
    { href: "/settings/ai", label: "AI Settings", icon: SlidersHorizontal, perm: "ai.settings.read" },
    { href: "/settings/audit", label: "Audit Logs", icon: FileText, perm: "audit.read" },
  ] },
];
export const TYPE_ICON: Record<string, LucideIcon> = {
  vulnerability: ShieldAlert, advisory: Bug, ransomware_group: Biohazard, victim: Biohazard, phishing: Fish, incident: Sword, news: Newspaper, ioc: Database, actor: UsersRound,
  malware: Bug, campaign: Target, kev: KeyRound, statistic: BarChart3, relationship: Share2, notification: Bell,
};
