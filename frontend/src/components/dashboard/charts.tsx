"use client";

import { t } from "@/lib/i18n";
import { num } from "@/lib/format";

export const SERIES = [
  { key: "cve", label: "CVE", color: "var(--color-low)" },
  { key: "ransomware", label: t("Ransomware"), color: "var(--color-critical)" },
  { key: "phishing", label: t("Phishing"), color: "var(--color-medium)" },
  { key: "cyber_attack", label: t("Cyber Attack"), color: "var(--color-teal)" },
] as const;

export function Donut({ items, center, sub, size = 142 }: { items: { label: string; count: number; color: string }[]; center: string; sub: string; size?: number }) {
  const total = items.reduce((a, b) => a + b.count, 0);
  const R = 42, C = 2 * Math.PI * R;
  const arcs = items.map((it, i) => ({ ...it, len: total ? (it.count / total) * C : 0, start: total ? (items.slice(0, i).reduce((a, b) => a + b.count, 0) / total) * C : 0 }));
  return (
    <svg viewBox="0 0 100 100" width={size} height={size} role="img" aria-label={items.map((i) => `${i.label}: ${num(i.count)}`).join(", ")} className="shrink-0">
      <circle cx="50" cy="50" r={R} fill="none" stroke="var(--color-panel-2)" strokeWidth="13" />
      {arcs.filter((a) => a.len > 0).map((a) => (
        <circle key={a.label} cx="50" cy="50" r={R} fill="none" stroke={a.color} strokeWidth="13" strokeDasharray={`${Math.max(a.len - 0.7, 0.5)} ${C}`} strokeDashoffset={-a.start} transform="rotate(-90 50 50)"><title>{`${a.label}: ${num(a.count)}`}</title></circle>
      ))}
      <text x="50" y="49" textAnchor="middle" fill="#fff" fontSize="13.5" fontWeight="600">{center}</text>
      <text x="50" y="60" textAnchor="middle" fill="var(--color-soft)" fontSize="7.6">{sub}</text>
    </svg>
  );
}
