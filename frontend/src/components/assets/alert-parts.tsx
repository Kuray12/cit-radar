"use client";

import { t, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Siren } from "lucide-react";
import { get } from "@/lib/api";
import { cn } from "@/lib/format";
import type { AssetAlert, Page } from "@/lib/types";
import { Badge, Panel, TextLink } from "../ui";

export const STATE: Record<AssetAlert["state"], [string, string]> = {
  affected: [t("Affected"), "var(--color-critical)"], claim: [t("Named as victim"), "var(--color-critical)"], check: [t("Needs check"), "var(--color-medium)"], mention: [t("Mentioned"), "var(--color-blue)"],
};
export const StateBadge = ({ value }: { value: AssetAlert["state"] }) => <Badge color={STATE[value][1]}>{STATE[value][0]}</Badge>;

/** Why the record concerns the asset, in one sentence that can be checked against the source. */
export function reason({ detail: d, version, type }: Pick<AssetAlert, "detail" | "version" | "type">): string {
  const cves = (d.cves ?? []).slice(0, 4).join(", ") + ((d.cves?.length ?? 0) > 4 ? ", …" : "");
  if (d.why === "in_range") return t("Version {0} is in the affected range: {1}", version, d.range);
  if (d.why === "all_versions") return t("The record lists all versions as affected");
  if (d.why === "general") return t("Version {0} is not complete enough to compare with: {1}", version, d.range);
  if (d.why === "scheme") return t("Version {0} is written differently from the record: {1}", version, d.range);
  if (d.why === "linked") return type === "news" || type === "incident" ? t("Names {0}, which concerns this asset", cves) : t("Exploits {0}, which concerns this asset", cves);
  if (d.why === "mention") return t("Names \"{0}\" without a CVE. Read it to see whether it applies.", d.text);
  if (d.why === "claim") return t("The victim is listed as \"{0}\". A claim is not proof of a breach.", d.victim);
  return t("The record gives no version range that can be compared");
}

/** On the page of a CVE, an actor or an attack: the customer assets it concerns. Hidden when there are none. */
export function AffectedAssets({ type, id }: { type: string; id: number }) {
  const { data } = useQuery({ queryKey: ["asset-alerts", "item", type, id], queryFn: () => get<Page<AssetAlert>>("/asset-alerts", { item_type: type, item_id: id, state: "", size: 50 }) });
  if (!data?.items.length) return null;
  return (
    <Panel title={t("Your customers' assets ({0})", data.total)} icon={<Siren className="size-5 text-critical" aria-hidden />} action={<TextLink href="/assets/alerts" className="text-xs">{tx("All asset alerts")}</TextLink>}>
      <ul className="max-h-72 divide-y divide-line/60 overflow-y-auto text-[13px]">
        {data.items.map((a) => (
          <li key={a.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 py-2">
            <StateBadge value={a.state} />
            <TextLink href={`/assets/alerts?customer=${a.customer_id}${a.asset_id ? `&asset=${a.asset_id}` : ""}`} className="font-medium">{a.customer}{a.asset && `, ${a.asset}`}</TextLink>
            <span className="text-soft">{reason(a)}</span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

export function CountCell({ value, tone, href }: { value: number; tone?: string; href?: string }) {
  if (!value) return <span className="text-dim">0</span>;
  const text = <span className={cn("font-medium tabular-nums", tone)}>{value.toLocaleString()}</span>;
  return href ? <TextLink href={href}>{text}</TextLink> : text;
}
