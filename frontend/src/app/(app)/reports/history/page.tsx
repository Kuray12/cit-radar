"use client";

import { t, ts, tx } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { Download, Trash2 } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { useReportMeta } from "@/components/reports/report-form";
import { Gate, useMe } from "@/components/shell/me";
import { Button, buttonClass, DataTable, Empty, ErrorNote, Input, Loading, PageHeader, Pager, Select, SeverityBadge, StatusBadge, TextLink } from "@/components/ui";
import { api, get, url } from "@/lib/api";
import { bytes, dateTime, human } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { Page as Paged, Report } from "@/lib/types";

function View() {
  const { can } = useMe();
  const { run } = useAction("reports", "dashboard");
  const { data: meta } = useReportMeta();
  const [f, setF] = useState({ page: 1, q: "", category: "", status: "" });
  const { data, error, refetch } = useQuery({
    queryKey: ["reports", f], queryFn: () => get<Paged<Report>>("/reports", f), placeholderData: (p) => p,
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.status === "queued" || r.status === "running") ? 3000 : false),
  });
  return (
    <>
      <PageHeader title={t("Report History")} description={t("All generated reports with their files and validation results.")} actions={can("reports.generate") && <Link href="/reports/generate" className={buttonClass({ variant: "primary" })}>{tx("Generate Report")}</Link>} />
      <section className="panel p-3">
        <div className="filters mb-2 flex flex-wrap gap-2">
          <Input type="search" aria-label={t("Search report titles")} placeholder={t("Search titles")} className="max-w-72" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value, page: 1 })} />
          <Select aria-label={t("Category")} value={f.category} onChange={(e) => setF({ ...f, category: e.target.value, page: 1 })}><option value="">{tx("Any category")}</option>{meta && [...meta.categories, meta.investigation, meta.customer].map((c) => <option key={c.key} value={c.key}>{ts(c.label)}</option>)}</Select>
          <Select aria-label={t("Status")} value={f.status} onChange={(e) => setF({ ...f, status: e.target.value, page: 1 })}><option value="">{tx("Any status")}</option>{["queued", "running", "completed", "failed"].map((s) => <option key={s} value={s}>{human(s)}</option>)}</Select>
        </div>
        {error ? <ErrorNote error={error} retry={() => void refetch()} /> : !data ? <Loading /> : !data.items.length ? <Empty title={t("No reports found")} /> : (
          <>
            <DataTable rows={data.items} rowKey={(r) => r.id} columns={[
              { key: "t", head: t("Report"), className: "min-w-56", cell: (r) => <><TextLink href={`/reports/${r.id}`} className="font-medium">{r.title}</TextLink><div className="text-xs text-dim">{ts(r.category_label)}</div></> },
              { key: "s", head: t("Status"), cell: (r) => <><StatusBadge value={r.status} />{r.status === "running" && <div className="mt-0.5 text-xs text-dim">{human(r.stage)}</div>}</> },
              { key: "v", head: t("Verification"), cell: (r) => (r.status === "completed" ? <span className="flex flex-wrap gap-1"><StatusBadge value={r.verification_status} /><StatusBadge value={r.correlation_status} /></span> : "—") },
              { key: "x", head: t("Severity"), cell: (r) => (r.status === "completed" ? <SeverityBadge value={r.severity} /> : "—") },
              { key: "c", head: t("Created"), className: "whitespace-nowrap", cell: (r) => <>{dateTime(r.created_at)}<div className="text-xs text-dim">{r.created_by ?? t("Schedule")}</div></> },
              { key: "f", head: t("Files"), cell: (r) => <span className="flex flex-wrap gap-1.5">{r.files.map((x) => <a key={x.format} href={url(`/reports/${r.id}/files/${x.format}`)} download title={bytes(x.size)} className="flex items-center gap-1 rounded border border-line-2 px-1.5 py-0.5 text-xs hover:border-cyan"><Download className="size-3" aria-hidden />{x.format.toUpperCase()}</a>)}</span> },
              { key: "d", head: "", cell: (r) => can("reports.manage") && r.status !== "running" && <Button size="icon" variant="ghost" aria-label={t("Delete {0}", r.title)} onClick={() => { if (confirm(t("Delete the report \"{0}\" and its files?", r.title))) void run("del", () => api("DELETE", `/reports/${r.id}`), t("Report deleted")); }}><Trash2 className="size-4" /></Button> },
            ]} />
            <Pager page={f.page} size={data.size} total={data.total} onPage={(page) => setF({ ...f, page })} />
          </>
        )}
      </section>
    </>
  );
}
export default function Page() { return <Gate perm="reports.read"><View /></Gate>; }
