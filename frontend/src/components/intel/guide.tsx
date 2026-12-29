import { t, ts, tx } from "@/lib/i18n";
import Link from "next/link";
import { human, safeUrl, SEV } from "@/lib/format";
import type { Guide, Severity } from "@/lib/types";
import { ExtLink, Panel, SeverityBadge } from "../ui";

/** What the record is, in plain language, followed by what the source itself says. */
export function Overview({ guide, source, text }: { guide: Guide; source: string; text: string }) {
  return (
    <Panel title={t("What this is")}>
      <p className="text-[14px] leading-relaxed">{(guide.parts ?? [guide.summary]).map(ts).join(" ")}</p>
      {text && <div className="mt-3 border-l-2 border-line-2 pl-3"><p className="mb-1 text-xs text-dim">{tx("Description by {0}", source)}</p><p className="text-[13.5px] break-words whitespace-pre-wrap text-[#d5e6f2]">{text}</p></div>}
    </Panel>
  );
}

export function Actions({ guide }: { guide: Guide }) {
  if (!guide.actions.length) return null;
  return (
    <Panel title={t("Recommended actions")}>
      <ol className="space-y-3">
        {guide.actions.map((a, i) => (
          <li key={a.action} className="flex gap-3">
            <span className="grid size-6 shrink-0 place-items-center rounded-full border text-xs font-semibold" style={{ borderColor: SEV[a.priority], color: SEV[a.priority] }}>{i + 1}</span>
            <div className="min-w-0 flex-1"><p className="text-[13.5px] break-words">{ts(a.action)}</p><p className="mt-0.5 text-xs text-dim">{tx("Why: {0}", ts(a.why))}</p></div>
            <span className="shrink-0"><SeverityBadge value={a.priority} /></span>
          </li>
        ))}
      </ol>
      <p className="mt-3 border-t border-line pt-2 text-xs text-dim">{tx("Derived from the recorded facts by fixed rules. Check them against your own environment.")}</p>
    </Panel>
  );
}

export function Sections({ guide }: { guide: Guide }) {
  return guide.sections.map((s) => {
    const body = (
      <>
        {s.note && <p className="mb-2 text-xs break-words text-dim">{ts(s.note)}</p>}
        <dl className="divide-y divide-line/60 text-[13.5px]">
          {s.items.map((x, i) => <div key={x.label + i} className="grid gap-x-4 py-2 first:pt-0 last:pb-0 sm:grid-cols-[190px_minmax(0,1fr)]"><dt className="text-soft">{ts(x.label)}</dt><dd className="break-words whitespace-pre-wrap">{ts(x.text)}</dd></div>)}
        </dl>
      </>
    );
    return s.title.startsWith("For developers")
      ? <details key={s.title} className="panel px-4 py-3"><summary className="cursor-pointer text-[14px] font-medium">{ts(s.title)}</summary><div className="mt-3">{body}</div></details>
      : <Panel key={s.title} title={ts(s.title)}>{body}</Panel>;
  });
}

export function Related({ guide, show }: { guide: Guide; show: (type: string, title: string) => string }) {
  if (!guide.related.length) return null;
  return (
    <Panel title={t("Related records")}>
      <p className="mb-2 text-xs text-dim">{ts(guide.related_note)}</p>
      <ul className="space-y-1">
        {guide.related.map((r) => (
          <li key={r.path}><Link href={r.path} className="flex items-start gap-2 rounded px-1.5 py-1 hover:bg-panel-2"><span className="mt-1.5 size-2 shrink-0 rounded-full" style={{ background: SEV[r.severity as Severity] }} /><span className="min-w-0"><span className="block text-[13.5px] break-words">{show(r.type, r.title)}</span><span className="block text-xs text-dim">{human(r.type)}. {ts(r.note)}</span></span></Link></li>
        ))}
      </ul>
    </Panel>
  );
}

export function References({ guide }: { guide: Guide }) {
  if (!guide.references.length) return null;
  return (
    <Panel title={t("References ({0})", guide.references.length)}>
      <ul className="max-h-[520px] space-y-2.5 overflow-y-auto text-[13px]">
        {guide.references.map((r) => <li key={r.url}><ExtLink href={safeUrl(r.url)}>{r.label}</ExtLink>{r.note && <p className="text-xs text-soft">{ts(r.note)}</p>}<p className="truncate text-[11px] text-dim" title={r.url}>{r.url}</p></li>)}
      </ul>
    </Panel>
  );
}
