import { t } from "@/lib/i18n";
import { cn, safeUrl } from "@/lib/format";
import type { Block, Dossier } from "@/lib/types";
import { ExtLink, Panel } from "../ui";

/** Text with **bold** marks, as the report files use them. */
export function Rich({ text }: { text: string }) {
  return <>{text.split(/\*\*(.+?)\*\*/g).map((x, i) => (i % 2 ? <strong key={i} className="font-semibold text-white">{x}</strong> : x))}</>;
}

function Rows({ head, rows }: { head: string[]; rows: string[][] }) {
  return (
    <div className="max-h-[420px] overflow-auto rounded border border-line" tabIndex={0} role="region" aria-label={head.join(", ")}>
      <table className="w-full text-left text-[13px]">
        <thead className="sticky top-0 bg-panel text-xs text-soft"><tr>{head.map((h, i) => <th key={i} scope="col" className="px-3 py-2 font-medium">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i} className="border-t border-line align-top">{r.map((c, j) => <td key={j} className={cn("px-3 py-1.5", c.length > 16 ? "[overflow-wrap:anywhere]" : "whitespace-nowrap")}>{c}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

function Part({ b }: { b: Block }) {
  switch (b[0]) {
    case "h2": return <h3 className="pt-1 text-sm font-semibold text-cyan">{b[1]}</h3>;
    case "p": return <p className="text-[13.5px]"><Rich text={b[1]} /></p>;
    case "note": return <p className="text-xs text-dim">{b[1]}</p>;
    case "ul": return <ul className="list-disc space-y-1 pl-5 text-[13.5px]">{b[1].map((x, i) => <li key={i}><Rich text={x} /></li>)}</ul>;
    case "chips": return <ul className="flex flex-wrap gap-1.5 text-xs">{b[1].map((x, i) => <li key={i} className="rounded border border-line-2 px-2 py-0.5">{x}</li>)}</ul>;
    case "quote": return <figure><figcaption className="mb-1 text-xs text-dim">{b[1]}</figcaption><blockquote className="text-[13px] text-soft">{b[2]}</blockquote></figure>;
    case "table": return <Rows head={b[1]} rows={b[2]} />;
    case "flow": return <figure><ol className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">{b[1].map(([title, text], i) => <li key={i} className="rounded border border-line-2 px-3 py-2 text-xs"><span className="block font-semibold text-cyan">{i + 1}. {title}</span><span className="text-soft">{text}</span></li>)}</ol><figcaption className="mt-1.5 text-xs text-dim">{b[2]}</figcaption></figure>;
    default: {
      const max = Math.max(...b[1].map((r) => r[1]), 1);
      return <figure><ul className="space-y-1.5 text-[13px]">{b[1].map(([k, n], i) => <li key={i} className="grid grid-cols-[minmax(90px,180px)_minmax(0,1fr)_44px] items-center gap-3"><span className="truncate text-soft" title={k}>{k}</span><span className="h-2 rounded bg-line" aria-hidden><span className="block h-2 rounded bg-cyan" style={{ width: `${(n / max) * 100}%` }} /></span><span className="text-right tabular-nums">{n}</span></li>)}</ul><figcaption className="mt-1.5 text-xs text-dim">{b[2]}</figcaption></figure>;
    }
  }
}

/** Everything the report says about one subject, in the order of the PDF. */
export function DossierView({ d, prefix }: { d: Dossier; prefix: boolean }) {
  const name = (title: string) => (prefix ? `${d.name}: ${title}` : title);
  return (
    <>
      <Panel title={d.name}>
        <dl className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-5">{d.kpis.map(([v, k]) => <div key={k} className="flex flex-col-reverse rounded border border-line px-3 py-2 text-center"><dt className="text-xs text-soft">{k}</dt><dd className="text-lg font-semibold text-cyan">{v}</dd></div>)}</dl>
        <dl className="text-[13px]">{d.assessment.map(([k, v]) => <div key={k} className="grid gap-x-3 border-t border-line py-1.5 sm:grid-cols-[180px_minmax(0,1fr)]"><dt className="text-soft">{k}</dt><dd>{v}</dd></div>)}</dl>
      </Panel>
      {d.chapters.map((c, i) => <Panel key={i} title={name(c.title)}><div className="space-y-3">{c.blocks.map((b, i) => <Part key={i} b={b} />)}</div></Panel>)}
      {d.references.length > 0 && <Panel title={name(t("References"))}><ul className="max-h-72 space-y-1 overflow-y-auto text-[13px]">{d.references.map((r, i) => safeUrl(r.url) && <li key={i} className="[overflow-wrap:anywhere]"><ExtLink href={safeUrl(r.url)}>{r.title || r.url}</ExtLink></li>)}</ul></Panel>}
    </>
  );
}
