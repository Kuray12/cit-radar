"use client";

import { Download, FileSpreadsheet, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { useToast } from "@/components/providers";
import { Badge, Button, buttonClass, Dialog } from "@/components/ui";
import { sendFile, url } from "@/lib/api";
import { cn, num } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import { t, tx } from "@/lib/i18n";
import type { ImportResult } from "@/lib/types";

const PROBLEM: Record<string, string> = {
  name: t("The asset name is missing or too short"), version: t("The version is missing or too long"), long: t("The model is too long"), repeated: t("Same name and model as a row above"),
  date: t("Excel turned the version into a date. Format the column as Text and type the version again"),
};
const ACTION = { new: [t("New"), "var(--color-healthy)"], update: [t("Update"), "var(--color-cyan)"], same: [t("Unchanged"), "var(--color-soft)"], error: [t("Skipped"), "var(--color-critical)"] } as const;

export function ImportDialog({ customer, onClose }: { customer: { id: number; name: string }; onClose: () => void }) {
  const toast = useToast();
  const { busy, run } = useAction("assets", "customers", "asset-alerts");
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<ImportResult | null>(null);
  const [reading, setReading] = useState(false);
  const [over, setOver] = useState(false);
  const path = `/customers/${customer.id}/assets/import`;
  const read = async (f: File | undefined) => {
    if (!f) return;
    setReading(true); setPreview(null); setFile(f);
    try { setPreview(await sendFile<ImportResult>(path, f)); } catch (e) { toast(e as Error); setFile(null); }
    setReading(false);
    if (input.current) input.current.value = "";
  };
  const n = preview ? preview.counts.new + preview.counts.update : 0;
  const save = () => { if (file) void run("save", () => sendFile<ImportResult>(path, file, { save: true }), t("{0} assets imported. They are being compared with the threat data.", num(n))).then((ok) => { if (ok) onClose(); }); };
  return (
    <Dialog open wide onClose={onClose} title={t("Import assets from Excel or CSV")} description={customer.name}>
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 text-[13px] text-soft">
          <p>{tx("Columns: Asset name, Model (optional) and Version. Up to 1,000 rows.")}</p>
          <a href={url("/assets/import/template")} download className={buttonClass()}><Download className="size-4" aria-hidden />{tx("Download template")}</a>
        </div>
        <input ref={input} type="file" accept=".xlsx,.csv" className="sr-only" tabIndex={-1} aria-label={t("Choose a file")} onChange={(e) => void read(e.target.files?.[0])} />
        <button type="button" disabled={reading} onClick={() => input.current?.click()} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); void read(e.dataTransfer.files[0]); }}
          className={cn("flex w-full flex-col items-center gap-2 rounded-lg border border-dashed px-4 text-[13px] transition-colors hover:border-cyan hover:text-cyan", preview ? "py-3" : "py-9", over ? "border-cyan text-cyan" : "border-line-2 text-soft")}>
          {file ? <FileSpreadsheet className="size-6 text-cyan" aria-hidden /> : <Upload className="size-6" aria-hidden />}
          {reading ? tx("Reading the file") : file ? <span className="break-all">{file.name}. {tx("Choose another file")}</span> : tx("Drop a file here or click to choose one")}
        </button>
        {preview && <>
          <div className="flex flex-wrap gap-1.5">{(["new", "update", "same", "error"] as const).map((k) => preview.counts[k] > 0 && <Badge key={k} color={ACTION[k][1]}>{ACTION[k][0]}: {num(preview.counts[k])}</Badge>)}</div>
          <div className="max-h-[45vh] overflow-auto rounded-md border border-line">
            <table className="w-full text-[13px]">
              <thead className="sticky top-0 bg-panel text-left text-xs text-dim"><tr>{[t("Row"), t("Asset name"), t("Version"), t("Compared with"), t("Result")].map((h) => <th key={h} scope="col" className="px-2.5 py-2 font-medium whitespace-nowrap">{h}</th>)}</tr></thead>
              <tbody>{preview.rows.map((r) => (
                <tr key={r.row} className="border-t border-line/50 align-top">
                  <td className="px-2.5 py-2 text-dim tabular-nums">{r.row}</td>
                  <td className="min-w-32 px-2.5 py-2 break-words">{r.name || "—"}{r.model && <span className="block text-xs text-dim">{r.model}</span>}</td>
                  <td className="px-2.5 py-2 break-all">{r.old_version && <span className="block text-xs text-dim line-through">{r.old_version}</span>}{r.version || "—"}{r.warning === "number" && <span className="block min-w-32 text-xs break-normal text-medium">{tx("Stored as a number: check that no zero is missing at the end")}</span>}</td>
                  <td className="px-2.5 py-2">{r.products.join(", ") || (r.action !== "error" ? <span className="text-medium">{tx("Not recognised")}</span> : "—")}</td>
                  <td className="px-2.5 py-2"><Badge color={ACTION[r.action][1]}>{ACTION[r.action][0]}</Badge>{r.problem && <span className="mt-1 block min-w-36 text-xs text-soft">{PROBLEM[r.problem]}</span>}</td>
                </tr>))}</tbody>
            </table>
          </div>
          <p className="text-xs text-dim">{tx("An asset with the same name and model gets the new version. Products that are not recognised can be chosen later by editing the asset.")}</p>
        </>}
        <div className="flex justify-end gap-2"><Button onClick={onClose}>{tx("Cancel")}</Button><Button variant="primary" disabled={!n} busy={busy === "save"} onClick={save}>{n ? tx("Import {0} assets", num(n)) : tx("Import")}</Button></div>
      </div>
    </Dialog>
  );
}
