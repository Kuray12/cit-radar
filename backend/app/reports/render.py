"""PDF, DOCX and JSON output. One block list feeds both document formats, so they always say the same."""

import hashlib
import io
import json
import re
import textwrap
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

import matplotlib

matplotlib.use("Agg")
import itertools

import matplotlib.pyplot as plt
from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_ROW_HEIGHT_RULE
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.opc.constants import RELATIONSHIP_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Mm, Pt, RGBColor
from matplotlib.dates import AutoDateLocator, num2date
from matplotlib.ticker import FuncFormatter
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    HRFlowable,
    Image,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from app.config import APP_NAME
from app.ingest.base import parse_dt, printable
from app.models import ReportFile
from app.reports.dossier import IOC_TYPES
from app.reports.lang import country, country_by_name, day, num, tr

ASSETS = Path(__file__).parent / "assets"
_FONTS = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
# Colours of the CLARUS logo: blue and yellow, with a dark blue for headings and table heads.
NAVY, CYAN, BLUE, YELLOW, INK, MUTED = "#0a3556", "#0080c6", "#0069a8", "#ffcb31", "#14202e", "#5b6b7d"
CLARUS, COVER, BRAND = ASSETS / "logo-clarus.png", ASSETS / "cover.jpg", f"CLARUS {APP_NAME}"  # brand/cover.py draws the cover
SEV = {"critical": "#d92d3a", "high": "#e8710a", "medium": "#c79a00", "low": "#1c7ed6", "info": "#0891b2", "unrated": "#6b7280"}
MIME = {"pdf": "application/pdf", "json": "application/json",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}  # fmt: skip

pdfmetrics.registerFont(TTFont("Body", str(_FONTS / "DejaVuSans.ttf")))
pdfmetrics.registerFont(TTFont("Body-Bold", str(_FONTS / "DejaVuSans-Bold.ttf")))
pdfmetrics.registerFont(TTFont("Body-Italic", str(_FONTS / "DejaVuSans-Oblique.ttf")))
pdfmetrics.registerFontFamily("Body", normal="Body", bold="Body-Bold", italic="Body-Italic", boldItalic="Body-Bold")

T = {  # English, Indonesian
    "toc": ("Table of Contents", "Daftar Isi"), "exec": ("Executive Summary", "Ringkasan Eksekutif"),
    "scope": ("Scope and Methodology", "Ruang Lingkup dan Metodologi"),
    "landscape": ("Threat Landscape Overview", "Gambaran Lanskap Ancaman"),
    "vulnerabilities": ("Critical Vulnerabilities", "Kerentanan Kritis"), "kev": ("CISA KEV Analysis", "Analisis CISA KEV"),
    "ransomware": ("Ransomware Intelligence", "Intelijen Ransomware"), "phishing": ("Phishing Intelligence", "Intelijen Phishing"),
    "incidents": ("Cyber Attack Analysis", "Analisis Serangan Siber"), "actors": ("Threat Actor Analysis", "Analisis Threat Actor"),
    "campaigns": ("Campaign Analysis", "Analisis Campaign"), "iocs": ("IOC Findings", "Temuan IOC"),
    "malware": ("Malware and Tools", "Malware dan Tool"), "news": ("Related News", "Berita Terkait"),
    "subject": ("Subject of the Investigation", "Subjek Investigasi"), "subjects": ("Subject", "Subjek"),
    "timeline": ("Timeline", "Linimasa"), "date": ("Date", "Tanggal"), "event": ("Event", "Peristiwa"),
    "graph": ("Correlation Graph", "Graf Korelasi"),
    "dates": ("Evidence dates", "Rentang bukti"),
    "graphnote": ("Numbers are finding IDs. A dotted line is a low-confidence link.",
                  "Angka adalah ID temuan. Garis putus-putus adalah relasi berkeyakinan rendah."),
    "answer": ("Answer", "Jawaban"), "result": ("Result", "Hasil"), "chain": ("Chain of evidence", "Rantai bukti"),
    "linked": ("Linked", "Terhubung"), "shown": ("In this report", "Di laporan ini"), "record": ("Record type", "Jenis catatan"),
    "notlinked": ("No linked record: ", "Tidak ada catatan terhubung: "),
    "imethod": (
        "Configured connectors were queried live for the subject, and their answers were normalized and stored with the source record. Relationships were then followed two steps out from the subject. Only relationships with a recorded evidence basis are used, and tools shared by many actors are not used as a bridge. Severity describes potential impact. Confidence describes the strength of evidence. The two are assessed separately.",
        "Konektor yang terpasang ditanya langsung tentang subjek, lalu jawabannya dinormalisasi dan disimpan bersama catatan sumbernya. Relasi kemudian ditelusuri dua langkah dari subjek. Hanya relasi dengan dasar bukti tercatat yang dipakai, dan tool yang dipakai banyak aktor tidak dijadikan jembatan. Tingkat keparahan menggambarkan potensi dampak. Keyakinan menggambarkan kekuatan bukti. Keduanya dinilai terpisah."),
    "customer": ("Customer", "Customer"), "assets": ("Assets", "Aset"),
    "cmethod": (
        "The product and version of every registered asset were compared with the affected ranges in the stored CVE records. An asset counts as affected only when such a range contains its version. Actors, campaigns, incidents and news follow from relationships with a recorded evidence basis to those CVEs. Alerts that were resolved are left out. Configuration, compensating controls and network exposure were not checked. Severity and confidence are assessed separately.",
        "Produk dan versi setiap aset terdaftar dibandingkan dengan rentang terdampak di data CVE tersimpan. Aset dihitung terdampak hanya jika versinya masuk rentang tersebut. Aktor, campaign, insiden, dan berita dikaitkan lewat relasi dengan dasar bukti tercatat ke CVE itu. Alert yang sudah selesai tidak dimasukkan. Konfigurasi, kontrol pengganti, dan paparan jaringan tidak diperiksa. Tingkat keparahan dan keyakinan dinilai terpisah."),
    "correlation": ("Intelligence Correlation", "Korelasi Intelijen"), "risk": ("Risk Assessment", "Penilaian Risiko"),
    "trends": ("Threat Trends", "Tren Ancaman"), "ai": ("AI Analysis", "Analisis AI"),
    "recs": ("Recommendations", "Rekomendasi"), "appendix": ("Technical Appendix", "Lampiran Teknis"),
    "refs": ("References and Evidence", "Referensi dan Bukti"),
    "changes": ("Changes since the previous report", "Perubahan sejak Laporan Sebelumnya"), "before": ("Previous", "Sebelumnya"), "nowc": ("This report", "Laporan ini"),
    "changesp": ("The previous report about this subject was generated on {d}. The sources have supplied new or revised data since then.",
                 "Laporan sebelumnya tentang subjek ini dibuat pada {d}. Sejak itu sumber mengirim data baru atau memperbarui data lama."),
    "assess": ("Threat Assessment", "Penilaian Tingkat Ancaman"), "aspect": ("Aspect", "Aspek"), "rating": ("Assessment", "Penilaian"),
    "deadline": ("Deadline", "Tenggat"), "due_critical": ("24–72 hours", "24–72 jam"), "due_high": ("7 days", "7 hari"), "due_medium": ("30 days", "30 hari"), "due_low": ("Next maintenance", "Pemeliharaan berikutnya"),
    "plan": ("The deadlines are suggestions by CIT RADAR. Adjust them to the policy and exposure of your organization.", "Tenggat adalah saran CIT RADAR. Sesuaikan dengan kebijakan dan tingkat paparan organisasi Anda."),
    "mitigation": ("Mitigation Recommendations", "Rekomendasi Mitigasi"), "list": ("Finding List", "Daftar Temuan"), "details": ("Finding Details", "Rincian Temuan"),
    "detail": ("Detail", "Keterangan"), "reports": ("External Reports", "Laporan Rujukan"),
    "records": ("Source Records", "Catatan Sumber"), "type": ("Type", "Tipe"), "indicator": ("Indicator", "Indikator"), "context": ("Context", "Konteks"),
    "figure": ("Figure", "Gambar"), "of": ("of", "dari"), "trendcap": ("New records per day range, logarithmic scale", "Catatan baru per rentang waktu, skala logaritmik"),
    "g_groups": ("Ransomware groups with the most claims", "Grup ransomware dengan klaim terbanyak"), "g_countries": ("Claimed victims by country", "Klaim korban per negara"),
    "g_sectors": ("Claimed victims by sector", "Klaim korban per sektor"), "g_brands": ("Imitated brands", "Merek yang ditiru"),
    "sc_severity": ("Severity", "Tingkat keparahan"), "sc_countries": ("Countries", "Negara"), "sc_sector": ("Sector", "Sektor"), "sc_sources": ("Sources", "Sumber"),
    "sc_detail": ("Detail level", "Tingkat rincian"), "sc_focus": ("Focus", "Fokus"), "v_summary": ("Summary", "Ringkas"), "v_standard": ("Standard", "Standar"), "v_detailed": ("Detailed", "Rinci"),
    "closing": ("This report is classified {c}. Distribution is limited to authorized recipients.", "Laporan ini diklasifikasikan {c}. Distribusi terbatas untuk pihak yang berwenang."),
    "none": ("No record in the selected scope matches this section.", "Tidak ada catatan yang cocok dengan ruang lingkup untuk bagian ini."),
    "period": ("Period", "Periode"), "generated": ("Generated", "Dibuat"), "by": ("Prepared by", "Dibuat oleh"),
    "verification": ("Verification", "Verifikasi"), "metric": ("Metric", "Metrik"), "current": ("Current", "Periode ini"),
    "previous": ("Previous", "Sebelumnya"), "change": ("Change", "Perubahan"), "finding": ("Finding", "Temuan"),
    "severity": ("Severity", "Keparahan"), "confidence": ("Confidence", "Keyakinan"), "status": ("Validation", "Validasi"),
    "source": ("Source", "Sumber"), "first": ("First seen", "Pertama terlihat"), "updated": ("Last updated", "Terakhir diperbarui"),
    "rel": ("Relationship", "Relasi"), "basis": ("Evidence basis", "Dasar bukti"), "likelihood": ("Likelihood", "Kemungkinan"),
    "impact": ("Impact", "Dampak"), "riskl": ("Risk", "Risiko"), "priority": ("Priority", "Prioritas"), "page": ("Page", "Halaman"),
    "method": (
        "Records were selected from the CIT RADAR database for the period, normalized, deduplicated, correlated through explicit evidence rules and checked against stored source records and original links. Severity describes potential impact. Confidence describes the strength of evidence. The two are rated separately.",
        "Catatan dipilih dari basis data CIT RADAR untuk periode ini, dinormalisasi, dideduplikasi, dikorelasikan lewat aturan bukti yang eksplisit, lalu dicocokkan dengan catatan sumber dan tautan aslinya. Tingkat keparahan menggambarkan potensi dampak. Keyakinan menggambarkan kekuatan bukti. Keduanya dinilai terpisah."),
    "claims": ("Leak-site posts are claims by criminals. They are not verified incidents.",
               "Postingan leak site adalah klaim pelaku kejahatan, bukan insiden yang terverifikasi."),
    "scores": ("Activity scores are CIT RADAR scores derived from the listed components. They are not ratings by a source.",
               "Skor aktivitas adalah skor CIT RADAR yang diturunkan dari komponen yang tercantum, bukan penilaian dari sumber."),
}  # fmt: skip


# ----------------------------------------------------------------------- charts
def _png(fig) -> bytes:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=170, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return buf.getvalue()


def _axes(size=(7.2, 2.7)):
    fig, ax = plt.subplots(figsize=size)
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color("#c5ced8")
    ax.tick_params(colors=MUTED, labelsize=8)
    return fig, ax


def chart_trend(stats: dict[str, Any], t: dict[str, str], lang: str) -> bytes:
    fig, ax = _axes()
    series = [("vulnerabilities", BLUE, "CVE"), ("ransomware", SEV["critical"], "Ransomware"),
              ("phishing", SEV["medium"], "Phishing"), ("incidents", "#0d9488", "Insiden" if lang == "id" else "Cyber Attack")]  # fmt: skip
    for key, color, name in series:
        pts = stats[key]["series"]
        ax.plot([parse_dt(p["t"]) for p in pts], [p["v"] for p in pts], color=color, lw=1.8, label=name)
    ax.set_yscale("symlog", linthresh=10)  # categories differ by orders of magnitude
    ax.grid(axis="y", color="#e6ebf0", lw=0.7)
    ax.legend(ncol=4, fontsize=8, frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.18))
    locator = AutoDateLocator(maxticks=8)
    ax.xaxis.set_major_locator(locator)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _pos: day(num2date(x), lang)[:6]))
    return _png(fig)


def chart_donut(rows: list[list]) -> bytes:
    fig, ax = plt.subplots(figsize=(6.4, 2.9))
    palette = [BLUE, CYAN, SEV["high"], "#7c4dcc", SEV["critical"], "#0d9488", MUTED]
    total = sum(r[1] for r in rows)
    ax.pie([r[1] for r in rows], colors=palette[: len(rows)], startangle=90, counterclock=False, wedgeprops={"width": 0.42, "edgecolor": "white", "linewidth": 1.5})
    ax.text(0, 0, f"{total}", ha="center", va="center", fontsize=15, weight="bold", color=NAVY)
    ax.legend([f"{k}  {v} ({v / total:.0%})" for k, v in rows], loc="center left", bbox_to_anchor=(1.02, 0.5), fontsize=9, frameon=False)
    return _png(fig)


def chart_flow(steps: list[list[str]], per_row: int = 4) -> bytes:
    """Boxes from left to right, then back, so that neighbouring steps stay next to each other."""
    n = -(-len(steps) // per_row)
    fig, ax = plt.subplots(figsize=(8.8, 1.32 * n + 0.1))
    ax.axis("off")
    ax.set_xlim(0, per_row)
    ax.set_ylim(-n, 0.02)
    spots = []
    for k in range(len(steps)):
        r, c = divmod(k, per_row)
        spots.append(((c if r % 2 == 0 else per_row - 1 - c) + 0.5, -r - 0.5))
    for (x0, y0), (x1, y1) in itertools.pairwise(spots):
        side = 0.43 * (1 if x1 > x0 else -1)
        start, end = ((x0 + side, y0), (x1 - side, y1)) if y0 == y1 else ((x0, y0 - 0.36), (x1, y1 + 0.36))
        ax.annotate("", xy=end, xytext=start, arrowprops={"arrowstyle": "-|>", "color": CYAN, "lw": 1.4})
    for k, ((title, text), (x, y)) in enumerate(zip(steps, spots, strict=True), 1):
        ax.add_patch(plt.matplotlib.patches.FancyBboxPatch((x - 0.41, y - 0.35), 0.82, 0.7, boxstyle="round,pad=0.01,rounding_size=0.05", facecolor="#eef6fb", edgecolor=BLUE, linewidth=1.1))
        ax.text(x, y + 0.2, f"{k}. {title}", ha="center", va="center", fontsize=7.1 if len(title) < 18 else 6.3, weight="bold", color=NAVY)
        body = textwrap.wrap(text, 25)
        ax.text(x, y - 0.1, "\n".join(body[:3]) + ("…" if len(body) > 3 else ""), ha="center", va="center", fontsize=6.6, color=INK, linespacing=1.25)
    return _png(fig)


def chart_bars(rows: list[list], color: str) -> bytes:
    rows = rows[::-1]
    fig, ax = _axes((7.2, 0.6 + 0.3 * len(rows)))
    bars = ax.barh([str(r[0])[:34] for r in rows], [r[1] for r in rows], color=color, height=0.62)
    ax.bar_label(bars, padding=3, fontsize=8, color=INK)
    ax.xaxis.set_visible(False)
    ax.spines["bottom"].set_visible(False)
    return _png(fig)


_NODE = {"vulnerability": BLUE, "advisory": "#5b8def", "actor": SEV["critical"], "ransomware_group": "#b3261e", "malware": "#7c4dcc",
         "campaign": SEV["high"], "ioc": "#0d9488", "victim": "#8a6d3b", "phishing": SEV["medium"], "incident": "#b8488f",
         "news": MUTED}  # fmt: skip


def chart_graph(findings: list[dict[str, Any]], lang: str, limit: int = 36) -> bytes:
    """Tree from left to right: the subject, records linked to it, and records linked to those."""
    seeds = [f for f in findings if not f["link"]["hops"]][:4]
    near = [f for f in findings if f["link"]["hops"] == 1]
    kids: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in findings:
        if f["link"]["hops"] == 2:
            step = f["link"]["path"][-1]
            kids.setdefault((step["from_type"], step["from"]), []).append(f)

    def node(f: dict[str, Any]) -> tuple[str, str]:
        return f["link"]["path"][-1]["to_type"], f["link"]["path"][-1]["to"]

    near.sort(key=lambda f: (node(f) not in kids, f["type"], f["id"]))
    rows, shown = [], near[:limit]
    room = limit - len(shown)
    for f in shown:
        mine = kids.get(node(f), [])
        extra = min(max(len(mine) - 1, 0), max(room, 0))
        room -= extra
        rows.append((f, mine[: extra + 1]))
    height = sum(max(len(c), 1) for _f, c in rows)
    fig, ax = plt.subplots(figsize=(8.6, max(0.225 * height + 0.6, 1.8)))
    ax.axis("off")
    ax.set_xlim(-0.05, 3.5)
    ax.set_ylim(height - 0.2, -0.9)
    mid = (height - 1) / 2

    def edge(x0: float, y0: float, x1: float, y1: float, step: dict[str, Any]) -> None:
        ax.plot([x0, x1 - 0.18, x1], [y0, y1, y1], color="#b9c5d1", lw=0.9, ls=":" if step["confidence"] == "low" else "-", zorder=1)

    def dot(x: float, y: float, f: dict[str, Any], width: int) -> None:
        text = f"{f['id'].replace('F-', '')}  {node(f)[1]}"
        ax.scatter([x], [y], s=34, color=_NODE.get(f["type"], MUTED), zorder=3)
        ax.text(x + 0.05, y, text[:width] + ("…" if len(text) > width else ""), fontsize=7, va="center", color=INK, zorder=4,
                bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.8})  # fmt: skip

    y = 0.0
    for f, children in rows:
        n = max(len(children), 1)
        here = y + (n - 1) / 2
        edge(0.62, mid, 1.05, here, f["link"]["path"][-1])
        for k, child in enumerate(children):
            edge(2.15, here, 2.4, y + k, child["link"]["path"][-1])
            ax.plot([1.1, 2.15], [here, here], color="#b9c5d1", lw=0.9, zorder=1)
            dot(2.4, y + k, child, 40)
        dot(1.05, here, f, 38)
        y += n
    title = "\n".join(dict.fromkeys("\n".join(textwrap.wrap(f["title"], 20)[:3]) for f in seeds))
    ax.text(0.3, mid, title, fontsize=7.6, weight="bold", ha="center", va="center", color="white", zorder=5,
            bbox={"facecolor": NAVY, "edgecolor": CYAN, "linewidth": 1.4, "boxstyle": "round,pad=0.6"})  # fmt: skip
    used = [k for k in _NODE if any(f["type"] == k for r, c in rows for f in (r, *c))]
    ax.legend([plt.Line2D([], [], marker="o", ls="", color=_NODE[k], markersize=5) for k in used],
              [tr(k, lang) for k in used], loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=6, fontsize=7, frameon=False)  # fmt: skip
    return _png(fig)


# ----------------------------------------------------------------------- block model
def _case_blocks(content: dict[str, Any], t: dict[str, str]) -> list[tuple]:
    """How the subject connects to other records, and what each connector answered."""
    case, findings, lang, out = content.get("investigation") or content["customer"], content["findings"], content["meta"]["language"], []
    if case["timeline"]:
        out += [("h1", t["timeline"]), ("table", [t["date"], t["event"], t["finding"]],
                 [[day(e["date"], lang), tr(e["event"], lang), f"{e['title'][:110]} ({e['finding']})"] for e in case["timeline"]], [26, 48, 100])]  # fmt: skip
    if case["linked"]:
        out += [("h1", t["correlation"]), ("table", [t["record"], t["linked"], t["shown"]],
                 [[tr(k, lang, cap=True), str(v["linked"]), str(v["shown"])] for k, v in case["linked"].items()], [80, 47, 47]),
                ("chart", chart_graph(findings, lang), f"{t['graph']}. {t['graphnote']}", 185)]  # fmt: skip
    return out


def _period_head(content: dict[str, Any], t: dict[str, str]) -> list[tuple]:
    stats, lang = content["statistics"], content["meta"]["language"]
    labels = {"vulnerabilities": "CVE", "ransomware": "Ransomware", "phishing": "Phishing", "incidents": tr("incident", lang, cap=True) if lang == "id" else "Cyber Attack"}

    def change(v: float | None) -> str:
        return "—" if v is None else ("+" if v > 0 else "") + num(round(v, 1), lang) + "%"

    return [("h1", t["landscape"]), ("table", [t["metric"], t["current"], t["previous"], t["change"]],
             [[labels[k], num(stats[k]["current"], lang), "—" if stats[k]["previous"] is None else num(stats[k]["previous"], lang), change(stats[k]["change_pct"])] for k in labels]
             + [["CISA KEV", str(stats["kev_added"]), "—", "—"]], [60, 38, 38, 38]),
            ("chart", chart_trend(stats, t, lang), t["trendcap"])]  # fmt: skip


_FIGURES = {
    "aliases": ("Aliases", "Alias"), "since": ("Active since", "Aktif sejak"), "techniques": ("MITRE techniques", "Teknik MITRE"),
    "malware": ("Malware and tools", "Malware dan tool"), "vulnerabilities": ("Vulnerabilities", "Kerentanan"),
    "campaigns": ("Campaigns", "Campaign"), "iocs": ("Indicators (IOC)", "Indikator (IOC)"), "claims": ("Leak-site claims", "Klaim leak site"),
    "score": ("Risk score", "Skor risiko"), "assets": ("Assets", "Aset"), "affected_assets": ("Affected assets", "Aset terdampak"), "cves": ("Affecting CVEs", "CVE yang berdampak"), "critical": ("Critical CVEs", "CVE kritis"),
    "kev": ("Under active attack", "Sedang dieksploitasi"), "actors": ("Linked actors", "Aktor terkait"), "check": ("Needs a check", "Perlu dicek"),
}  # fmt: skip


def _changes(content: dict[str, Any], t: dict[str, str]) -> list[tuple]:
    """Figures that differ from the previous report about the same subject."""
    changes = (content.get("investigation") or content.get("customer") or {}).get("changes")
    if not changes or not changes["rows"]:
        return []
    lang, dossiers = content["meta"]["language"], content["dossiers"]

    def show(v: Any) -> str:
        return num(v, lang) if isinstance(v, int) else v or "—"

    rows = [[(f"{dossiers[r['subject']]['name']}: " if len(dossiers) > 1 else "") + _FIGURES[r["figure"]][lang == "id"], show(r["before"]), show(r["now"])] for r in changes["rows"]]
    return [("h2", t["changes"]), ("p", t["changesp"].format(d=day(changes["at"], lang, LOCAL))), ("table", [t["aspect"], t["before"], t["nowc"]], rows, [80, 47, 47])]


def _scope(content: dict[str, Any], t: dict[str, str]) -> list[tuple]:
    meta, case, lang, who = content["meta"], content.get("investigation"), content["meta"]["language"], content.get("customer")

    def show(k: str, v: Any) -> str:
        if k == "countries":
            return ", ".join(country(c, lang) for c in v)
        return ", ".join(tr(x, lang) for x in v) if isinstance(v, list) else t.get(f"v_{v}", tr(v, lang))

    rows = [[t["dates" if case or who else "period"], f"{day(meta['start'], lang)} – {day(meta['end'], lang)}"]]
    if case:
        rows.insert(0, [t["subjects"], ", ".join(f"{s['value']} ({tr(s['type'], lang)})" for s in case["subjects"])])
    if who:
        rows[:0] = [[t["customer"], who["name"]], [t["assets"], str(len(who["assets"]))]]
    rows += [[t.get(f"sc_{k}", k.capitalize()), show(k, v)] for k, v in content["scope"].items() if v]
    rows.append([t["source"], ", ".join(content["sources"]) or "—"])
    return [("h2", t["scope"]), ("p", t["imethod" if case else "cmethod" if who else "method"]), ("table", [t["aspect"], t["detail"]], rows, [40, 134])]


def _figure(b: list[Any]) -> tuple:
    """A chart described by data in a dossier, drawn for print."""
    kind, data, caption = b
    if kind == "bars":
        return "chart", chart_bars(data, BLUE), caption
    return ("chart", chart_donut(data), caption, 48) if kind == "donut" else ("chart", chart_flow(data), caption, 120)


def build_blocks(content: dict[str, Any]) -> list[tuple]:
    findings, lang = content["findings"], content["meta"]["language"]
    t = {k: v[int(lang == "id")] for k, v in T.items()}
    case, dossiers, ai = content.get("investigation") or content.get("customer"), content.get("dossiers") or [], content["ai"]
    out: list[tuple] = [("h1", t["exec"])] + [("p", x) for x in content["executive_summary"].split("\n\n") if x]
    for d in dossiers:
        if case:
            out += [("h2", t["assess"] + (f": {d['name']}" if len(dossiers) > 1 else "")), ("table", [t["aspect"], t["rating"]], d["assessment"], [50, 124])]
    top = [f for f in findings if f["severity"] in ("critical", "high")][:8] or findings[:8]
    if top and not (case and dossiers):
        out.append(("table", ["ID", t["finding"], t["severity"], t["confidence"], t["status"]],
                    [[f["id"], f["title"], ("sev", f["severity"]), tr(f["confidence"], lang), tr(f["validation_status"], lang)] for f in top], [14, 78, 22, 26, 34]))  # fmt: skip
    if not case:
        out += _period_head(content, t)
    for d in dossiers:
        for c in d["chapters"]:
            out.append(("h1", c["title"] if case and len(dossiers) == 1 else f"{d['name']}: {c['title']}"))
            out += [_figure(b) if b[0] in ("bars", "donut", "flow") else tuple(b) for b in c["blocks"]]
    if not case:
        out += _period_sections(content, t)
    if ai["used"]:
        out += [("h1", t["ai"]), ("md", ai["text"])]
    out.append(("h1", t["mitigation"]))
    if content["recommendations"]:
        out.append(("p", t["plan"]))
    out.append(("table", [t["priority"], t["recs"], t["deadline"]], [[("sev", r["priority"]), r["text"] + (f" ({', '.join(r['findings'][:12])})" if not case and r["findings"] else ""), t.get(f"due_{r['priority']}", "—")] for r in content["recommendations"]], [24, 118, 32])
               if content["recommendations"] else ("p", t["none"]))  # fmt: skip
    if case:
        out += _case_blocks(content, t)
    if content["risk"]:
        out += [("h1", t["risk"]), ("table", ["ID", t["finding"], t["likelihood"], t["impact"], t["riskl"]],
                 [[r["finding"], r["title"], f"{tr(r['likelihood'], lang)} ({r['basis'].replace('public exploit', tr('public exploit', lang))})", tr(r["impact"], lang), ("sev", r["risk"])] for r in content["risk"][:20]], [14, 68, 48, 22, 22])]  # fmt: skip
    out += [("h1", t["appendix"]), *_scope(content, t), *_changes(content, t)]
    if case and findings:
        out += [("h2", t["list"]), ("table", ["ID", t["finding"], t["record"], t["severity"], t["confidence"], t["status"]],
                 [[f["id"], f["title"][:150], tr(f["type"], lang), ("sev", f["severity"]), tr(f["confidence"], lang), tr(f["validation_status"], lang)] for f in findings], [14, 58, 28, 22, 24, 28])]  # fmt: skip
        if content["scope"].get("detail") == "detailed":
            out += [("h2", t["details"])] + [("finding", f, t) for f in findings if f["section"] != "subject"]
    out += _references(content, t)
    return _numbered(out, lang)


def _period_sections(content: dict[str, Any], t: dict[str, str]) -> list[tuple]:
    meta, stats, findings, lang, out = content["meta"], content["statistics"], content["findings"], content["meta"]["language"], []
    charts = {"ransomware": [("g_groups", "top_groups", SEV["critical"]), ("g_countries", "top_countries", BLUE), ("g_sectors", "top_sectors", CYAN)],
              "phishing": [("g_brands", "top_brands", SEV["medium"])]}  # fmt: skip
    for name in meta["sections"]:
        out.append(("h1", t[name]))
        if name in ("ransomware", "actors"):
            out.append(("note", t["claims" if name == "ransomware" else "scores"]))
        for title, key, color in charts.get(name, []):
            if stats.get(key) and not content["scope"].get("focus"):
                rows = [[tr(k, lang) if key == "top_sectors" else country_by_name(k, lang) if key == "top_countries" else k, n] for k, n in stats[key]]
                out.append(("chart", chart_bars(rows, color), t[title]))
        mine = [f for f in findings if f["section"] == name]
        if not mine:
            out.append(("p", t["none"]))
        elif name in ("iocs", "phishing"):
            rows = [[IOC_TYPES.get(f["facts"].get("ioc_type", ""), "PHISHING"), f["title"], str(f["facts"].get("malware") or f["facts"].get("brand") or f["facts"].get("threat_label") or "—")[:90],
                     tr(f["confidence"], lang), day(f["last_updated"], lang)] for f in mine]  # fmt: skip
            out.append(("table", [t["type"], t["indicator"], t["context"], t["confidence"], t["updated"]], rows, [22, 64, 36, 26, 26]))
        else:
            out += [("finding", f, t) for f in mine]
    rels = [(f, r) for f in findings for r in f["relationships"][:5]][:40]
    if rels:
        out += [("h1", t["correlation"]), ("table", [t["finding"], t["rel"], t["basis"], t["confidence"]],
                 [[f"{f['id']} {f['title'][:50]}", f"{tr(r['rel_type'], lang)} → {r['title'][:70]}" if r["direction"] == "out" else f"{r['title'][:70]} → {tr(r['rel_type'], lang)}",
                   tr(r["basis"], lang), tr(r["confidence"], lang)] for f, r in rels], [46, 54, 48, 26])]  # fmt: skip
    return out


def _references(content: dict[str, Any], t: dict[str, str]) -> list[tuple]:
    lang, seen, out = content["meta"]["language"], set(), [("h1", t["refs"])]
    for d in content.get("dossiers") or []:
        rows = [r for r in d["references"] if r["url"] not in seen and not seen.add(r["url"])]
        if rows:
            out.append(("h2", t["reports"] + (f": {d['name']}" if len(content["dossiers"]) > 1 else "")))
            out += [("ref", f"{r['title'][:180]}: " if r["title"] else "", r["url"]) for r in rows]
    records: dict[str, list[str]] = {}
    label: dict[str, str] = {}
    for f in content["findings"]:
        for e in f["evidence"]:
            if e["url"].startswith("http"):
                records.setdefault(e["url"], []).append(f["id"])
                label.setdefault(e["url"], f"{e['source']}, {day(e['retrieved_at'], lang)}")
    if records:
        out.append(("h2", t["records"]))
        for url, ids in records.items():
            ids = list(dict.fromkeys(ids))
            out.append(("ref", f"[{', '.join(ids[:4])}{' …' if len(ids) > 4 else ''}] {label[url]}: ", url))
    out.append(("note", t["closing"].format(c=content["meta"]["classification"])))
    return out


def _numbered(blocks: list[tuple], lang: str) -> list[tuple]:
    """Number chapters, sections and figures, as readers cite them."""
    out, one, two, fig = [], 0, 0, 0
    for b in blocks:
        if b[0] == "h1":
            one, two = one + 1, 0
            b = ("h1", f"{one}. {b[1]}")
        elif b[0] == "h2":
            two += 1
            b = ("h2", f"{one}.{two} {b[1]}")
        elif b[0] == "chart":
            fig += 1
            b = (b[0], b[1], f"{T['figure'][int(lang == 'id')]} {fig}. {b[2]}", *b[3:])
        elif b[0] == "table":
            rows = [[(*c, tr(c[1], lang, cap=True)) if isinstance(c, tuple) else c for c in r] for r in b[2]]
            b = (b[0], b[1], rows, *b[3:])
        out.append(b)
    return out


_SCORE = {"victims_30d": ("claims in 30 days", "klaim 30 hari"), "exploited_cves": ("exploited CVEs", "CVE dieksploitasi")}
_FACT_LABELS = {  # English, Indonesian
    "cvss_score": ("CVSS", "CVSS"), "epss_score": ("EPSS", "EPSS"), "is_kev": ("CISA KEV", "CISA KEV"), "has_exploit": ("Public exploit", "Exploit publik"), "cwes": ("CWE", "CWE"),
    "products": ("Products", "Produk"), "fixed_versions": ("Fixed versions", "Versi aman"), "kev_due_date": ("KEV due date", "Tenggat KEV"), "kev_ransomware_use": ("KEV ransomware use", "Dipakai ransomware (KEV)"),
    "group_name": ("Group", "Grup"), "country": ("Country", "Negara"), "sector": ("Sector", "Sektor"), "verification": ("Status", "Status"), "brand": ("Brand", "Merek"),
    "hosting_country": ("Hosting", "Hosting"), "malware": ("Malware", "Malware"), "threat_label": ("Threat", "Keterangan"), "kind": ("Type", "Jenis"), "records_affected": ("Records affected", "Data terdampak"),
    "activity_score": ("CIT RADAR score", "Skor CIT RADAR"), "aliases": ("Aliases", "Alias"), "attribution": ("Suspected origin", "Dugaan asal"),
    "attribution_confidence": ("Attribution confidence", "Keyakinan atribusi"), "ioc_type": ("Indicator type", "Tipe indikator"), "score_components": ("Score components", "Komponen skor"),
}  # fmt: skip


def fact_line(facts: dict[str, Any], lang: str = "en") -> str:
    parts = []
    for k, label in _FACT_LABELS.items():
        v = facts.get(k)
        if v in (None, "", [], {}, False):
            continue
        if k == "epss_score":
            v = num(round(v * 100, 1), lang) + "%"
        elif isinstance(v, bool):
            v = tr("Yes", lang)
        elif isinstance(v, dict):
            v = ", ".join(f"{_SCORE.get(a, (tr(a, lang),) * 2)[int(lang == 'id')]} {num(b, lang) if isinstance(b, int | float) else b}" for a, b in v.items() if b)
        elif isinstance(v, list):
            v = ", ".join(map(str, v[:8]))
        elif isinstance(v, int):
            v = num(v, lang)
        elif k in ("country", "hosting_country", "attribution"):
            v = country(v, lang)
        elif k == "kev_due_date":
            v = day(v, lang)
        elif k in ("sector", "verification", "kind", "attribution_confidence"):
            v = tr(v, lang)
        parts.append(f"{label[int(lang == 'id')]}: {v}")
    return "  |  ".join(parts)


def _md_lines(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if m := re.match(r"#{1,6}\s+(.*)", s):
            out.append(("h2", m[1].strip("*# ")))
        elif m := re.match(r"(?:[-*•]|\d+[.)])\s+(.*)", s):
            out.append(("li", m[1]))
        else:
            out.append(("p", s))
    return out


# ----------------------------------------------------------------------- PDF
def _styles() -> dict[str, ParagraphStyle]:
    base = ParagraphStyle("p", fontName="Body", fontSize=9, leading=13.5, textColor=INK, spaceAfter=6)
    return {
        "p": base, "note": ParagraphStyle("note", base, fontName="Body-Italic", fontSize=8, leading=11.5, textColor=MUTED),
        "h1": ParagraphStyle("h1", base, fontName="Body-Bold", fontSize=15, leading=20, textColor=NAVY, spaceBefore=14,
                             spaceAfter=8, keepWithNext=1),
        "h2": ParagraphStyle("h2", base, fontName="Body-Bold", fontSize=11, leading=15, textColor=colors.HexColor(BLUE), spaceBefore=9, spaceAfter=5, keepWithNext=1),
        "li": ParagraphStyle("li", base, leftIndent=12, bulletIndent=3, spaceAfter=3),
        "f": ParagraphStyle("f", base, fontName="Body-Bold", fontSize=9.4, leading=13, spaceBefore=5, spaceAfter=2, keepWithNext=1),
        "quote": ParagraphStyle("quote", base, fontSize=8.4, leading=12, leftIndent=10, borderColor=colors.HexColor(CYAN), textColor=colors.HexColor("#33465a"), spaceAfter=8),
        "chip": ParagraphStyle("chip", base, fontSize=7.8, leading=10.5, spaceAfter=0, alignment=1, textColor=colors.HexColor(NAVY)),
        "cell": ParagraphStyle("cell", base, fontSize=7.6, leading=10.4, spaceAfter=0, wordWrap="CJK"),
        "head": ParagraphStyle("head", base, fontName="Body-Bold", fontSize=7.6, leading=10.4, spaceAfter=0, textColor=colors.white),
        "ref": ParagraphStyle("ref", base, fontSize=7.4, leading=10.4, spaceAfter=2, wordWrap="CJK"),
        "figcap": ParagraphStyle("figcap", base, fontName="Body-Italic", fontSize=7.8, leading=11, textColor=MUTED, spaceBefore=3, spaceAfter=2, alignment=1),
        "cap": ParagraphStyle("cap", base, fontSize=8, textColor=MUTED, spaceBefore=4, spaceAfter=2, keepWithNext=1),
    }  # fmt: skip


def _inline(text: str) -> str:
    return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", escape(text)).replace("**", "")


def _cell(value: Any, st) -> Paragraph:
    if isinstance(value, tuple):  # a rating keeps its colour in every language
        return Paragraph(f'<font color="{SEV.get(value[1], MUTED)}"><b>{escape(value[2])}</b></font>', st["cell"])
    text = str(value)
    return Paragraph(escape(text), st["cell"])


# The day a report was made is printed without a time, so it has to be the reader's day: 05:00 in Jakarta is still yesterday in UTC.
LOCAL = ZoneInfo("Asia/Jakarta")


def _cover_rows(m: dict[str, Any], t: dict[str, str]) -> list[tuple[str, str]]:
    lang = m["language"]
    return [(t["dates" if "subjects" in m else "period"], f"{day(m['start'], lang)} – {day(m['end'], lang)}"), (t["generated"], day(m["generated_at"], lang, LOCAL)),
            (t["by"], m["generated_by"])]  # fmt: skip


def _cover_kpis(m: dict[str, Any]) -> list[list[str]]:
    """Key figures of the cover. A subject shows only those that are known, as long as three remain."""
    kpis = (m.get("cover") or {}).get("kpis") or []
    known = [k for k in kpis if k[0] not in ("0", "—")]
    return known if "subjects" in m and len(known) >= 3 else kpis


class _Doc(BaseDocTemplate):
    def __init__(self, buf, meta, t):
        super().__init__(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=24 * mm, bottomMargin=20 * mm,
                         title=meta["title"], author=APP_NAME, subject=meta["category_label"], creator=APP_NAME)  # fmt: skip
        self.meta, self.t, self._n, self._last, self._pages = meta, t, 0, 0, 0
        full = Frame(0, 0, *A4, id="cover")
        body = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body", leftPadding=0, rightPadding=0)
        self.addPageTemplates([PageTemplate("cover", [full], onPage=self._cover), PageTemplate("body", [body], onPage=self._page)])

    def beforeDocument(self):
        self._last = self._pages  # the previous pass knows how many pages there are
        self._n = 0  # heading bookmarks restart on each pass, otherwise the table of contents never settles

    def afterPage(self):
        self._pages = self.page

    def _cover(self, c, _doc):
        w, h = A4
        m, t = self.meta, self.t
        cover = m.get("cover") or {}
        c.saveState()
        c.drawImage(str(COVER), 0, 0, width=w, height=h)
        c.drawImage(str(CLARUS), 18 * mm, h - 47 * mm, width=66 * mm, height=32 * mm, mask="auto", preserveAspectRatio=True, anchor="sw")
        # the title stands at the foot of the blue panel and grows upwards
        y, wide = h - 172 * mm, 150 * mm
        if cover.get("subtitle"):
            sub = Paragraph(escape(cover["subtitle"][:260]), ParagraphStyle("cs", fontName="Body-Italic", fontSize=11, leading=15.5, textColor=colors.HexColor("#d3e8f7")))
            y += sub.wrap(wide, 40 * mm)[1]
            sub.drawOn(c, 18 * mm, y - sub.height)
            y += 3 * mm
        text = (cover.get("headline") or m["title"])[:200]
        for size in (44, 34, 26, 20, 16):
            p = Paragraph(escape(text), ParagraphStyle("cv", fontName="Body-Bold", fontSize=size, leading=size * 1.22, textColor=colors.white, wordWrap="CJK" if " " not in text else None))
            ph = p.wrap(wide, 200 * mm)[1]
            if ph < (30 if size > 30 else 60) * mm and (" " in text or ph < size * 1.3 or size == 16):
                break
        p.drawOn(c, 18 * mm, y)
        y += ph + 5 * mm
        label = m["category_label"].upper()
        c.setFillColor(YELLOW)
        c.roundRect(18 * mm, y, pdfmetrics.stringWidth(label, "Body-Bold", 9) + 8 * mm, 7.5 * mm, 2, stroke=0, fill=1)
        c.setFillColor(NAVY)
        c.setFont("Body-Bold", 9)
        c.drawString(22 * mm, y + 2.6 * mm, label)
        kpis = _cover_kpis(m)
        gap = 3 * mm
        width = (w - 36 * mm - gap * (len(kpis) - 1)) / max(len(kpis), 1)
        for i, (value, name) in enumerate(kpis):
            x, y = 18 * mm + (width + gap) * i, h - 228 * mm
            c.setFillColor(colors.HexColor("#eef6fb"))
            c.rect(x, y, width, 25 * mm, stroke=0, fill=1)
            c.setFillColor(YELLOW if i % 2 else CYAN)
            c.rect(x, y + 25 * mm, width, 1.2 * mm, stroke=0, fill=1)
            c.setFillColor(BLUE)
            c.setFont("Body-Bold", min(22, 22 * (width - 10) / max(pdfmetrics.stringWidth(value, "Body-Bold", 22), 1)))
            c.drawCentredString(x + width / 2, y + 12 * mm, value)
            c.setFillColor(MUTED)
            c.setFont("Body", min(8, 8 * (width - 8) / max(pdfmetrics.stringWidth(name, "Body", 8), 1)))
            c.drawCentredString(x + width / 2, y + 5 * mm, name)
        for i, (k, v) in enumerate(_cover_rows(m, t)):
            x, y = (18 + 58 * i) * mm, h - 247 * mm
            c.setStrokeColor(CYAN)
            c.setLineWidth(1.6)
            c.line(x, y - 7 * mm, x, y + 4 * mm)
            c.setFont("Body", 8)
            c.setFillColor(MUTED)
            c.drawString(x + 3.5 * mm, y + 1 * mm, k)
            c.setFillColor(INK)
            v = str(v)[:80]
            c.setFont("Body-Bold", min(9, 9 * 52 * mm / max(pdfmetrics.stringWidth(v, "Body-Bold", 9), 1)))
            c.drawString(x + 3.5 * mm, y - 5 * mm, v)
        c.setFont("Body-Bold", 9.5)
        c.setFillColor(YELLOW)
        c.drawString(18 * mm, 9.5 * mm, m["classification"])
        c.setFillColor(colors.white)
        c.drawRightString(w - 18 * mm, 9.5 * mm, BRAND)
        c.restoreState()

    @staticmethod
    def _corner(c, right: float, y: float) -> None:
        """The small CIT RADAR mark in the upper right corner."""
        c.setFont("Body-Bold", 7)
        c.setFillColor(NAVY)
        c.drawRightString(right, y, APP_NAME)
        c.drawImage(str(ASSETS / "logo-mark.png"), right - pdfmetrics.stringWidth(APP_NAME, "Body-Bold", 7) - 6 * mm, y - 1.3 * mm, width=5 * mm, height=5 * mm, mask="auto")

    @staticmethod
    def _rule(c, left: float, right: float, y: float) -> None:
        """Blue line that starts with a yellow part, as in the logo."""
        for x0, x1, color in ((left, right, CYAN), (left, left + 22 * mm, YELLOW)):
            c.setStrokeColor(color)
            c.setLineWidth(1.4)
            c.line(x0, y, x1, y)

    def _page(self, c, _doc):
        w, h = A4
        c.saveState()
        c.drawImage(str(CLARUS), 18 * mm, h - 17 * mm, width=22 * mm, height=10.5 * mm, mask="auto", preserveAspectRatio=True, anchor="sw")
        self._corner(c, w - 18 * mm, h - 10.5 * mm)
        c.setFont("Body", 7.5)
        c.setFillColor(MUTED)
        c.drawRightString(w - 18 * mm, h - 16 * mm, self.meta["title"][:80])
        self._rule(c, 18 * mm, w - 18 * mm, h - 19 * mm)
        self._rule(c, 18 * mm, w - 18 * mm, 15 * mm)
        c.drawCentredString(w / 2, 10 * mm, self.meta["classification"])
        c.drawRightString(w - 18 * mm, 10 * mm, f"{self.t['page']} {c.getPageNumber()} {self.t['of']} {max(self._last, c.getPageNumber())}")
        c.setFont("Body-Bold", 7.5)
        c.setFillColor(NAVY)
        c.drawString(18 * mm, 10 * mm, BRAND)
        c.restoreState()

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name == "h1":
            self._n += 1
            key = f"s{self._n}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(flowable.getPlainText(), key, 0)
            self.notify("TOCEntry", (0, flowable.getPlainText(), self.page, key))


def _pdf_table(head, rows, widths, st) -> Table:
    data = [[Paragraph(escape(str(h)), st["head"]) for h in head], *[[_cell(c, st) for c in r] for r in rows]]
    tb = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
    tb.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f7fa")]),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#dbe3ea")), ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))  # fmt: skip
    return tb


def _finding_lines(f: dict[str, Any], t: dict[str, str], lang: str) -> str:
    return (f"{t['severity']}: {tr(f['severity'], lang)}  |  {t['confidence']}: {tr(f['confidence'], lang)}  |  {t['status']}: {tr(f['validation_status'], lang)}  |  "
            f"{t['first']}: {day(f['first_seen'], lang)}  |  {t['updated']}: {day(f['last_updated'], lang)}")  # fmt: skip


def _finding_text(f: dict[str, Any], lang: str) -> list[str]:
    """The generated sentence, then the words of the source. Those stay in the source's language, so only English reports show them."""
    return [x for x in (f.get("sentence", ""), f["description"] if lang == "en" else "") if x]


def _chain(f: dict[str, Any], t: dict[str, str], lang: str) -> str:
    """How the finding connects to the subject, one step after the other."""
    steps = [f"{p['from']} → {tr(p['rel'], lang)} → {p['to']}" if p["direction"] == "out" else f"{p['to']} → {tr(p['rel'], lang)} → {p['from']}"
             for p in (f.get("link") or {}).get("path", [])]  # fmt: skip
    if not steps:
        return ""
    basis = "; ".join(dict.fromkeys(tr(p["basis"], lang) for p in f["link"]["path"]))
    return f"{t['chain']}: {'  /  '.join(steps)} ({basis})"


def render_pdf(content: dict[str, Any], blocks: list[tuple]) -> bytes:
    meta, lang = content["meta"], content["meta"]["language"]
    t = {k: v[int(lang == "id")] for k, v in T.items()}
    st, buf = _styles(), io.BytesIO()
    toc = TableOfContents(levelStyles=[ParagraphStyle("toc", st["p"], fontSize=10, leading=19)], dotsMinLevel=0)
    title = ParagraphStyle("toch", st["h1"])
    story: list[Any] = [Spacer(1, 1), NextPageTemplate("body"), PageBreak(), Paragraph(t["toc"], title), toc, PageBreak()]
    for b in blocks:
        kind = b[0]
        if kind in ("h1", "h2", "p", "note"):
            if kind in ("h1", "h2"):  # a heading never stands alone at the foot of a page
                story.append(CondPageBreak((55 if kind == "h1" else 40) * mm))
            story.append(Paragraph(_inline(b[1]), st[kind]))
            if kind == "h1":
                story.append(HRFlowable(width="100%", thickness=1.1, color=colors.HexColor(CYAN), spaceBefore=0, spaceAfter=7))
        elif kind == "ul":
            story += [Paragraph(_inline(x), st["li"], bulletText="•") for x in b[1]]
        elif kind == "quote":
            story += [Paragraph(escape(b[1]), st["cap"]), Paragraph(escape(b[2]), st["quote"])]
        elif kind == "chips":
            cells = [Paragraph(escape(x), st["chip"]) for x in b[1]]
            cells += [""] * (-len(cells) % 4)
            tb = Table([cells[i : i + 4] for i in range(0, len(cells), 4)], colWidths=[43.5 * mm] * 4)
            tb.setStyle(TableStyle([*(("BACKGROUND", (i % 4, i // 4), (i % 4, i // 4), colors.HexColor("#eaf5fb")) for i in range(len(b[1]))), ("INNERGRID", (0, 0), (-1, -1), 2, colors.white), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
            story += [tb, Spacer(1, 8)]
        elif kind == "table":
            story += [_pdf_table(*b[1:], st), Spacer(1, 8)]
        elif kind == "chart":
            img = Image(io.BytesIO(b[1]))
            scale = min(168 * mm / img.imageWidth, (b[3] if len(b) > 3 else 90) * mm / img.imageHeight)
            img.drawWidth, img.drawHeight = img.imageWidth * scale, img.imageHeight * scale
            story += [KeepTogether([img, Paragraph(escape(b[2]), st["figcap"])]), Spacer(1, 6)]
        elif kind == "md":
            for k, text in _md_lines(b[1]):
                story.append(Paragraph(_inline(text), st[k], bulletText="•" if k == "li" else None))
        elif kind == "ref":
            url = escape(b[2], {'"': "%22"})
            story.append(Paragraph(f'{escape(b[1])}<link href="{url}" color="{BLUE}">{escape(b[2][:220])}</link>', st["ref"]))
        elif kind == "finding":
            f = b[1]
            part = []
            part.append(Paragraph(f'<font color="{SEV.get(f["severity"], MUTED)}">■</font> {f["id"]}  {escape(f["title"])}', st["f"]))
            part.append(Paragraph(escape(_finding_lines(f, t, lang)), st["note"]))
            if facts := fact_line(f["facts"], lang):
                part.append(Paragraph(escape(facts), st["ref"]))
            if chain := _chain(f, t, lang):
                part.append(Paragraph(escape(chain), st["ref"]))
            part += [Paragraph(escape(x), st["p"]) for x in _finding_text(f, lang)]
            if f["url"].startswith("http"):
                url = escape(f["url"], {'"': "%22"})
                part.append(Paragraph(f'{t["source"]}: <link href="{url}" color="{BLUE}">{escape(f["source"])}</link>', st["ref"]))
            story.append(KeepTogether(part))
            story.append(Spacer(1, 5))
    _Doc(buf, meta, t).multiBuild(story)
    return buf.getvalue()


# ----------------------------------------------------------------------- DOCX
def _borders(tag: str, sides: tuple[str, ...], size: int, space: int):
    out = OxmlElement(tag)
    for side in sides:
        e = OxmlElement(f"w:{side}")
        for k, v in (("val", "single"), ("sz", str(size)), ("space", str(space)), ("color", CYAN[1:])):
            e.set(qn(f"w:{k}"), v)
        out.append(e)
    return out


def _line(par, side: str) -> None:
    """A blue line above or below a header or footer paragraph."""
    ppr = par._p.get_or_add_pPr()
    ppr.insert_element_before(_borders("w:pBdr", (side,), 10, 4), "w:shd", "w:tabs", "w:suppressAutoHyphens", "w:spacing", "w:ind", "w:jc", "w:rPr")


def _field(par, code: str) -> None:
    for kind, text in (("begin", None), (None, code), ("end", None)):
        run = par.add_run()
        if kind:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), kind)
        else:
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = text
        run._r.append(el)


def _link(par, url: str, text: str) -> None:
    rid = par.part.relate_to(url, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
    link = OxmlElement("w:hyperlink")
    link.set(qn("r:id"), rid)
    run = OxmlElement("w:r")
    props = OxmlElement("w:rPr")
    for tag, val in (("w:color", BLUE[1:]), ("w:u", "single")):
        el = OxmlElement(tag)
        el.set(qn("w:val"), val)
        props.append(el)
    body = OxmlElement("w:t")
    body.text = text
    run.append(props)
    run.append(body)
    link.append(run)
    par._p.append(link)


def _rich(par, text: str) -> None:
    for i, part in enumerate(re.split(r"\*\*(.+?)\*\*", text)):
        if part:
            par.add_run(part).bold = bool(i % 2)


def _behind(run, picture: Path) -> None:
    """Place a picture over the whole page, behind the text."""
    inline = run.add_picture(str(picture), width=Mm(210), height=Mm(297))._inline
    anchor = OxmlElement("wp:anchor")
    for k, v in (("distT", "0"), ("distB", "0"), ("distL", "0"), ("distR", "0"), ("simplePos", "0"), ("relativeHeight", "0"), ("behindDoc", "1"),
                 ("locked", "1"), ("layoutInCell", "1"), ("allowOverlap", "1")):  # fmt: skip
        anchor.set(k, v)
    pos = OxmlElement("wp:simplePos")
    pos.set("x", "0")
    pos.set("y", "0")
    anchor.append(pos)
    for tag in ("wp:positionH", "wp:positionV"):
        e, offset = OxmlElement(tag), OxmlElement("wp:posOffset")
        e.set("relativeFrom", "page")
        offset.text = "0"
        e.append(offset)
        anchor.append(e)
    parts = list(inline)
    anchor.append(parts[0])  # wp:extent
    anchor.append(OxmlElement("wp:wrapNone"))
    for e in parts[1:]:
        anchor.append(e)
    inline.getparent().replace(inline, anchor)


def _docx_cover(d, meta: dict[str, Any], t: dict[str, str]) -> None:
    """The same cover as in the PDF. Every text stands in a table with a fixed place on the page, so it stays editable."""
    cover = meta.get("cover") or {}

    def box(top: float, height: float, cols: int, bottom: bool = False):
        tb = d.add_table(rows=1, cols=cols)
        pr = tb._tbl.tblPr
        place = OxmlElement("w:tblpPr")
        for k, v in (("horzAnchor", "page"), ("vertAnchor", "page"), ("tblpX", Mm(18).twips), ("tblpY", Mm(top).twips)):
            place.set(qn(f"w:{k}"), str(v))
        pr.find(qn("w:tblStyle")).addnext(place) if pr.find(qn("w:tblStyle")) is not None else pr.insert(0, place)
        tb.autofit = False
        tb.rows[0].height, tb.rows[0].height_rule = Mm(height), WD_ROW_HEIGHT_RULE.EXACTLY
        for cell in tb.rows[0].cells:
            cell.width = Mm(174 / cols)
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.BOTTOM if bottom else WD_CELL_VERTICAL_ALIGNMENT.CENTER
        q = d.add_paragraph()  # Word joins tables that touch
        q.paragraph_format.space_after, q.paragraph_format.line_spacing = Pt(0), Pt(1)
        return tb.rows[0].cells

    def write(par, text: str, size: float, color: str, bold: bool = True):
        run = par.add_run(text)
        run.bold, run.font.size, run.font.color.rgb = bold, Pt(size), RGBColor.from_string(color[1:])
        par.paragraph_format.space_after = Pt(0)
        return run

    def shade(cell, color: str, top: str = "") -> None:
        pr = cell._tc.get_or_add_tcPr()
        if top:
            line = OxmlElement("w:tcBorders")
            for side, val, size, c in (("top", "single", "24", top), ("left", "single", "36", "#ffffff"), ("right", "single", "36", "#ffffff")):
                e = OxmlElement(f"w:{side}")
                for k, v in (("val", val), ("sz", size), ("space", "0"), ("color", c[1:])):
                    e.set(qn(f"w:{k}"), v)
                line.append(e)
            pr.insert_element_before(line, "w:shd", "w:noWrap", "w:tcMar", "w:textDirection", "w:tcFitText", "w:vAlign")
        e = OxmlElement("w:shd")
        for k, v in (("val", "clear"), ("color", "auto"), ("fill", color[1:])):
            e.set(qn(f"w:{k}"), v)
        pr.insert_element_before(e, "w:noWrap", "w:tcMar", "w:textDirection", "w:tcFitText", "w:vAlign")

    first = d.add_paragraph()
    first.paragraph_format.space_after, first.paragraph_format.line_spacing = Pt(0), Pt(1)
    _behind(first.add_run(), COVER)
    (logo,) = box(13, 36, 1)
    logo.paragraphs[0].add_run().add_picture(str(CLARUS), width=Mm(66))
    (hero,) = box(60, 112, 1, bottom=True)
    text = (cover.get("headline") or meta["title"])[:200]
    write(hero.paragraphs[0], meta["category_label"].upper(), 11, YELLOW)
    q = hero.add_paragraph()
    write(q, text, 44 if len(text) < 18 else 32 if len(text) < 40 else 22 if len(text) < 90 else 16, "#ffffff")
    q.paragraph_format.line_spacing = 1.0
    if cover.get("subtitle"):
        write(hero.add_paragraph(), cover["subtitle"][:260], 11, "#d3e8f7", bold=False).italic = True
    if kpis := _cover_kpis(meta):
        for i, (cell, (value, name)) in enumerate(zip(box(202, 26, len(kpis)), kpis, strict=True)):
            shade(cell, "#eef6fb", YELLOW if i % 2 else CYAN)
            write(cell.paragraphs[0], value, 22, BLUE)
            write(cell.add_paragraph(), name, 8, MUTED, bold=False)
            for q in cell.paragraphs:
                q.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rows = _cover_rows(meta, t)
    for cell, (k, v) in zip(box(240, 14, len(rows)), rows, strict=True):
        write(cell.paragraphs[0], k, 8, MUTED, bold=False)
        write(cell.add_paragraph(), str(v)[:80], 9.5, INK)
    left, right = box(280, 11, 2)
    write(left.paragraphs[0], meta["classification"], 10, YELLOW)
    write(right.paragraphs[0], BRAND, 10, "#ffffff")
    right.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.RIGHT


def render_docx(content: dict[str, Any], blocks: list[tuple]) -> bytes:
    meta, lang = content["meta"], content["meta"]["language"]
    t = {k: v[int(lang == "id")] for k, v in T.items()}
    d = Document()
    d.core_properties.title, d.core_properties.author = meta["title"], APP_NAME
    d.core_properties.subject = meta["category_label"]
    normal = d.styles["Normal"]
    normal.font.name, normal.font.size = "Calibri", Pt(10)
    for name, size in (("Heading 1", 16), ("Heading 2", 12)):
        s = d.styles[name]
        s.font.name, s.font.size, s.font.color.rgb = "Calibri", Pt(size), RGBColor.from_string(NAVY[1:])
    sec = d.sections[0]
    sec.page_width, sec.page_height = Mm(210), Mm(297)
    sec.left_margin = sec.right_margin = Mm(18)
    sec.different_first_page_header_footer = True
    _docx_cover(d, meta, t)
    d.add_page_break()
    d.add_paragraph(t["toc"], style="Heading 1")
    _field(d.add_paragraph(), 'TOC \\o "1-1" \\h \\z \\u')
    # Word fills the table of contents when it opens the file.
    upd = OxmlElement("w:updateFields")
    upd.set(qn("w:val"), "true")
    d.settings.element.append(upd)
    d.add_page_break()
    width = sec.page_width - sec.left_margin - sec.right_margin
    header, footer = sec.header, sec.footer
    head = header.paragraphs[0]
    head.paragraph_format.tab_stops.clear_all()
    head.style = d.styles["Normal"]  # the header style has its own tab stops
    head.paragraph_format.tab_stops.add_tab_stop(width, WD_TAB_ALIGNMENT.RIGHT)
    head.add_run().add_picture(str(CLARUS), width=Mm(22))
    head.add_run("\t")
    head.add_run().add_picture(str(ASSETS / "logo-mark.png"), width=Mm(5))
    run = head.add_run(f" {APP_NAME}")
    run.bold, run.font.size, run.font.color.rgb = True, Pt(7.5), RGBColor.from_string(NAVY[1:])
    foot = footer.paragraphs[0]
    foot.style = d.styles["Normal"]
    foot.paragraph_format.tab_stops.add_tab_stop(int(width / 2), WD_TAB_ALIGNMENT.CENTER)
    foot.paragraph_format.tab_stops.add_tab_stop(width, WD_TAB_ALIGNMENT.RIGHT)
    foot.add_run(BRAND).bold = True
    _line(head, "bottom")
    _line(foot, "top")
    foot.add_run(f"\t{meta['classification']}\t{t['page']} ")
    _field(foot, "PAGE")
    foot.add_run(f" {t['of']} ")
    _field(foot, "NUMPAGES")
    for run in foot.runs:
        run.font.size = Pt(8)

    def table(head, rows, widths):
        tb = d.add_table(rows=1, cols=len(head), style="Light Grid Accent 1")
        for i, h in enumerate(head):
            tb.rows[0].cells[i].text = str(h)
        for r in rows:
            cells = tb.add_row().cells
            for i, c in enumerate(r):
                if isinstance(c, tuple):
                    run = cells[i].paragraphs[0].add_run(c[2])
                    run.bold, run.font.color.rgb = True, RGBColor.from_string(SEV.get(c[1], MUTED)[1:])
                else:
                    cells[i].text = str(c)
        for r in tb.rows:
            for i, w in enumerate(widths):
                r.cells[i].width = Mm(w)
                for q in r.cells[i].paragraphs:
                    for run in q.runs:
                        run.font.size = Pt(8)
        d.add_paragraph()

    for b in blocks:
        kind = b[0]
        if kind in ("h1", "h2"):
            d.add_heading(b[1], int(kind[1]))
        elif kind == "ul":
            for x in b[1]:
                _rich(d.add_paragraph(style="List Bullet"), x)
        elif kind == "chips":
            d.add_paragraph().add_run("  ·  ".join(b[1])).bold = True
        elif kind == "quote":
            d.add_paragraph(b[1]).paragraph_format.keep_with_next = True
            d.add_paragraph(b[2], style="Quote")
        elif kind == "p":
            _rich(d.add_paragraph(), b[1])
        elif kind == "note":
            d.add_paragraph().add_run(b[1]).italic = True
        elif kind == "table":
            table(*b[1:])
        elif kind == "chart":
            shape = d.add_picture(io.BytesIO(b[1]), width=Mm(165))
            if shape.height > Mm(210):  # a tall graph must still fit on one page
                shape.width, shape.height = int(shape.width * Mm(210) / shape.height), Mm(210)
            d.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            d.paragraphs[-1].paragraph_format.keep_with_next = True
            q = d.add_paragraph()
            q.alignment = WD_ALIGN_PARAGRAPH.CENTER
            q.add_run(b[2]).italic = True
        elif kind == "md":
            for k, text in _md_lines(b[1]):
                if k == "h2":
                    d.add_heading(text, 2)
                else:
                    _rich(d.add_paragraph(style="List Bullet" if k == "li" else None), text)
        elif kind == "ref":
            q = d.add_paragraph(b[1])
            _link(q, b[2], b[2][:220])
        elif kind == "finding":
            f = b[1]
            d.add_heading(f"{f['id']}  {f['title']}", 3)
            d.add_paragraph().add_run(_finding_lines(f, t, lang)).italic = True
            if facts := fact_line(f["facts"], lang):
                d.add_paragraph(facts)
            if chain := _chain(f, t, lang):
                d.add_paragraph(chain)
            for x in _finding_text(f, lang):
                d.add_paragraph(x)
            if f["url"].startswith("http"):
                q = d.add_paragraph(f"{t['source']}: ")
                _link(q, f["url"], f["source"])
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


# ----------------------------------------------------------------------- files
def build_files(report, content: dict[str, Any], formats: list[str]) -> list[ReportFile]:
    content = printable(content)
    blocks = build_blocks(content) if {"pdf", "docx"} & set(formats) else []
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", report.title).strip("-")[:80] or f"report-{report.id}"
    out = []
    for fmt in dict.fromkeys(formats):
        if fmt == "json":
            data = json.dumps(content, ensure_ascii=False, indent=2, default=str).encode()
        else:
            data = {"pdf": render_pdf, "docx": render_docx}[fmt](content, blocks)
        out.append(ReportFile(format=fmt, filename=f"{base}.{fmt}", size=len(data), sha256=hashlib.sha256(data).hexdigest(),
                              data=data))  # fmt: skip
    return out
