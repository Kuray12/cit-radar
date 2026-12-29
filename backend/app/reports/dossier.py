"""The body of a report about a subject: who or what it is, how it works, whom it targets, its indicators and the defence.

Chapters are plain lists of blocks, so PDF, DOCX, JSON and the web page show the same content. Every sentence is built
from stored facts. What the sources do not say is stated as missing and never filled in.
"""

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import now
from app.intel.explain import _IMPACT, _VECTOR, _same, cwe_catalog, cwe_name, vector_parts
from app.intel.serialize import relations_of
from app.models import (
    INTEL_MODELS,
    EpssScore,
    ExploitReference,
    IntelligenceSource,
    IntelRelationship,
    Ioc,
    KevEntry,
    Malware,
    RansomwareVictim,
    SecurityAdvisory,
    SourceRecord,
)
from app.reports.lang import CWE_ID, FUNCTIONS, TACTICS, TECHNIQUES, country, day, joined, num, region, tr

CHAIN = ("reconnaissance", "resource development", "initial access", "execution", "persistence", "privilege escalation", "credential access", "discovery",
         "lateral movement", "collection", "command and control", "exfiltration", "impact")  # fmt: skip
# What the loss of each property means, for a reader who does not know CVSS.
LOSS = {
    "C": ("An attacker can read data the system holds: files, credentials, configuration and customer data.", "Penyerang bisa membaca data di sistem: berkas, kredensial, konfigurasi, dan data pelanggan."),
    "I": ("An attacker can change data or settings, plant code or add accounts.", "Penyerang bisa mengubah data atau pengaturan, menanam kode, atau menambah akun."),
    "A": ("An attacker can stop the service or make it unusable.", "Penyerang bisa menghentikan layanan atau membuatnya tidak dapat dipakai."),
}
# Where to look for an indicator, by type: log source, what to search.
HUNT = {
    "IP": [("Firewall, NetFlow", "Connections to or from the address, also blocked ones; note ports, volume and regular intervals", "Koneksi dari atau ke alamat ini, termasuk yang diblokir; catat port, volume, dan jeda yang teratur"), ("VPN, SSH, web login", "Sign-ins from the address and failed attempts before them", "Login dari alamat ini dan percobaan gagal sebelumnya"), ("Web server, WAF", "Requests from the address and the paths it asked for", "Permintaan dari alamat ini dan path yang dimintanya"), ("EDR", "Processes that opened a connection to the address", "Proses yang membuka koneksi ke alamat ini")],
    "DOMAIN": [("DNS", "Queries for the domain and its subdomains, with the device that asked", "Kueri untuk domain ini dan subdomainnya, beserta perangkat yang meminta"), ("Proxy, TLS (SNI)", "Connections to the domain, with user, time and bytes sent", "Koneksi ke domain ini, beserta pengguna, waktu, dan jumlah data terkirim"), ("Mail gateway", "Mail with the domain as sender or in a link", "Email dengan domain ini sebagai pengirim atau di dalam tautan"), ("EDR", "Processes and browser history that contain the domain", "Proses dan riwayat browser yang memuat domain ini")],
    "URL": [("Proxy", "Requests for the full address and for other paths on the same host", "Permintaan ke alamat lengkap ini dan path lain di host yang sama"), ("Mail gateway", "Mail that contains the link, with all recipients", "Email yang memuat tautan ini, beserta semua penerimanya"), ("DNS", "Queries for the host of the address", "Kueri untuk host dari alamat ini"), ("EDR", "Files that were downloaded and started shortly after the visit", "Berkas yang diunduh dan dijalankan sesaat setelah kunjungan")],
    "HASH": [("EDR, antivirus", "Files with this hash on all devices, also in quarantine", "Berkas dengan hash ini di semua perangkat, termasuk karantina"), ("Process logs (Sysmon 1)", "Starts of the file, its parent process and command line", "Eksekusi berkas, proses induk, dan command line-nya"), ("Mail gateway, sandbox", "Attachments with this hash and their recipients", "Lampiran dengan hash ini dan penerimanya"), ("File servers", "Copies under other names", "Salinan dengan nama lain")],
    "EMAIL": [("Mail gateway", "Mail from the address, similar senders and all recipients", "Email dari alamat ini, pengirim yang mirip, dan semua penerimanya"), ("Mailbox audit", "Replies, forwarding rules and opened attachments", "Balasan, aturan penerusan, dan lampiran yang dibuka"), ("Identity provider", "Sign-ins of the recipients after the mail arrived", "Login penerima setelah email masuk")],
}
ORDER = ["actor", "ransomware_group", "malware", "campaign", "vulnerability", "ioc", "phishing", "victim", "incident", "advisory", "news"]
IOC_LIMIT = {"summary": 25, "standard": 100, "detailed": 250}
ROWS = {"summary": 8, "standard": 25, "detailed": 80}
IOC_TYPES = {"ipv4": "IP", "ipv6": "IP", "domain": "DOMAIN", "url": "URL", "md5": "HASH", "sha1": "HASH", "sha256": "HASH", "email": "EMAIL", "filename": "FILE"}
_SINCE = re.compile(r"(?:since|first (?:observed|seen|identified|discovered|detected|spotted|reported|emerged|appeared)(?: in| around)?) (?:at least |as early as |around |approximately |late |early |mid-?)*(?:[A-Z][a-z]+ (?:of )?)?((?:19|20)\d\d)")
_MOTIVES = [
    (r"espionage|intelligence (service|gathering|collection)|state-sponsored", "Cyber espionage", "Spionase siber"), (r"ransom|extort", "Financial gain through extortion", "Keuntungan finansial lewat pemerasan"),
    (r"financially[- ]motivated|cyber ?crim|financial gain|fraud", "Financial gain", "Keuntungan finansial"), (r"hacktivis", "Hacktivism", "Hacktivisme"),
    (r"destructive|sabotage|wiper", "Sabotage", "Sabotase"),
]  # fmt: skip
_VEC_ID = {
    "AV": ("Posisi penyerang", {"N": "Dari mana saja lewat jaringan, termasuk internet jika layanannya terekspos", "A": "Di jaringan lokal yang sama", "L": "Sudah berada di sistem, atau membuat pengguna menjalankan sesuatu", "P": "Memegang perangkatnya secara fisik"}),
    "AC": ("Tingkat kesulitan", {"L": "Rendah: berhasil tanpa kondisi khusus", "H": "Tinggi: bergantung pada kondisi di luar kendali penyerang"}),
    "AT": ("Prasyarat", {"N": "Tidak ada", "P": "Butuh konfigurasi atau waktu tertentu"}),
    "PR": ("Akun yang dibutuhkan", {"N": "Tidak perlu login", "L": "Akun pengguna biasa", "H": "Akun administrator"}),
    "UI": ("Tindakan pengguna", {"N": "Tidak perlu", "R": "Pengguna harus membuka atau mengeklik sesuatu", "P": "Pengguna memakai sistem seperti biasa", "A": "Pengguna harus melakukan tindakan tertentu"}),
}  # fmt: skip


@dataclass
class Profile:
    """Everything stored about one subject, from all catalogs that describe it."""

    name: str
    kind: str
    seeds: list[tuple[str, Any]]
    linked: dict[str, dict[int, tuple[Any, dict[str, Any]]]] = field(default_factory=dict)  # type -> id -> (record, relationship)
    iocs: list[tuple[Any, str]] = field(default_factory=list)  # indicator, how it is connected
    names: list[str] = field(default_factory=list)
    techniques: list[dict[str, Any]] = field(default_factory=list)
    since: str = ""

    def objs(self, etype: str) -> list[Any]:
        return [o for o, _r in self.linked.get(etype, {}).values()]

    def all(self, attr: str) -> list[Any]:
        return [x for _t, o in self.seeds for x in getattr(o, attr, None) or []]

    @property
    def main(self) -> Any:
        return self.seeds[0][1]

    def text(self) -> str:
        return " ".join(getattr(o, "description", "") or "" for _t, o in self.seeds)


def _load(db: Session, etype: str, ident: int, limit: int = 5000) -> list[tuple[str, Any, dict[str, Any]]]:
    rels = [r for r in relations_of(db, etype, ident, limit=limit, per_type=True) if r["rel_type"] != "same-as"]
    wanted: dict[str, set[int]] = {}
    for r in rels:
        wanted.setdefault(r["type"], set()).add(r["entity_id"])
    objs = {(t, o.id): o for t, ids in wanted.items() for o in db.scalars(select(INTEL_MODELS[t]).where(INTEL_MODELS[t].id.in_(ids)))}
    return [(r["type"], objs[r["type"], r["entity_id"]], r) for r in rels if (r["type"], r["entity_id"]) in objs]


def gather(db: Session, seeds: list[tuple[str, Any]], lang: str, asked: str = "") -> Profile:
    seeds = sorted(seeds, key=lambda s: (ORDER.index(s[0]), s[1].id))
    kind, main = seeds[0]
    title = getattr(main, "name", None) or getattr(main, "cve_id", None) or getattr(main, "value", None) or getattr(main, "victim", None) or main.title
    if kind in ("actor", "ransomware_group"):  # leak-site catalogs write names in lower case
        title = next((o.name for _t, o in seeds if _same(o.name) == _same(title) and o.name[:1].isupper()), title)
    p = Profile(title, kind, seeds)
    found: dict[int, tuple[Any, str]] = {}

    def take_iocs(etype: str, ident: int, via: str) -> None:
        for t, o, _r in _load(db, etype, ident):
            if t == "ioc":
                found.setdefault(o.id, (o, via))

    for etype, obj in seeds:
        for t, o, r in _load(db, etype, obj.id):
            if (t, o.id) not in {(a, b.id) for a, b in seeds}:
                p.linked.setdefault(t, {}).setdefault(o.id, (o, r))
            if t == "ioc" and etype != "ioc":
                found.setdefault(o.id, (o, tr("direct", lang) if lang == "en" else "langsung"))
    for o in p.objs("campaign")[:40]:
        take_iocs("campaign", o.id, f"campaign {o.name}")
        if kind in ("actor", "ransomware_group"):
            for t, x, r in _load(db, "campaign", o.id):
                if t in ("malware", "vulnerability"):
                    p.linked.setdefault(t, {}).setdefault(x.id, (x, r))
    if kind in ("actor", "ransomware_group", "campaign"):
        rel = IntelRelationship
        for o in p.objs("malware"):
            # A tool that many actors use says nothing about the origin of its indicators.
            users = db.scalar(select(func.count()).select_from(rel).where(rel.dst_type == "malware", rel.dst_id == o.id, rel.src_type.in_(("actor", "ransomware_group")))) or 0  # fmt: skip
            if users <= 3:
                take_iocs("malware", o.id, f"malware {o.name}")
    mine = {o.id for t, o in seeds if t == "ioc"}
    p.iocs = sorted((x for i, x in found.items() if i not in mine), key=lambda x: (x[0].last_seen or x[0].observed_at, x[0].id), reverse=True)
    known = {_same(p.name)}
    for n in [*(getattr(o, "name", "") for _t, o in seeds), *p.all("aliases"), asked]:
        if n and kind in ("actor", "ransomware_group", "malware", "campaign") and _same(n) not in known and not re.fullmatch(r"[GSC]\d{4}", n):
            known.add(_same(n))
            p.names.append(n)
    seen: set[str] = set()
    for t in [*p.all("techniques"), *p.all("ttps")] or [t for o in p.objs("campaign") for t in o.techniques]:
        ident = str(t.get("id") or t.get("technique_id") or "")
        if ident and ident not in seen:
            seen.add(ident)
            p.techniques.append({"id": ident, "name": t.get("name") or ident, "tactics": [x.strip() for x in (t.get("tactic") or "").lower().split(",") if x.strip() in TACTICS]})
    years = [int(y) for y in _SINCE.findall(p.text())]
    first = [o.first_seen.year for t, o in seeds if t in ("campaign", "ioc") and getattr(o, "first_seen", None)]
    p.since = str(min(years or first)) if years or first else ""
    return p


def label(tactic: str) -> str:
    return tactic.title().replace(" And ", " and ")


def percent(value: float, lang: str) -> str:
    """An EPSS probability. A model never gives certainty, so 0.9999 is not shown as 100%."""
    return f">{num(99.9, lang)}%" if value > 0.999 else f"{num(round(value * 100, 1), lang)}%"


def product_name(p: dict[str, Any]) -> str:
    vendor, product = (str(p.get(k) or "").replace("_", " ").strip() for k in ("vendor", "product"))
    vendor = "" if vendor.lower() in ("n/a", "unknown") or product.lower().startswith(vendor.lower()) else vendor
    return f"{vendor} {product}".strip()


def by_tactic(p: Profile) -> dict[str, list[dict[str, Any]]]:
    return {k: hits for k in TACTICS if (hits := [t for t in p.techniques if k in t["tactics"]])}


def _does(ident: str, i: int) -> str:
    return TECHNIQUES.get(ident.split(".")[0], ("", ""))[i]


def function_of(m: Any, i: int) -> str:
    """The function of a malware family as its source describes it."""
    head = (m.description or "")[:500]
    if re.search(r"\bransomware$", m.name, re.I):
        head = f"ransomware {head}"
    hits = [(hit.start(), (en, idn)[i]) for pattern, en, idn in FUNCTIONS if (hit := pattern.search(head)) and (m.kind == "tool" or "execut" not in pattern.pattern)]
    # The first recognized word of a description names what the malware is.
    return min(hits)[1] if hits else ("Function not described by the source", "Fungsi tidak dijelaskan sumber")[i]


class Writer:
    def __init__(self, db: Session, p: Profile, lang: str, detail: str, quotes: dict[str, str]):
        self.db, self.p, self.lang, self.i, self.detail, self.quotes = db, p, lang, int(lang == "id"), detail, quotes
        self.rows = ROWS.get(detail, 25)
        self.chapters: list[dict[str, Any]] = []
        self.actions: list[tuple[str, str]] = []
        self.claims = 0
        self.names = dict(db.execute(select(IntelligenceSource.key, IntelligenceSource.name)).tuples().all())

    def t(self, en: str, idn: str) -> str:
        return idn if self.i else en

    def c(self, code: str | None) -> str:
        return country(code, self.lang)

    def join(self, values, limit: int = 0) -> str:
        return joined(values, self.lang, limit)

    def chapter(self, title: str, blocks: list[list[Any]]) -> None:
        if blocks:
            self.chapters.append({"title": title, "blocks": blocks})

    def counts(self, items: list[tuple[int, str, str]]) -> str:
        """What exists, with its number. Zeros say nothing and are left out."""
        return self.join([f"{num(n, self.lang)} {self.t(en, idn)}" for n, en, idn in items if n])

    def quote(self, blocks: list[list[Any]]) -> None:
        """What the sources write, in their own words or as a marked translation."""
        seen = set()
        for etype, o in self.p.seeds[:3]:
            text = (getattr(o, "description", "") or getattr(o, "summary", "") or "").strip()
            if text and text not in seen:
                seen.add(text)
                done = self.quotes.get(text)
                label = self.t("Description by the source", "Deskripsi sumber (terjemahan AI)" if done else "Deskripsi sumber (kutipan asli)")
                key = o.source_key
                if etype == "vulnerability" and self.db.scalar(select(SourceRecord.id).where(SourceRecord.source_key == "nvd", SourceRecord.entity_type == etype, SourceRecord.entity_id == o.id)):
                    key = "nvd"  # NVD owns the description, whichever source stored the CVE first
                source = self.db.scalar(select(IntelligenceSource.name).where(IntelligenceSource.key == key)) or key
                blocks.append(["quote", f"{label}, {source}", (done or text)[:1500]])

    # ------------------------------------------------------------------- shared chapters
    def targeting(self) -> None:
        p, t = self.p, self.t
        sectors = [tr(s, self.lang, cap=True) for s in p.all("target_sectors")]
        codes = list(dict.fromkeys(p.all("target_countries")))
        blocks: list[list[Any]] = []
        if codes or sectors:
            text = []
            if sectors:
                text.append(t(f"The sources name these target sectors: {self.join(sectors)}.", f"Sektor target yang disebut sumber: {self.join(sectors)}."))
            if codes:
                groups: dict[str, list[str]] = {}
                for c in codes:
                    groups.setdefault(region(c, self.i), []).append(self.c(c))
                top = max(groups, key=lambda k: len(groups[k]))
                n = len(codes)
                text.append(t(f"Targets in {n} {'country' if n == 1 else 'countries'} are recorded, most of them in {top}.", f"Tercatat {n} negara target, terbanyak di {top}."))
            blocks.append(["p", " ".join(text)])
            if codes:
                blocks.append(["table", [t("Region", "Kawasan"), t("Countries", "Negara")], [[k, ", ".join(v)] for k, v in sorted(groups.items(), key=lambda kv: -len(kv[1]))], [50, 124]])  # fmt: skip
        if group := next((o for k, o in p.seeds if k == "ransomware_group"), None):
            blocks += self.victims(group)
        if not blocks:
            blocks.append(["p", t("The sources record no target sectors or countries.", "Sumber tidak mencatat sektor atau negara target.")])
        self.chapter(t("Targeting Profile", "Profil Penargetan"), blocks)

    def victims(self, group: Any) -> list[list[Any]]:
        v, t = RansomwareVictim, self.t
        base = v.group_id == group.id
        total = self.db.scalar(select(func.count()).select_from(v).where(base)) or 0
        self.claims = total
        if not total:
            return []
        recent = self.db.scalar(select(func.count()).select_from(v).where(base, v.observed_at >= now() - timedelta(days=90))) or 0

        def top(col) -> list[tuple[str, int]]:
            return list(self.db.execute(select(col, func.count()).where(base, col.is_not(None), col != "").group_by(col).order_by(func.count().desc(), col).limit(8)).tuples())

        out: list[list[Any]] = [["p", t(f"The leak site of the group lists {num(total, self.lang)} organizations collected by CIT RADAR, {num(recent, self.lang)} of them in the last 90 days. These are claims by criminals, not verified incidents.",
                                       f"Leak site grup ini mencantumkan {num(total, self.lang)} organisasi yang terkumpul di CIT RADAR, {num(recent, self.lang)} di antaranya dalam 90 hari terakhir. Ini klaim pelaku, bukan insiden terverifikasi.")]]  # fmt: skip
        if rows := top(v.country):
            out.append(["bars", [[self.c(k), n] for k, n in rows], t("Claimed victims by country", "Klaim korban per negara")])
        if rows := top(v.sector):
            out.append(["bars", [[tr(k, self.lang), n] for k, n in rows], t("Claimed victims by sector", "Klaim korban per sektor")])
        last = self.db.scalars(select(v).where(base).order_by(v.observed_at.desc()).limit(min(self.rows, 30))).all()
        out.append(["table", [t("Date", "Tanggal"), t("Claimed organization", "Organisasi yang diklaim"), t("Country", "Negara"), t("Sector", "Sektor")],
                    [[day(x.observed_at, self.lang), x.victim[:90], self.c(x.country) if x.country else "—", tr(x.sector, self.lang) or "—"] for x in last], [28, 76, 34, 36]])  # fmt: skip
        return out

    def ttp(self) -> None:
        p, t, tactics = self.p, self.t, by_tactic(self.p)
        blocks: list[list[Any]] = []
        malware = sorted(p.objs("malware"), key=lambda m: (m.kind == "tool", m.name.lower()))

        def table(keys: list[str]) -> list[Any]:
            seen, rows = set(), []
            for k in keys:
                for x in tactics.get(k, []):
                    if x["id"] not in seen:
                        seen.add(x["id"])
                        rows.append([x["id"], x["name"], ", ".join(label(a) for a in x["tactics"]), _does(x["id"], self.i) or "—"])
            return ["table", [t("Technique ID", "ID Teknik"), t("Name", "Nama"), t("Tactic", "Taktik"), t("What it does", "Yang dilakukan")], rows, [22, 50, 38, 64]]

        entry = [k for k in ("initial access", "execution") if k in tactics]
        if entry:
            names = self.join([x["name"] for x in tactics.get("initial access", [])], 5)
            text = t(f"Recorded ways in: {names}.", f"Cara masuk yang tercatat: {names}.") if names else t("The sources record no initial access technique.", "Sumber tidak mencatat teknik akses awal.")
            if run := self.join([x["name"] for x in tactics.get("execution", [])], 5):
                text += t(f" Code is then run through {run}.", f" Kode kemudian dijalankan lewat {run}.")
            if cves := [v.cve_id for v in p.objs("vulnerability")]:
                text += t(f" Exploitation of {self.join(cves, 6)} is recorded.", f" Tercatat mengeksploitasi {self.join(cves, 6)}.")
            blocks += [["h2", t("Initial Access and Execution", "Akses Awal & Eksekusi")], ["p", text], table(entry)]
        tools = [n for n in p.all("tools") if _same(n) not in {_same(m.name) for m in malware}]
        if malware or tools:
            own, common = sum(m.kind != "tool" for m in malware), sum(m.kind == "tool" for m in malware) + len(tools)
            found = self.join([own and t(f"{own} malware families", f"{own} keluarga malware"), common and t(f"{common} tools", f"{common} tool")])
            blocks += [["h2", t("Malware and Toolset", "Malware & Toolset")], ["p", t(f"The sources connect {found} with this subject. Tools can also have legitimate uses.", f"Sumber mengaitkan {found} dengan subjek ini. Tool juga bisa punya pemakaian yang sah.")],
                       ["table", ["Tool / Malware", t("Type", "Jenis"), t("Function", "Fungsi"), "Platform"],
                        [[m.name, "Tool" if m.kind == "tool" else "Malware", function_of(m, self.i), ", ".join(m.platforms[:4]) or "—"] for m in malware[: self.rows * 2]]
                        + [[n, "Tool", t("Listed by the source without a description", "Dicantumkan sumber tanpa deskripsi"), "—"] for n in tools[: self.rows]], [42, 20, 72, 40]]]  # fmt: skip
        hide = [k for k in ("stealth", "defense evasion", "defense impairment") if k in tactics]
        if hide:
            items = {x["id"]: x for k in hide for x in tactics[k]}.values()
            blocks += [["h2", t("Defense Evasion", "Evasi Deteksi (Defense Evasion)")], ["ul", [f"**{x['name']}** ({x['id']})" + (f": {_does(x['id'], self.i)[0].lower()}{_does(x['id'], self.i)[1:]}" if _does(x["id"], self.i) else "") for x in list(items)[: self.rows]]]]
        if tactics:
            top = sorted(tactics.items(), key=lambda kv: -len(kv[1]))
            n = len(p.techniques)
            lead = self.join([f"{label(k)} ({len(v)})" for k, v in top[:4]])
            blocks += [["h2", t("MITRE ATT&CK Technique Distribution", "Distribusi Teknik MITRE ATT&CK")],
                       ["p", t(f"The sources record {n} techniques and sub-techniques across {len(tactics)} tactics. Most belong to {lead}. One technique can serve several tactics.",
                               f"Sumber mencatat {n} teknik dan sub-teknik pada {len(tactics)} taktik. Yang terbanyak adalah {lead}. Satu teknik bisa melayani beberapa taktik.")],
                       ["bars", [[label(k), len(v)] for k, v in top], t("Recorded MITRE ATT&CK techniques per tactic", "Jumlah teknik MITRE ATT&CK tercatat per taktik")]]  # fmt: skip
            rest = [k for k in tactics if k not in (*entry, *hide)]
            if rest and self.detail != "summary":
                blocks += [["p", t("The other recorded techniques:", "Teknik lain yang tercatat:")], table(rest)]
            steps = [k for k in CHAIN if k in tactics]
            if len(steps) > 2:
                blocks += [["h2", t("Attack Chain", "Alur Serangan (Attack Chain)")],
                           ["p", t("The recorded techniques in the usual order of an attack. It is a model of the known methods, not the reconstruction of one incident.",
                                   "Teknik yang tercatat, disusun menurut urutan serangan pada umumnya. Ini model dari metode yang diketahui, bukan rekonstruksi satu insiden.")],
                           ["flow", [[label(k), self.join([x["name"] for x in tactics[k]], 2)] for k in steps], t(f"Attack chain of {p.name}", f"Alur serangan {p.name}")],
                           ["ul", [f"**{label(k)}**: {TACTICS[k][self.i]}. {self.join([x['name'] for x in tactics[k]], 4)}" for k in steps]]]  # fmt: skip
        if not tactics:
            blocks.append(["p", t("The sources record no MITRE ATT&CK techniques for this subject.", "Sumber tidak mencatat teknik MITRE ATT&CK untuk subjek ini.")])
        self.chapter(t("Tactics, Techniques and Procedures (TTP)", "Taktik, Teknik & Prosedur (TTP)"), blocks)

    def vulnerabilities(self) -> None:
        rows = sorted(self.p.objs("vulnerability"), key=lambda v: (not v.is_kev, -(v.epss_score or 0)))
        if not rows:
            return
        t, kev = self.t, sum(v.is_kev for v in rows)
        self.chapter(t("Exploited Vulnerabilities", "Kerentanan yang Dieksploitasi"), [
            ["p", t(f"{len(rows)} vulnerabilities are linked to this subject with evidence. {kev} of them are in the CISA KEV catalog, which confirms attacks.", f"{len(rows)} kerentanan terkait dengan subjek ini lewat bukti yang tercatat. {kev} di antaranya ada di katalog CISA KEV, artinya serangannya terkonfirmasi.")],
            ["table", ["CVE", t("Product", "Produk"), "CVSS", "EPSS", "CISA KEV", t("Fixed version", "Versi aman")],
             [[v.cve_id, self.products(v, 2) or "—", str(v.cvss_v3_score or v.cvss_v4_score or "—"), percent(v.epss_score, self.lang) if v.epss_score is not None else "—", t("Yes", "Ya") if v.is_kev else t("No", "Tidak"),
               ", ".join(self.fixed(v)[:3]) or "—"] for v in rows[: self.rows]], [30, 56, 16, 18, 20, 34]]])  # fmt: skip

    @staticmethod
    def fixed(v: Any) -> list[str]:
        return list(dict.fromkeys(str(x) for p in v.products for x in p.get("fixed") or []))

    def products(self, v: Any, limit: int = 3) -> str:
        names = {_same(p.get("product") or p.get("vendor")): product_name(p) for p in reversed(v.products)}
        return self.join(list(names.values())[::-1], limit)

    def campaigns(self) -> None:
        rows = sorted(self.p.objs("campaign"), key=lambda c: c.last_seen or c.observed_at, reverse=True)
        if rows:
            t = self.t
            self.chapter(t("Related Campaigns", "Campaign Terkait"), [
                ["p", t(f"{len(rows)} campaigns are linked with evidence.", f"{len(rows)} campaign terkait lewat bukti yang tercatat.")],
                ["table", ["Campaign", t("Active", "Masa aktif"), t("Techniques", "Teknik"), t("Evidence", "Dasar bukti")],
                 [[c.name[:120], f"{day(c.first_seen, self.lang)} – {day(c.last_seen, self.lang)}", str(len(c.techniques)), tr(self.p.linked["campaign"][c.id][1]["basis_label"], self.lang)] for c in rows[: self.rows]], [66, 42, 16, 50]]])  # fmt: skip

    def actors(self) -> None:
        rows = [(o, r) for k in ("actor", "ransomware_group") for o, r in self.p.linked.get(k, {}).values()]
        if rows:
            t = self.t
            self.chapter(t("Related Threat Actors", "Threat Actor Terkait"), [
                ["p", t("These actors are linked with evidence. Suspected origins are assessments by the sources, not established facts.", "Aktor berikut terkait lewat bukti yang tercatat. Dugaan asal adalah penilaian sumber, bukan fakta yang sudah pasti.")],
                ["table", [t("Actor", "Aktor"), t("Suspected origin", "Dugaan asal"), t("Relationship", "Relasi"), t("Evidence", "Dasar bukti")],
                 [[o.name, self.c(getattr(o, "attribution", "")) if getattr(o, "attribution", "") else "—", tr(r["rel_type"], self.lang), f"{tr(r['basis_label'], self.lang)} ({tr(r['confidence'], self.lang)})"] for o, r in rows[: self.rows]], [44, 34, 30, 66]]])  # fmt: skip

    def indicators(self) -> None:
        p, t, cap = self.p, self.t, IOC_LIMIT.get(self.detail, 100)
        title = t("Indicators of Compromise (IOC)", "Indikator Kompromi (IOC)")
        if not p.iocs:
            names = self.join(self.db.scalars(select(IntelligenceSource.name).where(IntelligenceSource.kind.in_(("otx", "threatfox", "misp", "opencti")), IntelligenceSource.enabled.is_(False)).order_by(IntelligenceSource.name)))  # fmt: skip
            more = t(f" Sources that can supply them are not active: {names}.", f" Sumber yang bisa menyediakannya belum aktif: {names}.") if names else ""
            self.chapter(title, [["p", t("No indicator is linked to this subject with evidence. That does not mean that none exist.", "Belum ada indikator yang terkait dengan subjek ini lewat bukti. Bukan berarti indikatornya tidak ada.") + more]])
            return
        kinds = Counter(IOC_TYPES.get(i.ioc_type, i.ioc_type.upper()) for i, _v in p.iocs)
        shown = p.iocs[:cap]
        n = len(p.iocs)
        text = t(f"{num(n, self.lang)} indicators are linked: {self.join([f'{v} {k}' for k, v in kinds.most_common()])}.", f"{num(n, self.lang)} indikator terkait: {self.join([f'{v} {k}' for k, v in kinds.most_common()])}.")
        if n > cap:
            text += t(f" The table lists the {cap} most recent.", f" Tabel memuat {cap} yang terbaru.")
        # Origins repeat for many indicators, so the table refers to a numbered list.
        origins = {via: k for k, via in enumerate(dict.fromkeys(via for _i, via in shown), 1)}
        self.chapter(title, [
            ["p", text], ["p", t("The number in the column Origin shows how an indicator is linked:", "Nomor di kolom Asal menunjukkan lewat apa indikator terkait:")],
            ["ul", [f"**[{k}]** {via}" for via, k in origins.items()]], ["donut", [[k, v] for k, v in kinds.most_common()], t("Indicators by type", "Distribusi tipe IOC")],
            ["table", [t("Type", "Tipe"), t("Indicator", "Indikator"), t("Origin", "Asal"), t("Confidence", "Keyakinan"), t("Last seen", "Terakhir terlihat")],
             [[IOC_TYPES.get(i.ioc_type, i.ioc_type.upper()), i.value[:180], f"[{origins[via]}]", tr(i.confidence, self.lang), day(i.last_seen, self.lang)] for i, via in shown], [20, 88, 14, 26, 26]],
            ["note", t("Check the reputation of an indicator again (WHOIS, passive DNS, ASN) before blocking it permanently. Addresses and domains change owners and can be shared.",
                       "Periksa ulang reputasi indikator (WHOIS, passive DNS, ASN) sebelum memblokirnya secara permanen. Alamat dan domain bisa berpindah pemilik atau dipakai bersama.")]])  # fmt: skip

    def defend(self) -> None:
        """Mitigations. Each names the recorded fact that calls for it."""
        p, t, i = self.p, self.t, self.i
        cves = sorted(p.objs("vulnerability"), key=lambda v: (not v.is_kev, -(v.epss_score or 0)))
        if cves:
            names = self.join([v.cve_id for v in cves], 6)
            self.actions.append(("critical" if any(v.is_kev for v in cves) else "high", t(f"Patch the vulnerabilities this subject uses first: {names}.", f"Dahulukan penambalan kerentanan yang dipakai subjek ini: {names}.")))
        if p.iocs:
            self.actions.append(("high", t("Search firewall, proxy, DNS and endpoint logs for the indicators in this report, and block those with high confidence.", "Cari indikator di laporan ini pada log firewall, proxy, DNS, dan endpoint, lalu blokir yang berkeyakinan tinggi.")))
        tactics = by_tactic(p)
        for k in ("initial access", "execution", "credential access", "impact", "persistence", "stealth", "defense impairment", "lateral movement", "command and control", "exfiltration"):
            if k in tactics:
                why = t(f"{len(tactics[k])} recorded {label(k)} techniques", f"{len(tactics[k])} teknik {label(k)} tercatat")
                self.actions.append(("high" if k in ("initial access", "execution", "credential access", "impact") else "medium", f"{TACTICS[k][2 + i]} ({why}.)".replace(".)", ")")))
        if any(k == "ransomware_group" for k, _o in p.seeds) and "impact" not in tactics:
            self.actions.append(("high", TACTICS["impact"][2 + i]))
        if own := [m.name for m in p.objs("malware") if m.kind != "tool"]:
            self.actions.append(("medium", t(f"Check that endpoint protection detects {self.join(own, 5)}. Use behaviour rules, not signatures alone.", f"Pastikan endpoint protection mendeteksi {self.join(own, 5)}. Pakai aturan perilaku, jangan hanya signature.")))

    # ------------------------------------------------------------------- shared by CVE, indicator and campaign
    def inherited(self) -> None:
        """Techniques of the linked actors and malware. They describe the attackers, not the subject, and the text says so."""
        p, t = self.p, self.t
        found: dict[str, dict[str, Any]] = {}
        linked = [(o, o.name) for k in ("actor", "ransomware_group", "malware", "campaign") for o in p.objs(k)]
        if p.kind in ("ioc", "phishing"):
            # An indicator leads to its malware, and the malware to its users, unless too many actors share it.
            for m in p.objs("malware"):
                users = [o for e, o, _r in _load(self.db, "malware", m.id) if e in ("actor", "ransomware_group")]
                if len(users) <= 3:
                    linked += [(o, f"{o.name} ({t('uses', 'memakai')} {m.name})") for o in users]
        for o, who in linked:
            for x in [*(getattr(o, "techniques", None) or []), *(getattr(o, "ttps", None) or [])]:
                ident = str(x.get("id") or x.get("technique_id") or "")
                if ident:
                    row = found.setdefault(ident, {"id": ident, "name": x.get("name") or ident, "tactics": [a.strip() for a in (x.get("tactic") or "").lower().split(",") if a.strip() in TACTICS], "by": []})
                    if who not in row["by"]:
                        row["by"].append(who)
        if not found:
            return
        rows = sorted(found.values(), key=lambda x: (-len(x["by"]), x["id"]))
        steps: dict[str, list[str]] = {}
        for x in rows:
            for a in x["tactics"]:
                steps.setdefault(a, []).append(x["name"])
        blocks: list[list[Any]] = [["p", t(f"Actors and malware linked to {p.name} are known for the techniques below. They show what such attackers usually do. They do not prove that each technique was used together with {p.name}.",
                                            f"Aktor dan malware yang terkait dengan {p.name} dikenal memakai teknik berikut. Ini menunjukkan apa yang biasanya dilakukan penyerang tersebut, bukan bukti bahwa setiap teknik dipakai bersama {p.name}.")]]  # fmt: skip
        chain = [k for k in CHAIN if k in steps]
        if len(chain) > 2:
            blocks += [["flow", [[label(k), self.join(steps[k], 2)] for k in chain], t("Usual attack chain of the linked actors", "Alur serangan yang biasa dipakai aktor terkait")]]
        blocks.append(["table", [t("Technique ID", "ID Teknik"), t("Name", "Nama"), t("Tactic", "Taktik"), t("Used by", "Dipakai oleh")],
                       [[x["id"], x["name"], ", ".join(label(a) for a in x["tactics"]) or "—", self.join(x["by"], 4)] for x in rows[: self.rows]], [22, 52, 44, 56]])  # fmt: skip
        self.chapter(t("Techniques of the Linked Actors and Malware", "Teknik Aktor & Malware Terkait"), blocks)
        for k in ("lateral movement", "command and control", "credential access", "impact"):
            if k in steps:
                self.actions.append(("medium", TACTICS[k][2 + self.i]))

    def reporting(self) -> None:
        """News and incidents that a source links to the subject."""
        t = self.t
        rows = sorted([*self.p.objs("news"), *self.p.objs("incident")], key=lambda o: o.observed_at, reverse=True)
        if rows:
            self.chapter(t("Related News and Incidents", "Berita & Insiden Terkait"), [["table", [t("Date", "Tanggal"), t("Title", "Judul"), t("Source", "Sumber")],
                [[day(o.observed_at, self.lang), o.title[:160], self.names.get(o.source_key, o.source_key)] for o in rows[: self.rows]], [28, 104, 42]]])  # fmt: skip

    def pivots(self, o: Any) -> None:
        """Other indicators on the same host or of the same malware. A shared family is a lead, not a link."""
        t, db, value = self.t, self.db, str(getattr(o, "value", ""))
        host = re.sub(r"^[a-z]+://([^/:?#]+).*$", r"\1", value.lower())
        rows: list[tuple[Any, str]] = []
        if value and re.search(r"[a-z]", host) and "." in host and "@" not in host:
            near = select(Ioc).where(Ioc.value != value, Ioc.value.contains(host, autoescape=True)).order_by(Ioc.last_seen.desc()).limit(self.rows)
            rows += [(x, t("Same host", "Host yang sama")) for x in db.scalars(near)]
        elif value and re.fullmatch(r"[\d.]+", host):
            near = select(Ioc).where(Ioc.value != value, Ioc.value.regexp_match(rf"//{re.escape(host)}[:/]")).order_by(Ioc.last_seen.desc()).limit(self.rows)
            rows += [(x, t("Same address", "Alamat yang sama")) for x in db.scalars(near)]
        if family := getattr(o, "malware", ""):
            seen = {x.id for x, _w in rows}
            same = select(Ioc).where(Ioc.malware == family, Ioc.value != value).order_by(Ioc.last_seen.desc()).limit(self.rows)
            rows += [(x, t(f"Same malware: {family}", f"Malware sama: {family}")) for x in db.scalars(same) if x.id not in seen]
        if rows:
            self.chapter(t("Pivot: Other Indicators to Check", "Pivot: Indikator Lain yang Perlu Dicek"), [
                ["p", t("Indicators on the same host or of the same malware family. A shared family is a lead for the search, not proof that they belong to one attack.", "Indikator di host yang sama atau dari keluarga malware yang sama. Kesamaan keluarga adalah petunjuk pencarian, bukan bukti bahwa semuanya berasal dari satu serangan.")],
                ["table", [t("Indicator", "Indikator"), t("Type", "Tipe"), t("Why listed", "Alasan"), t("Last seen", "Terakhir terlihat")],
                 [[x.value[:140], IOC_TYPES.get(x.ioc_type, x.ioc_type.upper()), why, day(x.last_seen, self.lang)] for x, why in rows[: self.rows]], [78, 20, 46, 30]]])  # fmt: skip

    # ------------------------------------------------------------------- by kind
    def assessment(self) -> tuple[str, str]:
        """A transparent CIT RADAR rating for an actor. The basis is always shown."""
        p, t = self.p, self.t
        year = now() - timedelta(days=365)
        recent = [o for k in ("victim", "campaign", "incident", "news") for o in p.objs(k) if (getattr(o, "last_seen", None) or o.observed_at) >= year]
        facts = [(any(v.is_kev for v in p.objs("vulnerability")), t("exploits vulnerabilities in CISA KEV", "mengeksploitasi kerentanan di CISA KEV")),
                 (len(p.techniques) >= 20, t(f"{len(p.techniques)} recorded techniques", f"{len(p.techniques)} teknik tercatat")),
                 (len(p.objs("malware")) >= 5, t(f"{len(p.objs('malware'))} malware families and tools", f"{len(p.objs('malware'))} malware dan tool")),
                 (bool(recent), t("activity recorded in the last 12 months", "aktivitas tercatat dalam 12 bulan terakhir"))]  # fmt: skip
        hits = [name for ok, name in facts if ok]
        level = "high" if len(hits) >= 3 else "medium" if len(hits) == 2 else "low"
        return level, self.join(hits) or t("little is recorded", "data yang tercatat sedikit")

    def motive(self) -> str:
        text = self.p.text()
        hits = [(en, idn)[self.i] for pattern, en, idn in _MOTIVES if re.search(pattern, text, re.I)]
        if self.p.kind == "ransomware_group" and not hits:
            hits = [_MOTIVES[1][1 + self.i]]
        return self.join(hits[:2]) or self.t("Not stated by the sources", "Tidak disebut sumber")

    def actor(self) -> tuple[list[str], list[list[str]], list[list[str]]]:
        p, t = self.p, self.t
        obj = next((o for k, o in p.seeds if k == "actor"), None)
        group = any(k == "ransomware_group" for k, _o in p.seeds) or getattr(obj, "kind", "") == "ransomware_group"
        origin = obj.attribution if obj else ""
        tactics, malware = by_tactic(p), p.objs("malware")
        codes = list(dict.fromkeys(p.all("target_countries")))
        sectors = [tr(s, self.lang, cap=True) for s in p.all("target_sectors")]
        aka = self.join(p.names, 5)
        what = t("a ransomware and extortion group", "kelompok ransomware dan pemerasan") if group else t("a threat actor", "kelompok pelaku ancaman siber")
        first = t(f"**{p.name}**{f', also known as {aka},' if aka else ''} is {what}", f"**{p.name}**{f', juga dikenal sebagai {aka},' if aka else ''} adalah {what}")
        if origin:
            conf = tr(obj.attribution_confidence, self.lang)
            first += t(f" with a suspected origin in {self.c(origin)} ({conf} confidence)", f" yang diduga berasal dari {self.c(origin)} (tingkat keyakinan {conf})")
        first += "."
        if p.since:
            first += t(f" According to the sources it has been active since at least {p.since}.", f" Menurut sumber, kelompok ini aktif sejak setidaknya tahun {p.since}.")
        first += t(f" Motivation: {self.motive().lower()}.", f" Motivasi: {self.motive().lower()}.") if t("Not", "Tidak") not in self.motive()[:5] else ""
        have = self.counts([(len(p.techniques), "MITRE ATT&CK techniques", "teknik MITRE ATT&CK"), (len({_same(m.name) for m in malware} | {_same(x) for x in p.all("tools")}), "malware families and tools", "malware dan tool"),
                            (len(p.objs("vulnerability")), "exploited vulnerabilities", "kerentanan yang dieksploitasi"), (len(p.objs("campaign")), "campaigns", "campaign"), (len(p.iocs), "linked indicators", "indikator terkait")])  # fmt: skip
        second = t(f"The sources record {have}.", f"Sumber mencatat {have}.") if have else t("The sources record no techniques, malware or indicators.", "Sumber tidak mencatat teknik, malware, atau indikator.")
        if tactics:
            top = sorted(tactics, key=lambda k: -len(tactics[k]))[:3]
            second += t(f" Its known methods concentrate on {self.join([label(k) for k in top])}: it {self.join([TACTICS[k][0] for k in top])}.", f" Metode yang diketahui terpusat pada {self.join([label(k) for k in top])}, yaitu {self.join([TACTICS[k][1] for k in top])}.")
        third = ""
        if codes or sectors:
            third = t(f"Recorded targets: {self.join(sectors, 6) or 'sectors not named'}; {self.join([self.c(c) for c in codes], 8) or 'countries not named'}.",
                      f"Target yang tercatat: {self.join(sectors, 6) or 'sektor tidak disebut'}; negara {self.join([self.c(c) for c in codes], 8) or 'tidak disebut'}.")  # fmt: skip
            if "ID" in codes:
                third += t(" Indonesia is among the targets.", " Indonesia termasuk di antara targetnya.")
        level, basis = self.assessment()
        entry = self.join([x["name"] for x in tactics.get("initial access", [])], 5)
        none = t("Not stated by the sources", "Tidak disebut sumber")
        table = [[t("Active since", "Aktif sejak"), p.since or none], [t("Suspected origin", "Dugaan asal"), f"{self.c(origin)} ({t('confidence', 'keyakinan')}: {tr(obj.attribution_confidence, self.lang)})" if origin else none],
                 [t("Motivation", "Motivasi"), self.motive()], [t("Main targets", "Target utama"), self.join(sectors, 8) or none],
                 [t("Target region", "Wilayah target"), f"{len(codes)} {t('countries', 'negara')}: {self.join([self.c(c) for c in codes], 10)}" if codes else none], [t("Initial access", "Vektor akses awal"), entry or none],
                 [t("CIT RADAR threat level", "Tingkat ancaman (penilaian CIT RADAR)"), f"{tr(level, self.lang).upper()}: {basis}"]]  # fmt: skip
        blocks: list[list[Any]] = [["p", (t(f"Sources suspect that {p.name} operates from {self.c(origin)}, with {tr(obj.attribution_confidence, self.lang)} confidence. This is an assessment by the sources, not an established fact.",
                                             f"Sumber menduga {p.name} beroperasi dari {self.c(origin)} dengan tingkat keyakinan {tr(obj.attribution_confidence, self.lang)}. Ini penilaian sumber, bukan fakta yang sudah pasti.") if origin else
                                           t("The sources do not name an origin.", "Sumber tidak menyebut asal kelompok ini."))
                                    + (t(f" Security vendors use {len(p.names)} other names for it:", f" Vendor keamanan memakai {len(p.names)} nama lain untuknya:") if p.names else "")]]  # fmt: skip
        if p.names:
            blocks.append(["chips", p.names[:40]])
        self.quote(blocks)
        self.chapter(t("Attribution and Aliases", "Atribusi & Alias"), blocks)
        self.targeting()
        self.ttp()
        self.vulnerabilities()
        self.campaigns()
        self.indicators()
        self.defend()
        kpis = [[str(len(p.names)), "Alias"], [str(len(p.techniques)), t("MITRE techniques", "Teknik MITRE")], [num(self.claims, self.lang), t("Leak-site claims", "Klaim leak site")] if self.claims else [str(len(codes)), t("Target countries", "Negara target")], [num(len(p.iocs), self.lang), "IOC"], [p.since or "—", t("Active since", "Aktif sejak")]]  # fmt: skip
        return [first, second, third], table, kpis

    def campaign(self) -> tuple[list[str], list[list[str]], list[list[str]]]:
        p, t, c = self.p, self.t, self.p.main
        who = self.join([a.name for a in p.objs("actor")], 5)
        span = f"{day(c.first_seen, self.lang)} – {day(c.last_seen, self.lang)}"
        first = t(f"**{p.name}** is a campaign: a series of attacks with a common goal, method or infrastructure. Recorded period: {span}.", f"**{p.name}** adalah campaign, yaitu rangkaian serangan dengan tujuan, metode, atau infrastruktur yang sama. Periode tercatat: {span}.")
        first += t(f" It is attributed to {who}.", f" Campaign ini diatribusikan ke {who}.") if who else t(" No actor is linked to it with evidence.", " Belum ada aktor yang terkait lewat bukti.")
        have = self.counts([(len(p.techniques), "techniques", "teknik"), (len(p.objs("malware")), "malware families and tools", "malware dan tool"),
                            (len(p.objs("vulnerability")), "vulnerabilities", "kerentanan"), (len(p.iocs), "indicators", "indikator")])  # fmt: skip
        second = t(f"It is linked to {have}.", f"Campaign ini terkait dengan {have}.") if have else ""
        blocks: list[list[Any]] = [["table", [t("Aspect", "Aspek"), t("Recorded", "Tercatat")], [["ID", c.external_id], [t("Aliases", "Alias"), self.join(p.names, 10) or "—"], [t("Period", "Periode"), span], [t("Attributed to", "Diatribusikan ke"), who or "—"]], [50, 124]]]  # fmt: skip
        self.quote(blocks)
        self.chapter(t("Campaign Overview", "Gambaran Campaign"), blocks)
        if p.all("target_sectors") or p.all("target_countries"):
            self.targeting()
        self.actors()
        self.ttp()
        if not p.techniques:
            self.inherited()
        self.vulnerabilities()
        self.indicators()
        self.reporting()
        self.defend()
        kpis = [[str(len(p.techniques)), t("MITRE techniques", "Teknik MITRE")], [str(len(p.objs("malware"))), "Malware / tool"], [str(len(p.objs("vulnerability"))), "CVE"], [num(len(p.iocs), self.lang), "IOC"], [p.since or "—", t("Active since", "Aktif sejak")]]  # fmt: skip
        return [first, second], [[t("Attributed to", "Diatribusikan ke"), who or "—"], [t("Period", "Periode"), span], [t("Severity", "Tingkat keparahan"), tr(c.severity, self.lang, cap=True)]], kpis

    def malware(self) -> tuple[list[str], list[list[str]], list[list[str]]]:
        p, t, m = self.p, self.t, self.p.main
        users = [a.name for k in ("actor", "ransomware_group") for a in p.objs(k)]
        kind = t("a tool that attackers also use", "tool yang juga dipakai penyerang") if m.kind == "tool" else t("malicious software", "perangkat lunak berbahaya")
        first = t(f"**{p.name}** is {kind}. {function_of(m, 0)}.", f"**{p.name}** adalah {kind}. {function_of(m, 1)}.") + (t(f" It runs on {self.join(m.platforms, 6)}.", f" Berjalan di {self.join(m.platforms, 6)}.") if m.platforms else "")
        second = t(f"{len(set(users))} actors, {len(p.objs('campaign'))} campaigns and {num(len(p.iocs), self.lang)} indicators are linked to it with evidence.", f"{len(set(users))} aktor, {len(p.objs('campaign'))} campaign, dan {num(len(p.iocs), self.lang)} indikator terkait lewat bukti yang tercatat.")
        table = [[t("Function", "Fungsi"), function_of(m, self.i)], ["Platform", self.join(m.platforms) or "—"], [t("Aliases", "Alias"), self.join(p.names, 10) or "—"], [t("Used by", "Dipakai oleh"), self.join(users, 10) or "—"]]
        blocks: list[list[Any]] = [["table", [t("Aspect", "Aspek"), t("Recorded", "Tercatat")], table, [50, 124]]]
        self.quote(blocks)
        self.chapter(t("Malware Profile", "Profil Malware"), blocks)
        self.actors()
        self.campaigns()
        self.vulnerabilities()
        self.indicators()
        self.defend()
        self.actions.append(("high", t(f"Allow {p.name} only for approved administrators and alert on every other use.", f"Izinkan {p.name} hanya untuk administrator yang disetujui dan beri peringatan untuk pemakaian lain.") if m.kind == "tool" else
                             t(f"Check that endpoint protection detects {p.name}. If it is found, isolate the device, change the credentials used on it and reinstall it.", f"Pastikan endpoint protection mendeteksi {p.name}. Jika ditemukan, isolasi perangkatnya, ganti kredensial yang dipakai di sana, dan pasang ulang.")))  # fmt: skip
        return [first, second], table, [[str(len(set(users))), t("Actors", "Aktor")], [str(len(p.objs("campaign"))), "Campaign"], [num(len(p.iocs), self.lang), "IOC"], [str(len(m.platforms)), "Platform"]]

    def vulnerability(self) -> tuple[list[str], list[list[str]], list[list[str]]]:
        p, t, v, db = self.p, self.t, self.p.main, self.db
        kev = db.scalar(select(KevEntry).where(KevEntry.cve_id == v.cve_id))
        exploits = db.scalars(select(ExploitReference).where(ExploitReference.cve_id == v.cve_id).order_by(ExploitReference.published.desc())).all()
        advisories = db.scalars(select(SecurityAdvisory).where(SecurityAdvisory.cve_id == v.cve_id)).all()
        score, vector = v.cvss_v3_score or v.cvss_v4_score, v.cvss_v3_vector or v.cvss_v4_vector
        parts, products, fixed = vector_parts(vector), self.products(v, 4), self.fixed(v)
        cwes = [c for c in v.cwes if c in cwe_catalog()["items"]]
        actors = [a.name for k in ("actor", "ransomware_group") for a in p.objs(k)]
        pct = percent(v.epss_score, self.lang) if v.epss_score is not None else "—"
        first = t(f"**{v.cve_id}** is a vulnerability" + (f" in {products}" if products else ""), f"**{v.cve_id}** adalah kerentanan" + (f" pada {products}" if products else ""))
        first += t(f", rated {v.severity} with CVSS {score}.", f", berperingkat {tr(v.severity, 'id')} dengan skor CVSS {score}.") if score else t(". NVD has not published a CVSS score yet.", ". NVD belum menerbitkan skor CVSS.")
        if parts.get("AV") == "N":
            first += t(" It can be attacked over the network", " Celah ini bisa diserang lewat jaringan") + (t(" without an account.", " tanpa login.") if parts.get("PR") == "N" else ".")
        if kev:
            second = t(f"CISA confirms that attackers use it: it has been in the KEV catalog since {day(kev.date_added, self.lang)}.", f"CISA memastikan celah ini dipakai dalam serangan: masuk katalog KEV sejak {day(kev.date_added, self.lang)}.")
            second += t(" Ransomware groups use it too.", " Grup ransomware juga memakainya.") if kev.known_ransomware else ""
        else:
            second = t("It is not in the CISA KEV catalog, so attacks are not confirmed there.", "Celah ini tidak ada di katalog CISA KEV, jadi serangannya belum terkonfirmasi di sana.")
        second += t(f" EPSS gives a {pct} probability of exploitation in the next 30 days.", f" EPSS memperkirakan peluang dieksploitasi dalam 30 hari ke depan sebesar {pct}.") if v.epss_score is not None else ""
        third = t(f"Actors linked with evidence: {self.join(actors, 6)}.", f"Aktor yang terkait lewat bukti: {self.join(actors, 6)}.") if actors else ""
        third += (" " if third else "") + (t(f"Fixed versions are available: {self.join(fixed, 5)}.", f"Versi aman sudah tersedia: {self.join(fixed, 5)}.") if fixed else t("The collected sources list no fixed version.", "Sumber yang terkumpul tidak mencantumkan versi aman."))
        table = [["CVSS", f"{score} ({tr(v.severity, self.lang)})" if score else "—"], ["EPSS", pct], ["CISA KEV", t("Listed", "Tercantum") + f", {day(kev.date_added, self.lang)}" if kev else t("Not listed", "Tidak tercantum")],
                 [t("Public exploit", "Exploit publik"), t(f"{len(exploits)} in Exploit-DB", f"{len(exploits)} di Exploit-DB") if exploits else t("Referenced by a source", "Dirujuk oleh sumber") if v.has_exploit else t("None recorded", "Tidak tercatat")],
                 [t("Affected product", "Produk terdampak"), products or "—"], [t("Fixed version", "Versi aman"), self.join(fixed, 8) or "—"], [t("Published", "Dipublikasikan"), day(v.published_at, self.lang)]]  # fmt: skip
        blocks: list[list[Any]] = []
        self.quote(blocks)
        for c in cwes[:3]:
            text = CWE_ID.get(c) if self.i else cwe_catalog()["items"][c]["description"]
            blocks.append(["p", f"**{c}: {cwe_name(c)}.** {text or ''}{'.' if text and not text.endswith('.') else ''}"])
        if parts:
            labels = _VEC_ID if self.i else _VECTOR
            rows = [[label, values[parts[k]]] for k, (label, values) in labels.items() if parts.get(k) in values]
            loss = {"H": "Hilang sepenuhnya", "L": "Hilang sebagian"} if self.i else {k: x.capitalize() for k, x in _IMPACT.items()}
            rows += [[name, loss.get(next((parts[k] for k in keys if k in parts), "N"), t("No loss", "Tidak terdampak"))]
                     for keys, name in ((("C", "VC"), t("Confidentiality", "Kerahasiaan data")), (("I", "VI"), t("Integrity", "Keutuhan data")), (("A", "VA"), t("Availability", "Ketersediaan layanan")))]  # fmt: skip
            blocks += [["h2", t("How It Can Be Attacked", "Cara Celah Ini Diserang")], ["p", t(f"Decoded from the vector {vector}.", f"Dibaca dari vektor {vector}.")], ["table", [t("Aspect", "Aspek"), t("Meaning", "Arti")], rows, [50, 124]]]
            hurt = [k for k, keys in (("C", ("C", "VC")), ("I", ("I", "VI")), ("A", ("A", "VA"))) if next((parts[x] for x in keys if x in parts), "N") != "N"]
            named = {"C": t("reads data", "membaca data"), "I": t("changes data or runs code", "mengubah data atau menjalankan kode"), "A": t("stops the service", "menghentikan layanan")}
            flow = [[t("Reach", "Jangkauan"), labels["AV"][1].get(parts.get("AV", ""), "—")], [t("Requirements", "Syarat"), self.join([labels["PR"][1].get(parts.get("PR", ""), ""), labels["UI"][1].get(parts.get("UI", ""), "") if parts.get("UI", "N") != "N" else ""]) or "—"],
                    [t("Weakness used", "Celah yang dipakai"), cwe_name(cwes[0]) if cwes else v.cve_id], [t("Result", "Akibat"), self.join([named[k] for k in hurt]) or t("No direct loss", "Tidak ada dampak langsung")]]  # fmt: skip
            blocks += [["flow", flow, t(f"How an attack on {v.cve_id} proceeds, derived from its CVSS vector", f"Jalannya serangan pada {v.cve_id}, diturunkan dari vektor CVSS")]]
            if hurt:
                blocks += [["h2", t("Impact", "Dampak")], ["ul", [LOSS[k][self.i] for k in hurt]]]
        self.chapter(t("Vulnerability Details", "Rincian Kerentanan"), blocks)
        if v.products:
            self.chapter(t("Affected Products and Fixed Versions", "Produk Terdampak & Versi Aman"), [["table", ["Vendor", t("Product", "Produk"), t("Affected versions", "Versi terdampak"), t("Fixed version", "Versi aman")],
                [[str(x.get("vendor") or "—").replace("_", " "), str(x.get("product") or "—").replace("_", " "), "; ".join(map(str, (x.get("affected") or [])[:8])) or "—", "; ".join(map(str, (x.get("fixed") or [])[:8])) or "—"] for x in v.products[: self.rows]], [36, 40, 58, 40]]])  # fmt: skip
        status: list[list[Any]] = [["p", second]]
        if kev:
            status.append(["table", [t("CISA KEV", "CISA KEV"), ""], [[t("Added", "Ditambahkan"), day(kev.date_added, self.lang)], [t("Due date for US agencies", "Tenggat instansi AS"), day(kev.due_date, self.lang)],
                [t("Used by ransomware", "Dipakai ransomware"), t("Yes", "Ya") if kev.known_ransomware else t("Not recorded", "Tidak tercatat")],
                [t("Required action", "Tindakan yang diminta"), kev.required_action if not self.i else self.quotes.get(kev.required_action, "Terapkan mitigasi sesuai petunjuk vendor, atau hentikan pemakaian produk jika mitigasi tidak tersedia.")]], [50, 124]])  # fmt: skip
        if exploits:
            status += [["p", t("Public exploits listed in Exploit-DB. They show that an attack is practical; do not run them outside a test environment.", "Exploit publik yang tercantum di Exploit-DB. Ini menunjukkan serangannya bisa dilakukan; jangan jalankan di luar lingkungan uji.")],
                       ["table", ["EDB", t("Title", "Judul"), "Platform", t("Published", "Terbit")], [[str(e.edb_id), e.title[:140], e.platform or "—", day(e.published, self.lang)] for e in exploits[: self.rows]], [18, 98, 28, 30]]]  # fmt: skip
        if advisories:
            status += [["p", t("GitHub security advisories for this vulnerability:", "Advisory keamanan GitHub untuk celah ini:")],
                       ["table", ["GHSA", t("Package", "Paket"), t("Vulnerable", "Rentan"), t("Patched", "Diperbaiki")],
                        [[a.ghsa_id, str(x.get("name") or "—"), str(x.get("vulnerable") or x.get("vulnerable_range") or "—"), str(x.get("patched") or "—")] for a in advisories for x in a.packages[:6]][: self.rows], [44, 50, 50, 30]]]  # fmt: skip
        scores = db.scalars(select(EpssScore).where(EpssScore.cve_id == v.cve_id).order_by(EpssScore.score_date)).all()
        changes = [e for n, e in enumerate(scores) if n in (0, len(scores) - 1) or abs(e.score - scores[n - 1].score) >= 0.01]
        if len(changes) > 1:
            status += [["h2", t("EPSS History", "Riwayat EPSS")], ["p", t("Dates on which the predicted probability of exploitation changed.", "Tanggal saat perkiraan peluang eksploitasi berubah.")],
                       ["table", [t("Date", "Tanggal"), "EPSS", t("Percentile", "Persentil")], [[day(e.score_date, self.lang), percent(e.score, self.lang), num(round(e.percentile * 100, 1), self.lang)] for e in changes[-12:]], [58, 58, 58]]]  # fmt: skip
        self.chapter(t("Exploitation Status", "Status Eksploitasi"), status)
        self.actors()
        self.campaigns()
        self.inherited()
        self.indicators()
        self.reporting()
        look = [t("Record which systems run the product, their version and whether they are reachable from the internet.", "Catat sistem yang memakai produk ini, versinya, dan apakah terjangkau dari internet.")]
        if parts.get("AV") == "N":
            look.append(t("Search web, WAF and application logs of the product for unusual requests and errors, from the publication date on.", "Cari permintaan dan error yang tidak biasa di log web, WAF, dan aplikasi produk ini sejak tanggal publikasi."))
        look += [t("Look for new processes, files, accounts and scheduled tasks on affected systems, created by the service account of the product.", "Cari proses, berkas, akun, dan scheduled task baru di sistem terdampak yang dibuat oleh akun layanan produk ini."),
                 t("Review outgoing connections of affected systems to addresses they did not contact before.", "Tinjau koneksi keluar dari sistem terdampak ke alamat yang sebelumnya tidak pernah dihubungi."),
                 t("After the update, confirm the version with a scan and keep the logs for at least 90 days.", "Setelah pembaruan, pastikan versinya lewat pemindaian dan simpan log setidaknya 90 hari.")]  # fmt: skip
        self.chapter(t("Detection and Hunting", "Deteksi & Threat Hunting"), [["p", t("General guidance for this kind of vulnerability. It is not a list of traces seen in real attacks.", "Panduan umum untuk jenis kerentanan ini, bukan daftar jejak yang terlihat di serangan nyata.")], ["ul", look]])
        urgent = "critical" if kev else "high" if v.has_exploit or (v.epss_score or 0) >= 0.1 or v.severity in ("critical", "high") else "medium"
        self.actions.append((urgent, t(f"Update to a fixed version: {self.join(fixed, 5)}.", f"Perbarui ke versi aman: {self.join(fixed, 5)}.") if fixed else t("Follow the vendor advisory for a fix or workaround.", "Ikuti advisory vendor untuk perbaikan atau solusi sementara.")))
        self.actions.append(("high", t(f"Search the asset inventory for {products or 'the affected product'} and compare the installed versions.", f"Cari {products or 'produk terdampak'} di inventaris aset dan bandingkan versi yang terpasang.")))
        if parts.get("AV") == "N":
            self.actions.append(("high", t("Until it is patched, take the service off the internet or limit access with a firewall, VPN or WAF.", "Sebelum ditambal, cabut layanan dari internet atau batasi aksesnya dengan firewall, VPN, atau WAF.")))
        if kev or v.has_exploit:
            self.actions.append(("high", t("Review the logs of affected systems for signs of compromise from before the update. Patching does not remove an attacker who is already inside.", "Periksa log sistem terdampak untuk tanda kompromi sebelum pembaruan. Patch tidak mengeluarkan penyerang yang sudah masuk.")))
        if p.iocs:
            self.actions.append(("medium", t("Search logs for the indicators of the related campaigns.", "Cari indikator dari campaign terkait di log.")))
        kpis = [[str(score or "—"), "CVSS"], [pct, "EPSS"], [t("Yes", "Ya") if kev else t("No", "Tidak"), "CISA KEV"], [str(len(set(actors))), t("Actors", "Aktor")], [str(v.published_at.year) if v.published_at else "—", t("Published", "Terbit")]]  # fmt: skip
        return [first, second, third], table, kpis

    def indicator(self) -> tuple[list[str], list[list[str]], list[list[str]]]:
        p, t, o, db = self.p, self.t, self.p.main, self.db
        kind = IOC_TYPES.get(getattr(o, "ioc_type", ""), "") or {"phishing": "Phishing", "victim": t("Leak-site claim", "Klaim leak site"), "incident": t("Incident", "Insiden")}.get(p.kind, tr(p.kind, self.lang, cap=True))
        records = [(self.names.get(s.source_key, s.source_key), s) for e, x in p.seeds for s in db.scalars(select(SourceRecord).where(SourceRecord.entity_type == e, SourceRecord.entity_id == x.id).limit(20))]
        sources = self.join([n for n, _s in records])
        malware = self.join([*([o.malware] if getattr(o, "malware", "") else []), *(m.name for m in p.objs("malware"))], 6)
        camp = self.join([c.name for c in p.objs("campaign")], 4)
        first = t(f"**{p.name}** ({kind}) is recorded by {sources or 'the sources'}.", f"**{p.name}** ({kind}) tercatat di {sources or 'sumber'}.")
        first += t(f" It is linked to {malware}.", f" Terkait dengan {malware}.") if malware else ""
        first += t(f" It appears in the campaign or event {camp}.", f" Muncul dalam campaign atau event {camp}.") if camp else ""
        second = t("Contact with this indicator is a reason to investigate, not proof of a compromise.", "Kontak dengan indikator ini adalah alasan untuk menyelidiki, bukan bukti bahwa sistem sudah disusupi.")
        table = [[t("Type", "Tipe"), kind], [t("Confidence", "Keyakinan"), tr(o.confidence, self.lang, cap=True)], [t("Reputation", "Reputasi"), tr(getattr(o, "reputation", "") or getattr(o, "verification", "") or "—", self.lang, cap=True)],
                 ["Malware", malware or "—"], [t("Description of the source", "Keterangan sumber"), getattr(o, "threat_label", "") or "—"],
                 [t("Registered in", "Terdaftar di"), self.c(getattr(o, "country", None) or getattr(o, "hosting_country", None)) if getattr(o, "country", None) or getattr(o, "hosting_country", None) else "—"],
                 [t("First seen", "Pertama terlihat"), day(getattr(o, "first_seen", None) or o.observed_at, self.lang)], [t("Last seen", "Terakhir terlihat"), day(getattr(o, "last_seen", None) or o.updated_at, self.lang)]]  # fmt: skip
        blocks: list[list[Any]] = [["p", t("The country is where an address is registered. It does not show where the attacker is.", "Negara menunjukkan tempat alamat terdaftar, bukan lokasi penyerang.")]]
        if records:
            blocks.append(["table", [t("Source", "Sumber"), t("Record", "Catatan"), t("Last collected", "Terakhir diambil")], [[n, s.external_id[:110], day(s.last_seen, self.lang)] for n, s in records[: self.rows]], [44, 96, 34]])
        self.chapter(t("Indicator Profile", "Profil Indikator"), blocks)
        family = {_same(o.malware): o.malware} if getattr(o, "malware", "") else {}
        known = p.objs("malware") or (list(db.scalars(select(Malware).where(func.lower(Malware.name) == o.malware.lower()).limit(1))) if family else [])
        if known:
            self.chapter(t("Linked Malware", "Malware Terkait"), [["table", ["Malware", t("Function", "Fungsi"), "Platform"], [[m.name, function_of(m, self.i), ", ".join(m.platforms[:4]) or "—"] for m in known[: self.rows]], [44, 86, 44]],
                *([["quote", f"{known[0].name}, {self.names.get(known[0].source_key, known[0].source_key)}" + ("" if known[0].description.strip() in self.quotes else t(" (original text)", " (kutipan asli)")), self.quotes.get(known[0].description.strip(), known[0].description.strip())[:900]]] if known[0].description else [])])  # fmt: skip
        self.actors()
        self.campaigns()
        self.inherited()
        self.pivots(o)
        p.iocs = p.iocs[: IOC_LIMIT.get(self.detail, 100)]
        if p.iocs:
            self.indicators()
        self.reporting()
        if hunt := HUNT.get("URL" if p.kind == "phishing" and str(getattr(o, "value", "")).startswith("http") else "DOMAIN" if p.kind == "phishing" else kind):
            self.chapter(t("Hunting Guide", "Panduan Threat Hunting"), [["p", t(f"Where to search for {p.name} in your own logs. Cover at least the period since it was first seen.", f"Tempat mencari {p.name} di log Anda. Cakup setidaknya periode sejak pertama kali terlihat.")],
                ["table", [t("Log source", "Sumber log"), t("What to search", "Yang dicari")], [[h[0], h[1 + self.i]] for h in hunt], [50, 124]]])  # fmt: skip
        self.actions += [("high", t("Search firewall, proxy, DNS, mail and endpoint logs of the last 90 days for this indicator.", "Cari indikator ini di log firewall, proxy, DNS, email, dan endpoint selama 90 hari terakhir.")),
                         ("high" if o.confidence == "high" else "medium", t("Block it with an expiry date, after checking its reputation.", "Blokir dengan tanggal kedaluwarsa, setelah reputasinya diperiksa.")),
                         ("high", t("If an internal device had contact: isolate it, find the responsible process and change the credentials used on it.", "Jika ada perangkat internal yang pernah berhubungan: isolasi, cari proses penyebabnya, dan ganti kredensial yang dipakai di sana."))]  # fmt: skip
        return [first, second], table, [[kind, t("Type", "Tipe")], [tr(o.confidence, self.lang, cap=True), t("Confidence", "Keyakinan")], [str(len({n for n, _s in records})), t("Sources", "Sumber")], [str(len(p.objs("campaign"))), "Campaign"]]

    def write(self) -> dict[str, Any]:
        kind = {"ransomware_group": "actor", "actor": "actor", "campaign": "campaign", "malware": "malware", "vulnerability": "vulnerability"}.get(self.p.kind, "indicator")
        summary, table, kpis = getattr(self, kind)()
        refs: dict[str, dict[str, str]] = {}  # one entry per address, with a title when any source gives one
        for r in self.p.all("references"):
            r = r if isinstance(r, dict) else {"url": r}
            if str(r.get("url", "")).startswith("http") and "Broken Link" not in (r.get("tags") or []):
                known = refs.setdefault(r["url"], {"url": r["url"], "title": ""})
                known["title"] = known["title"] or r.get("title") or ""
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        p = self.p
        figures = {"aliases": len(p.names), "since": p.since, "techniques": len(p.techniques), "malware": len(p.objs("malware")), "vulnerabilities": len(p.objs("vulnerability")),
                   "campaigns": len(p.objs("campaign")), "iocs": len(p.iocs), "claims": self.claims}  # fmt: skip
        return {"name": self.p.name, "kind": self.p.kind, "figures": figures, "aliases": self.p.names, "summary": [s for s in summary if s], "assessment": table, "kpis": kpis, "chapters": self.chapters,
                "actions": [{"priority": a, "text": b} for a, b in sorted(dict.fromkeys(self.actions), key=lambda x: order[x[0]])], "references": list(refs.values())[:40]}  # fmt: skip


def texts_of(db: Session, groups: list[tuple[str, list[tuple[str, Any]]]]) -> list[str]:
    """Texts by sources that the report quotes. A model may translate them when the report is not in English."""
    out = []
    for _asked, seeds in groups:
        for etype, o in sorted(seeds, key=lambda s: ORDER.index(s[0]))[:3]:
            out.append((getattr(o, "description", "") or getattr(o, "summary", "") or "").strip())
            if etype == "vulnerability" and (k := db.scalar(select(KevEntry).where(KevEntry.cve_id == o.cve_id))):
                out.append(k.required_action)
    return [x for x in dict.fromkeys(out) if x]


def build(db: Session, groups: list[tuple[str, list[tuple[str, Any]]]], lang: str, detail: str, quotes: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """One dossier per subject. groups holds what was asked and the records that describe it."""
    return [Writer(db, gather(db, seeds, lang, asked), lang, detail, quotes or {}).write() for asked, seeds in groups if seeds]


# ----------------------------------------------------------------------- one finding in one or two sentences
def sentence(f: dict[str, Any], lang: str) -> str:
    """What a finding says, built from its facts in the language of the report."""
    x, i = f["facts"], int(lang == "id")

    def t(en: str, idn: str) -> str:
        return idn if i else en

    where = joined([tr(x.get("sector"), lang), country(x["country"], lang) if x.get("country") else ""], lang)
    if f["type"] == "vulnerability":
        parts, weak = vector_parts(x.get("vector")), [cwe_name(c) for c in x.get("cwes", []) if c in cwe_catalog()["items"]][:1]
        out = t(f"Vulnerability in {joined(x.get('products', []), lang, 3) or 'the named product'}", f"Kerentanan pada {joined(x.get('products', []), lang, 3) or 'produk yang disebut'}") + (f" ({weak[0]})." if weak else ".")
        if i and (note := next((CWE_ID[c] for c in x.get("cwes", []) if c in CWE_ID), "")):
            out += f" {note}."
        if parts.get("AV") == "N":
            out += t(" It can be attacked over the network", " Bisa diserang lewat jaringan") + (t(" without an account.", " tanpa login.") if parts.get("PR") == "N" else ".")
        if x.get("is_kev"):
            out += t(" CISA confirms attacks", " CISA memastikan celah ini dipakai dalam serangan") + (t(", also by ransomware groups.", ", termasuk oleh grup ransomware.") if x.get("kev_ransomware_use") else ".")
        fixed = joined(x.get("fixed_versions", []), lang, 4)
        return out + (t(f" Fixed in {fixed}.", f" Versi aman: {fixed}.") if fixed else t(" The source lists no fixed version.", " Sumber tidak mencantumkan versi aman."))
    if f["type"] == "victim":
        return t(f"The group {x.get('group_name')} claims an attack on {x.get('victim') or f['title']}{f' ({where})' if where else ''} on its leak site. It is an unverified claim by criminals unless marked otherwise.",
                 f"Grup {x.get('group_name')} mengklaim serangan terhadap {x.get('victim') or f['title']}{f' ({where})' if where else ''} di leak site-nya. Ini klaim pelaku yang belum terverifikasi, kecuali ditandai lain.")  # fmt: skip
    if f["type"] == "phishing":
        return t(f"Reported phishing address{f' that imitates {x["brand"]}' if x.get('brand') else ''}. Block the domain and search mail and DNS logs.", f"Alamat phishing yang dilaporkan{f', meniru {x["brand"]}' if x.get('brand') else ''}. Blokir domainnya dan cari di log email serta DNS.")
    if f["type"] == "incident":
        out = f"{tr(x.get('kind', 'incident'), lang, cap=True)}{f' {t("at", "pada")} {x["victim"]}' if x.get('victim') else ''}{f' ({where})' if where else ''}, "
        out += t(f"reported by {f['source']}.", f"dilaporkan oleh {f['source']}.")
        if x.get("records_affected"):
            out += t(f" {num(x['records_affected'], lang)} records are affected.", f" Data terdampak: {num(x['records_affected'], lang)}.")
        return out + t(" The details are in the source.", " Rinciannya ada di tautan sumber.")
    if f["type"] in ("actor", "ransomware_group"):
        head = t("Ransomware group.", "Grup ransomware.") if f["type"] == "ransomware_group" else t("Threat actor", "Threat actor") + (t(f" with a suspected origin in {country(x['attribution'], lang)}.", f" yang diduga berasal dari {country(x['attribution'], lang)}.") if x.get("attribution") else ".")
        targets = joined([tr(s, lang) for s in x.get("target_sectors", [])], lang, 5)
        head += t(f" Targets: {targets}.", f" Target: {targets}.") if targets else ""
        score = x.get("score_components") or {}
        have = joined([f"{num(int(score[k]), lang)} {t(en, idn)}" for k, en, idn in (
            ("victims_30d", "leak-site claims in the last 30 days", "klaim leak site dalam 30 hari terakhir"), ("malware", "malware families and tools", "malware dan tool"),
            ("campaigns", "campaigns", "campaign"), ("campaign", "campaigns", "campaign"), ("exploited_cves", "exploited CVEs", "CVE yang dieksploitasi")) if score.get(k)], lang)  # fmt: skip
        return head + (t(f" On record: {have}.", f" Yang tercatat: {have}.") if have else "")
    if f["type"] == "ioc":
        return t("Indicator", "Indikator") + f" {IOC_TYPES.get(x.get('ioc_type', ''), '')}" + (t(f" tied to {x['malware']}.", f" yang terkait {x['malware']}.") if x.get("malware") else ".")
    return ""


__all__ = ["build", "sentence", "texts_of"]
