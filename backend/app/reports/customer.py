"""The body of a report about one customer: which assets are exposed, to what, why, and what to do first.

It reads the asset alerts, so the report and the Asset Alerts page always agree. The names of the customer and its assets
stay in the report; `for_ai` leaves them out of what a model receives.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import cmp_to_key
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import now
from app.intel import lookalike, score
from app.intel.assets import _objects
from app.intel.explain import _VECTOR, cwe_catalog, cwe_name, vector_parts
from app.intel.versions import compare, end_of_range
from app.models import (
    Asset,
    AssetAlert,
    Customer,
    CustomerDomain,
    DomainLookalike,
    IntelligenceSource,
    KevEntry,
    Vulnerability,
)
from app.reports import dossier
from app.reports.dossier import _VEC_ID, CHAIN, IOC_LIMIT, IOC_TYPES, LOSS, label, percent
from app.reports.lang import CWE_ID, TACTICS, country, day, joined, num, tr

CUSTOMER = "customer"
LABEL = "Customer Exposure Report"
RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
PER_ASSET = {"summary": 5, "standard": 12, "detailed": 40}
DETAILS = {"summary": 3, "standard": 8, "detailed": 15}
FINDINGS = {"summary": 10, "standard": 25, "detailed": 60}
OTHER = {"summary": 10, "standard": 20, "detailed": 40}


@dataclass
class Exposure:
    """The alerts of one asset."""

    ref: str
    asset: Asset
    cves: list[AssetAlert] = field(default_factory=list)  # affected, most urgent first
    others: list[AssetAlert] = field(default_factory=list)  # actors, campaigns, incidents and news linked to those CVEs
    check: list[AssetAlert] = field(default_factory=list)

    @property
    def product(self) -> str:
        return ", ".join(dict.fromkeys(p["product"].replace("_", " ") for p in self.asset.products)) or ""

    @property
    def kev(self) -> int:
        return sum(a.is_kev for a in self.cves)

    def count(self, *severities: str) -> int:
        return sum(a.severity in severities for a in self.cves)


@dataclass
class Case:
    customer: Customer
    exposures: list[Exposure]
    claims: list[AssetAlert]
    handling: Counter
    objects: dict[tuple[str, int], Any]
    kev: dict[str, KevEntry]
    cves: dict[int, tuple[AssetAlert, list[Exposure]]]  # by record: its alert and every asset it affects, most urgent first

    def linked(self, *kinds: str) -> dict[tuple[str, int], tuple[Any, list[tuple[Exposure, AssetAlert]]]]:
        out: dict[tuple[str, int], tuple[Any, list[tuple[Exposure, AssetAlert]]]] = {}
        for e in self.exposures:
            for a in e.others:
                if a.item_type in kinds and (obj := self.objects.get((a.item_type, a.item_id))):
                    out.setdefault((a.item_type, a.item_id), (obj, []))[1].append((e, a))
        return out


def urgency(a: AssetAlert) -> tuple:
    d = a.detail
    return (-a.is_kev, -bool(d.get("exploit")), -RANK.get(a.severity, 0), -(d.get("epss") or 0), -(d.get("cvss") or 0), a.title)


def load(db: Session, customer_id: int) -> Case:
    customer = db.get(Customer, customer_id)
    if customer is None:
        raise ValueError("The customer no longer exists")
    assets = db.scalars(select(Asset).where(Asset.customer_id == customer_id)).all()
    alerts = db.scalars(select(AssetAlert).where(AssetAlert.customer_id == customer_id)).all()
    by_asset: dict[int | None, list[AssetAlert]] = defaultdict(list)
    for a in alerts:
        if a.status != "resolved":
            by_asset[a.asset_id].append(a)
    exposures = []
    for asset in assets:
        mine = by_asset[asset.id]
        sure = [a for a in mine if a.state == "affected"]
        exposures.append(Exposure("", asset, sorted((a for a in sure if a.item_type == "vulnerability"), key=urgency),
                                  sorted((a for a in sure if a.item_type != "vulnerability"), key=lambda a: (a.observed_at, a.id), reverse=True),
                                  sorted((a for a in mine if a.state in ("check", "mention")), key=urgency)))  # fmt: skip
    exposures.sort(key=lambda e: (-e.kev, -e.count("critical"), -len(e.cves), e.asset.name.lower(), e.asset.id))
    for i, e in enumerate(exposures, 1):
        e.ref = f"A-{i:02d}"
    claims = sorted(by_asset[None], key=lambda a: (a.observed_at, a.id), reverse=True)
    cves: dict[int, tuple[AssetAlert, list[Exposure]]] = {}
    pairs = [(a, e) for e in exposures for a in e.cves]
    for a, e in sorted(pairs, key=lambda x: urgency(x[0])):
        cves.setdefault(a.item_id, (a, []))[1].append(e)
    handling = Counter("closed" if a.auto_closed else a.status for a in alerts if a.state in ("affected", "claim"))
    names = [a.title for a, _e in cves.values() if a.is_kev]
    wanted = {(a.item_type, a.item_id) for a in [*claims, *(x for e in exposures for x in e.others)]}
    return Case(customer, exposures, claims, handling, _objects(db, wanted),
                {k.cve_id: k for k in db.scalars(select(KevEntry).where(KevEntry.cve_id.in_(names)))}, cves)  # fmt: skip


def target(e: Exposure) -> tuple[str, bool, int]:
    """The version that leaves every stated range: (version, that version itself is still affected, CVEs it closes)."""
    if not e.cves:
        return "", False, 0
    ends = [x for a in e.cves if (x := end_of_range(e.asset.version, a.detail.get("range") or "", [p["key"] for p in e.asset.products]))]
    if len(ends) * 2 < len(e.cves):
        return "", False, 0  # the few stated ends say too little about the rest
    top = max(ends, key=cmp_to_key(lambda a, b: compare(a[0], b[0]) or (a[1] > b[1]) - (a[1] < b[1])))
    return *top, len(ends)


def key_of(case: Case) -> str:
    return f"customer:{case.customer.id}"


def rows(db: Session, case: Case, detail: str) -> list[tuple[str, str, Any]]:
    """The records that become findings, with evidence of their own."""
    from app.reports.investigation import SECTION_OF

    top = list(case.cves.items())[: FINDINGS.get(detail, 25)]
    found = {v.id: v for v in db.scalars(select(Vulnerability).where(Vulnerability.id.in_([i for i, _ in top])))}
    out = [("kev" if found[i].is_kev else "vulnerabilities", "vulnerability", found[i]) for i, _ in top if i in found]
    cap = OTHER.get(detail, 20)
    out += [(SECTION_OF[k], k, o) for (k, _), (o, _hits) in list(case.linked("actor", "ransomware_group", "campaign", "incident", "news").items())[:cap]]
    out += [(SECTION_OF[a.item_type], a.item_type, o) for a in case.claims[:cap] if (o := case.objects.get((a.item_type, a.item_id)))]
    return sorted(out, key=lambda r: ["kev", "vulnerabilities", "ransomware", "actors", "campaigns", "incidents", "news"].index(r[0]))


def for_ai(case: Case) -> list[dict[str, Any]]:
    """The assets as evidence for a model: product, version and counts, without any name the user typed."""
    out = []
    for e in case.exposures:
        version, included, closes = target(e)
        facts = {"product": e.product or "not recognised", "installed_version": e.asset.version, "affecting_cves": len(e.cves), "critical": e.count("critical"),
                 "high": e.count("high"), "in_cisa_kev": e.kev, "most_urgent": [a.title for a in e.cves[:5]], "findings_that_need_a_check": len(e.check),
                 "linked_actors_and_campaigns": [a.title for a in e.others if a.item_type in ("actor", "ransomware_group", "campaign")][:6],
                 "update_to": f"{'newer than' if included else 'at least'} {version} (closes {closes})" if version else "no fixed version stated"}  # fmt: skip
        out.append({"id": e.ref, "type": "asset", "title": f"Asset {e.ref}: {e.product or 'unrecognised product'} {e.asset.version}", "source": "CIT RADAR", "published_at": "",
                    "severity": e.cves[0].severity if e.cves else "info", "confidence": "high", "claim": "confirmed", "facts": facts})  # fmt: skip
    return out


class Writer:
    def __init__(self, db: Session, case: Case, lang: str, detail: str):
        self.db, self.case, self.lang, self.i, self.detail = db, case, lang, int(lang == "id"), detail
        self.chapters: list[dict[str, Any]] = []
        self.actions: list[tuple[str, str]] = []
        self.names = dict(db.execute(select(IntelligenceSource.key, IntelligenceSource.name)).tuples().all())

    def t(self, en: str, idn: str) -> str:
        return idn if self.i else en

    def n(self, value: int) -> str:
        return num(value, self.lang)

    def join(self, values, limit: int = 0) -> str:
        return joined(values, self.lang, limit)

    def chapter(self, title: str, blocks: list[list[Any]]) -> None:
        if blocks:
            self.chapters.append({"title": title, "blocks": blocks})

    def pct(self, value: float | None) -> str:
        return "—" if value is None else percent(value, self.lang)

    def update(self, e: Exposure) -> str:
        version, included, _closes = target(e)
        if not version:
            return self.t("Follow the vendor advisory", "Ikuti advisory vendor")
        return self.t(f"Newer than {version}", f"Lebih baru dari {version}") if included else self.t(f"{version} or newer", f"{version} atau lebih baru")

    def why(self, a: AssetAlert, version: str) -> str:
        d, t = a.detail, self.t
        if d["why"] == "in_range":
            return str(d.get("range") or "—")
        return {"all_versions": t("All versions", "Semua versi"), "general": t(f"Version {version} is not complete enough for: {d.get('range')}", f"Versi {version} kurang lengkap untuk: {d.get('range')}"),
                "scheme": t(f"Written differently from the record: {d.get('range')}", f"Format versi berbeda dari sumber: {d.get('range')}"),
                "linked": t("Linked to ", "Terkait ") + self.join(d.get("cves", []), 3),
                "mention": t(f"Names \"{d.get('text')}\" without a CVE", f"Menyebut \"{d.get('text')}\" tanpa CVE")}.get(d["why"], t("The source gives no comparable version range", "Sumber tidak mencantumkan rentang versi yang bisa dibandingkan"))  # fmt: skip

    # ------------------------------------------------------------------- chapters
    def inventory(self) -> None:
        t, c = self.t, self.case
        blocks: list[list[Any]] = [["p", t("Every asset is compared with the version ranges that CVE records state. Assets are ordered by urgency.", "Setiap aset dibandingkan dengan rentang versi yang tertulis di data CVE. Urutannya berdasarkan tingkat urgensi.")],
            ["table", ["ID", t("Asset", "Aset"), t("Product", "Produk"), t("Version", "Versi"), t("Critical", "Kritis"), t("High", "Tinggi"), t("Other", "Lainnya"), "KEV"],
             [[e.ref, e.asset.name + (f" ({e.asset.model})" if e.asset.model else ""), e.product or t("Not recognised", "Tidak dikenali"), e.asset.version, self.n(e.count("critical")), self.n(e.count("high")),
               self.n(len(e.cves) - e.count("critical", "high")), self.n(e.kev)] for e in c.exposures], [13, 44, 34, 26, 14, 15, 17, 11]]]  # fmt: skip
        hit = [e for e in c.exposures if e.cves]
        if len(hit) > 1:
            blocks.append(["bars", [[f"{e.ref} {e.asset.name}", len(e.cves)] for e in hit[:12]], t("CVEs that affect each asset", "Jumlah CVE yang berdampak pada tiap aset")])
        severity = Counter(a.severity for a, _e in c.cves.values())
        if severity:
            blocks.append(["donut", [[tr(k, self.lang, cap=True), severity[k]] for k in [*RANK, "unrated"] if severity[k]], t("Affecting CVEs by severity", "CVE yang berdampak menurut keparahan")])
        notes = [t(f"**{e.ref} {e.asset.name}**: the version is not exact enough, so most CVEs cannot be compared. Enter the full version or build number.", f"**{e.ref} {e.asset.name}**: versinya belum cukup rinci, jadi sebagian besar CVE tidak bisa dibandingkan. Isi versi lengkap atau nomor build.") for e in c.exposures if e.asset.version_note]
        notes += [t(f"**{e.ref} {e.asset.name}**: the product is not recognised, so nothing was compared.", f"**{e.ref} {e.asset.name}**: produknya tidak dikenali, jadi belum ada yang dibandingkan.") for e in c.exposures if not e.asset.products]
        notes += [t(f"**{e.ref} {e.asset.name}**: the first comparison is still running.", f"**{e.ref} {e.asset.name}**: perbandingan pertama masih berjalan.") for e in c.exposures if e.asset.products and not e.asset.scanned_at]
        if notes:
            blocks += [["h2", t("Limits of the Comparison", "Keterbatasan Perbandingan")], ["ul", notes]]
        self.chapter(t("Asset Inventory and Exposure", "Inventaris & Paparan Aset"), blocks)

    def risk(self) -> int | None:
        """The score with its trend, and how the alerts are handled."""
        t, c = self.t, self.case
        s = score.scores(self.db, [c.customer.id]).get(c.customer.id)
        if s is None:
            return None
        past, work = score.history(self.db, c.customer.id, 180), score.workload(self.db, c.customer.id)
        if not past or past[-1][0] != now().date():
            past.append((now().date(), s["score"]))
        past[-1] = (past[-1][0], s["score"])
        step = max(1, len(past) // 12)
        shown = [x for i, x in enumerate(reversed(past)) if i % step == 0][::-1]
        text = t(f"The risk score is **{s['score']} of 100** ({tr(s['level'], self.lang)}).", f"Skor risiko saat ini **{s['score']} dari 100** ({tr(s['level'], self.lang)}).")
        if len(past) > 1:
            first, diff = past[0], s["score"] - past[0][1]
            text += t(f" On {day(first[0], self.lang)} it was {first[1]}, so the risk went {'up' if diff > 0 else 'down'} by {abs(diff)}.", f" Pada {day(first[0], self.lang)} skornya {first[1]}, jadi risikonya {'naik' if diff > 0 else 'turun'} {abs(diff)} poin.") if diff else t(f" It has not changed since {day(first[0], self.lang)}.", f" Skornya belum berubah sejak {day(first[0], self.lang)}.")
        else:
            text += t(" Daily values are recorded from now on, so the trend appears in later reports.", " Nilai harian mulai dicatat sekarang, jadi trennya terlihat di laporan berikutnya.")
        named = [[f"{e.ref} {e.asset.name}", s["assets"].get(e.asset.id, 0)] for e in c.exposures]
        blocks: list[list[Any]] = [["p", text]]
        if len(named) > 1:
            blocks.append(["bars", sorted(named, key=lambda x: -x[1])[:12], t("Risk score per asset (0 to 100)", "Skor risiko per aset (0 sampai 100)")])
        if len(shown) > 1:
            blocks.append(["table", [t("Date", "Tanggal"), t("Score", "Skor"), t("Level", "Tingkat")], [[day(d, self.lang), str(v), tr(score.level(v), self.lang, cap=True)] for d, v in shown], [70, 44, 60]])
        blocks.append(["table", [t("Handling", "Penanganan"), t("Value", "Nilai")], [
            [t("Active alerts", "Alert aktif"), self.n(work["active"])], [t("Past the deadline", "Melewati tenggat"), self.n(work["overdue"])], [t("With a person in charge", "Sudah punya penanggung jawab"), self.n(work["assigned"])],
            [t("Resolved in the last 90 days", "Selesai dalam 90 hari terakhir"), self.n(work["resolved_90d"])],
            [t("Median days to resolve", "Median hari penyelesaian"), num(work["median_days"], self.lang) if work["median_days"] is not None else "—"]], [110, 64]])  # fmt: skip
        blocks.append(["note", t("This is a CIT RADAR score. Every vulnerability counts once by its strongest fact: under active attack, public exploit, then severity. The riskiest asset weighs 70 percent and the average 30 percent. Accepted risks stay in the score.",
                                 "Ini skor CIT RADAR. Setiap kerentanan dihitung sekali menurut fakta terkuatnya: sedang dieksploitasi, punya exploit publik, lalu tingkat keparahan. Aset paling berisiko berbobot 70 persen dan rata-ratanya 30 persen. Risiko yang diterima tetap dihitung.")])  # fmt: skip
        self.chapter(t("Risk Score and Trend", "Skor Risiko & Tren"), blocks)
        if work["overdue"]:
            self.actions.append(("high", t(f"Handle the {self.n(work['overdue'])} alerts that passed their deadline first.", f"Dahulukan {self.n(work['overdue'])} alert yang sudah melewati tenggat.")))
        return s["score"]

    def updates(self) -> None:
        t, hit = self.t, [e for e in self.case.exposures if e.cves]
        if hit:
            self.chapter(t("Update Plan per Asset", "Rencana Pembaruan per Aset"), [
                ["p", t("The target version lies outside every affected range that the records state for the installed version. Newer versions can have flaws of their own, so confirm it in the vendor's release notes.",
                        "Versi tujuan berada di luar semua rentang terdampak yang tercatat untuk versi terpasang. Versi yang lebih baru bisa punya celah sendiri, jadi pastikan lagi di catatan rilis vendor.")],
                ["table", ["ID", t("Asset", "Aset"), t("Installed", "Terpasang"), t("Update to", "Perbarui ke"), t("CVEs closed", "CVE tertutup"), t("Check the vendor advisory", "Cek advisory vendor")],
                 [[e.ref, e.asset.name, e.asset.version, self.update(e), self.n(target(e)[2]), self.n(len(e.cves) - target(e)[2])] for e in hit], [14, 48, 28, 40, 22, 26]]])  # fmt: skip

    def exploited(self) -> None:
        t, use = self.t, [(a, es) for a, es in self.case.cves.values() if a.is_kev]
        if not use:
            return
        ransom = sum(bool((k := self.case.kev.get(a.title)) and k.known_ransomware) for a, _e in use)
        text = t(f"CISA confirms attacks on {len(use)} of the vulnerabilities that affect these assets.", f"CISA memastikan {len(use)} kerentanan yang berdampak pada aset ini dipakai dalam serangan nyata.")
        text += t(f" Ransomware groups use {ransom} of them.", f" {ransom} di antaranya dipakai oleh grup ransomware.") if ransom else ""
        self.chapter(t("Vulnerabilities under Active Attack", "Kerentanan yang Sedang Dieksploitasi"), [["p", text], ["table", ["CVE", t("Assets", "Aset"), "CVSS", "EPSS", t("In KEV since", "Masuk KEV"), t("Used by ransomware", "Dipakai ransomware"), t("Fixed version", "Versi aman")],
            [[a.title, ", ".join(e.ref for e in es), str(a.detail.get("cvss") or "—"), self.pct(a.detail.get("epss")), day(k.date_added, self.lang) if (k := self.case.kev.get(a.title)) else "—",
              t("Yes", "Ya") if k and k.known_ransomware else t("Not recorded", "Tidak tercatat"), self.join(a.detail.get("fixed") or [], 3) or "—"] for a, es in use], [31, 22, 14, 18, 25, 28, 36]]])  # fmt: skip

    def per_asset(self) -> None:
        t, blocks, cap = self.t, [], PER_ASSET.get(self.detail, 12)
        for e in self.case.exposures:
            if not e.cves:
                continue
            exploit, k = sum(bool(a.detail.get("exploit")) for a in e.cves), len(e.cves)
            text = t(f"**{e.product} {e.asset.version}** is in the affected range of {self.n(k)} CVEs: {self.n(e.count('critical'))} critical and {self.n(e.count('high'))} high.", f"**{e.product} {e.asset.version}** masuk rentang terdampak {self.n(k)} CVE: {self.n(e.count('critical'))} kritis dan {self.n(e.count('high'))} tinggi.")
            text += t(f" {e.kev} are under active attack.", f" {e.kev} sedang dieksploitasi.") if e.kev else ""
            text += t(f" {self.n(exploit)} have a public exploit.", f" {self.n(exploit)} punya exploit publik.") if exploit else ""
            text += t(f" Update to: {self.update(e).lower()}.", f" Pembaruan yang disarankan: {self.update(e).lower()}.") if target(e)[0] else ""
            blocks += [["h2", f"{e.ref} {e.asset.name}"], ["p", text]]
            if k > cap:
                blocks.append(["note", t(f"The table lists the {cap} most urgent. The rest is on the Asset Alerts page.", f"Tabel memuat {cap} yang paling mendesak. Selebihnya ada di halaman Alert Aset.")])
            blocks.append(["table", ["CVE", t("Severity", "Keparahan"), "CVSS", "EPSS", t("Attacks", "Serangan"), t("Affected range", "Rentang terdampak"), t("Fixed version", "Versi aman")],
                [[a.title, tr(a.severity, self.lang, cap=True), str(a.detail.get("cvss") or "—"), self.pct(a.detail.get("epss")), "KEV" if a.is_kev else t("Public exploit", "Exploit publik") if a.detail.get("exploit") else "—",
                  self.why(a, e.asset.version), self.join(a.detail.get("fixed") or [], 2) or "—"] for a in e.cves[:cap]], [31, 21, 13, 16, 27, 38, 28]])  # fmt: skip
        self.chapter(t("Findings per Asset", "Temuan per Aset"), blocks)

    def details(self, findings: list[dict[str, Any]]) -> None:
        t, blocks = self.t, []
        labels = _VEC_ID if self.i else _VECTOR
        known = {(f["type"], f["entity_id"]): f for f in findings}
        for ident, (a, es) in list(self.case.cves.items())[: DETAILS.get(self.detail, 8)]:
            if (f := known.get(("vulnerability", ident))) is None:
                continue
            x, parts, kev = f["facts"], vector_parts(f["facts"].get("vector")), self.case.kev.get(a.title)
            weak = [c for c in x.get("cwes", []) if c in cwe_catalog()["items"]][:2]
            hurt = [k for k, keys in (("C", ("C", "VC")), ("I", ("I", "VI")), ("A", ("A", "VA"))) if next((parts[y] for y in keys if y in parts), "N") != "N"]
            rows = [[t("Affected assets", "Aset terdampak"), self.join([f"{e.asset.name} ({e.asset.version})" for e in es], 6)], [t("Affected range", "Rentang terdampak"), self.why(a, es[0].asset.version)]]
            rows += [[labels[k][0], labels[k][1][parts[k]]] for k in ("AV", "PR", "UI") if parts.get(k) in labels[k][1]]
            rows += [[t("Weakness", "Jenis kelemahan"), "; ".join(f"{c} {cwe_name(c)}" + (f": {CWE_ID[c]}" if self.i and c in CWE_ID else "") for c in weak)]] if weak else []
            rows += [[t("Impact", "Dampak"), " ".join(LOSS[k][self.i] for k in hurt)]] if hurt else []
            if kev:
                rows.append(["CISA KEV", t(f"Added {day(kev.date_added, self.lang)}, due {day(kev.due_date, self.lang)} for US agencies", f"Masuk {day(kev.date_added, self.lang)}, tenggat instansi AS {day(kev.due_date, self.lang)}")])
            rows.append([t("Fixed version", "Versi aman"), self.join(a.detail.get("fixed") or x.get("fixed_versions", []), 6) or t("Not stated by the source", "Tidak dicantumkan sumber")])
            blocks += [["h2", f"{f['title']} ({f['id']})"[:150]], ["p", f["sentence"]], *([["quote", f"{t('Description by the source', 'Deskripsi sumber')}, {f['source']}", f["description"]]] if f["description"] and not self.i else []),
                       ["table", [t("Aspect", "Aspek"), t("Detail", "Keterangan")], rows, [44, 130]]]  # fmt: skip
        self.chapter(t("Most Urgent Vulnerabilities in Detail", "Rincian Kerentanan Paling Mendesak"), blocks)

    def threats(self) -> dict[str, int]:
        t, c = self.t, self.case
        actors, campaigns = c.linked("actor", "ransomware_group"), c.linked("campaign")
        blocks: list[list[Any]] = []

        def refs(hits) -> str:
            return ", ".join(dict.fromkeys(e.ref for e, _a in hits))

        def via(hits) -> str:
            return self.join(dict.fromkeys(x for _e, a in hits for x in a.detail.get("cves", [])), 3)

        if actors or campaigns:
            blocks.append(["p", t("These actors and campaigns are linked by evidence to a vulnerability that affects an asset. It means they can use the same weakness, not that they have attacked this customer.",
                                  "Aktor dan campaign berikut terkait lewat bukti dengan kerentanan yang berdampak pada aset. Artinya mereka bisa memakai celah yang sama, bukan berarti customer ini sudah diserang.")])  # fmt: skip
        if actors:
            blocks += [["h2", t("Threat Actors", "Threat Actor")], ["table", [t("Actor", "Aktor"), t("Suspected origin", "Dugaan asal"), t("Vulnerability", "Kerentanan"), t("Assets", "Aset"), t("Evidence", "Dasar bukti")],
                [[o.name, country(getattr(o, "attribution", ""), self.lang) if getattr(o, "attribution", "") else "—", via(h), refs(h), self.basis(h[0][1])] for o, h in actors.values()], [36, 28, 42, 22, 46]]]  # fmt: skip
        if campaigns:
            blocks += [["h2", "Campaign"], ["table", ["Campaign", t("Active", "Masa aktif"), t("Vulnerability", "Kerentanan"), t("Assets", "Aset"), t("Evidence", "Dasar bukti")],
                [[o.name[:120], f"{day(o.first_seen, self.lang)} – {day(o.last_seen, self.lang)}", via(h), refs(h), self.basis(h[0][1])] for o, h in campaigns.values()], [50, 34, 32, 18, 40]]]  # fmt: skip
        used: dict[str, tuple[dict[str, Any], list[str]]] = {}
        for o, _h in [*actors.values(), *campaigns.values()]:
            for x in getattr(o, "techniques", None) or getattr(o, "ttps", None) or []:
                if ident := str(x.get("id") or x.get("technique_id") or ""):
                    used.setdefault(ident, (x, []))[1].append(o.name)
        steps: dict[str, list[str]] = defaultdict(list)
        table = []
        for ident, (x, by) in sorted(used.items(), key=lambda y: (-len(set(y[1][1])), y[0])):
            tactics = [y.strip() for y in (x.get("tactic") or "").lower().split(",") if y.strip() in TACTICS]
            for k in tactics:
                steps[k].append(x.get("name") or ident)
            table.append([ident, x.get("name") or ident, ", ".join(label(k) for k in tactics) or "—", self.join(dict.fromkeys(by), 3)])
        if table:
            blocks += [["h2", t("Techniques to Detect", "Teknik yang Perlu Dideteksi")], ["p", t("Techniques these actors are known for, the most shared first.", "Teknik yang dikenal dipakai aktor tersebut, dimulai dari yang paling banyak dipakai bersama.")]]
            chain = [k for k in CHAIN if k in steps]
            if len(chain) > 2:
                blocks.append(["flow", [[label(k), self.join(steps[k], 2)] for k in chain], t("Usual attack chain of the linked actors", "Alur serangan yang biasa dipakai aktor terkait")])
            blocks.append(["table", [t("Technique ID", "ID Teknik"), t("Name", "Nama"), t("Tactic", "Taktik"), t("Used by", "Dipakai oleh")], table[: OTHER.get(self.detail, 20)], [22, 52, 44, 56]])
            for k in ("initial access", "credential access", "lateral movement", "impact"):
                if k in steps:
                    self.actions.append(("medium", TACTICS[k][2 + self.i]))
        self.chapter(t("Threat Actors and Campaigns", "Threat Actor & Campaign Terkait"), blocks)
        return {"actors": len(actors), "campaigns": len(campaigns), "iocs": self.indicators(campaigns)}

    def basis(self, a: AssetAlert) -> str:
        from app.intel.relations import BASES

        return tr(BASES.get(a.detail.get("basis", ""), a.detail.get("basis", "")), self.lang) or "—"

    def indicators(self, campaigns: dict) -> int:
        t, cap, found = self.t, IOC_LIMIT.get(self.detail, 100) // 2, {}
        for o, _h in list(campaigns.values())[:10]:
            for kind, x, _r in dossier._load(self.db, "campaign", o.id):
                if kind == "ioc":
                    found.setdefault(x.id, (x, o.name))
        items = sorted(found.values(), key=lambda x: (x[0].last_seen or x[0].observed_at, x[0].id), reverse=True)
        if items:
            self.chapter(t("Indicators to Search For", "Indikator untuk Dicari di Log"), [["p", t(f"{self.n(len(items))} indicators belong to the campaigns above. The table lists the {min(cap, len(items))} most recent.", f"{self.n(len(items))} indikator tercatat pada campaign di atas. Tabel memuat {min(cap, len(items))} yang terbaru.")],
                ["table", [t("Type", "Tipe"), t("Indicator", "Indikator"), "Campaign", t("Last seen", "Terakhir terlihat")], [[IOC_TYPES.get(x.ioc_type, x.ioc_type.upper()), x.value[:180], name[:80], day(x.last_seen, self.lang)] for x, name in items[:cap]], [20, 84, 44, 26]]])  # fmt: skip
            self.actions.append(("high", t("Search firewall, proxy, DNS and endpoint logs for the indicators in this report.", "Cari indikator di laporan ini pada log firewall, proxy, DNS, dan endpoint.")))
        return len(items)

    def news(self) -> None:
        t, rows = self.t, self.case.linked("incident", "news")
        if rows:
            self.chapter(t("Attacks and News about These Vulnerabilities", "Serangan & Berita Terkait"), [["table", [t("Date", "Tanggal"), t("Title", "Judul"), t("Vulnerability", "Kerentanan"), t("Assets", "Aset"), t("Source", "Sumber")],
                [[day(o.observed_at, self.lang), o.title[:160], self.join(h[0][1].detail.get("cves", []), 2), ", ".join(dict.fromkeys(e.ref for e, _a in h)), self.names.get(o.source_key, o.source_key)] for o, h in sorted(rows.values(), key=lambda x: x[0].observed_at, reverse=True)[: OTHER.get(self.detail, 20)]], [24, 70, 32, 18, 30]]])  # fmt: skip

    def named(self) -> None:
        t, claims = self.t, self.case.claims
        title = t("Reports That Name the Customer", "Laporan yang Menyebut Nama Customer")
        if not claims:
            self.chapter(title, [["p", t("No stored ransomware claim or incident names this customer. The search covers the collected sources only.", "Tidak ada klaim ransomware atau insiden tersimpan yang menyebut nama customer ini. Pencarian hanya mencakup sumber yang terkumpul.")]])
            return
        self.chapter(title, [["p", t("A post on a leak site is a claim by criminals, not proof of a breach. Verify it before drawing conclusions.", "Postingan di leak site adalah klaim pelaku, bukan bukti pembobolan. Verifikasi dulu sebelum menarik kesimpulan.")],
            ["table", [t("Date", "Tanggal"), t("Report", "Laporan"), t("Listed as", "Tercatat sebagai"), "Status"], [[day(a.observed_at, self.lang), a.title[:160], a.detail.get("victim") or "—", tr(a.detail.get("verification") or "unconfirmed", self.lang, cap=True)] for a in claims], [28, 70, 42, 34]]])  # fmt: skip
        self.actions.append(("critical", t("Verify the report that names the customer: check for signs of intrusion, leaked data and stolen accounts, and involve the incident response team.", "Verifikasi laporan yang menyebut nama customer: periksa tanda penyusupan, data bocor, dan akun yang dicuri, serta libatkan tim respons insiden.")))

    def domains(self) -> None:
        """Look-alike domains. Only present when domains of the customer are monitored."""
        t, cap = self.t, OTHER.get(self.detail, 20)
        mine = self.db.scalars(select(CustomerDomain).where(CustomerDomain.customer_id == self.case.customer.id, CustomerDomain.checked_at.is_not(None)).order_by(CustomerDomain.name)).all()
        if not mine:
            return
        found = self.db.scalars(select(DomainLookalike).where(DomainLookalike.domain_id.in_([d.id for d in mine]), DomainLookalike.gone_at.is_(None))).all()
        risky = sorted((x for x in found if x.risk in ("critical", "high", "medium") and x.status != "safe"), key=lambda x: (-lookalike.RISKS[x.risk], x.name))
        bad = [x for x in risky if x.risk != "medium"]
        why = {"listed": t("in a threat feed", "ada di feed ancaman"), "login": t("password form", "ada form kata sandi"), "brand": t("mentions the customer", "menyebut nama customer"), "new30": t("registered in the last 30 days", "terdaftar 30 hari terakhir"),
               "new90": t("registered in the last 90 days", "terdaftar 90 hari terakhir"), "foreign": t("foreign letters", "memakai huruf asing"), "mail": t("can receive e-mail", "bisa menerima email"), "official": t("redirects to the official domain", "mengarah ke domain resmi")}  # fmt: skip
        kinds = {"tld": t("other ending", "akhiran lain"), "homoglyph": t("similar characters", "karakter mirip"), "foreign": t("foreign letters", "huruf asing"), "dictionary": t("extra word", "kata tambahan"), "omission": t("missing letter", "huruf hilang"),
                 "transposition": t("swapped letters", "huruf tertukar"), "repetition": t("doubled letter", "huruf ganda"), "hyphenation": t("added hyphen", "tanda hubung"), "subdomain": t("joined address", "alamat disambung"), "replacement": t("neighbouring key", "tombol sebelah"),
                 "vowel": t("other vowel", "vokal lain"), "insertion": t("extra letter", "huruf tambahan")}  # fmt: skip
        blocks: list[list[Any]] = [["p", t(f"{self.n(len(found))} registered names resemble the {len(mine)} monitored domains. {self.n(len(bad))} of them are rated critical or high.", f"{self.n(len(found))} nama terdaftar mirip dengan {len(mine)} domain yang dipantau. {self.n(len(bad))} di antaranya dinilai kritis atau tinggi.")],
            ["table", [t("Official domain", "Domain resmi"), "Registrar", t("Expires", "Berlaku sampai"), t("Look-alikes", "Domain mirip"), t("Last scan", "Pemindaian terakhir")],
             [[d.name, (d.profile.get("whois") or {}).get("registrar") or "—", ((d.profile.get("whois") or {}).get("expires") or "—")[:10], self.n(sum(x.domain_id == d.id for x in found)), day(d.checked_at, self.lang)] for d in mine], [46, 52, 26, 22, 28]]]  # fmt: skip
        if risky:
            blocks += [["h2", t("Names That Need Attention", "Domain yang Perlu Diperhatikan")],
                       ["table", ["Domain", t("Risk", "Risiko"), t("Registered", "Terdaftar"), "Registrar", "HTTP", t("Hosted in", "Lokasi server"), t("Reason", "Alasan")],
                        [[x.name, tr(x.risk, self.lang, cap=True), day(x.registered_at, self.lang) if x.registered_at else "—", x.registrar[:60] or "—", str(x.http_status or "—"), country(x.country, self.lang) if x.country else "—",
                          "; ".join([kinds.get(x.technique, x.technique), *(why[r] for r in x.reasons if r in why)])] for x in risky[:cap]], [38, 16, 22, 30, 12, 20, 36]]]  # fmt: skip
            if len(risky) > cap:
                blocks.append(["note", t(f"The table lists the {cap} most urgent of {self.n(len(risky))}.", f"Tabel memuat {cap} yang paling mendesak dari {self.n(len(risky))}.")])
        blocks.append(["note", t("A similar name is not proof of bad intent, and the server location says nothing about the owner. Confirm ownership before asking for a takedown.", "Nama yang mirip bukan bukti niat jahat, dan lokasi server tidak menunjukkan pemiliknya. Pastikan kepemilikannya sebelum meminta takedown.")])
        self.chapter(t("Domain Monitoring", "Pemantauan Domain"), blocks)
        if bad:
            names = self.join([x.name for x in bad], 5)
            self.actions.append(("high", t(f"Check the look-alike domains {names}. Block them on the e-mail gateway, proxy and DNS, and ask the registrar for a takedown when they misuse the brand.", f"Periksa domain mirip {names}. Blokir di email gateway, proxy, dan DNS, lalu minta takedown ke registrar kalau menyalahgunakan merek.")))

    def unclear(self) -> None:
        t, cap = self.t, PER_ASSET.get(self.detail, 12)
        hit = [e for e in self.case.exposures if e.check]
        if hit:
            self.chapter(t("Findings That Need a Check", "Temuan yang Perlu Dicek"), [
                ["p", t("The sources do not allow a certain comparison here. These records are not counted as affecting an asset.", "Data sumber tidak cukup untuk memastikan dampaknya. Temuan ini tidak dihitung sebagai berdampak pada aset.")],
                ["table", [t("Asset", "Aset"), t("Finding", "Temuan"), t("Type", "Tipe"), "KEV", t("Reason", "Alasan")],
                 [[e.ref, a.title[:120], tr(a.item_type, self.lang, cap=True), t("Yes", "Ya") if a.is_kev else "—", self.why(a, e.asset.version)] for e in hit for a in e.check[:cap]], [16, 62, 26, 12, 58]],
                *([["note", t(f"At most {cap} per asset are listed.", f"Maksimal {cap} per aset yang ditampilkan.")]] if any(len(e.check) > cap for e in hit) else [])])  # fmt: skip
            self.actions.append(("medium", t("Check the findings that could not be compared: confirm the exact version and read the vendor advisory.", "Periksa temuan yang belum bisa dibandingkan: pastikan versi persisnya dan baca advisory vendor.")))

    def handled(self) -> None:
        t, h = self.t, self.case.handling
        if h:
            self.chapter(t("Handling Status", "Status Penanganan"), [["p", t("Alerts by status at the time of this report. Closed automatically means that the asset or the record changed and the alert no longer applies.", "Jumlah alert menurut status saat laporan dibuat. Tertutup otomatis berarti aset atau data sumber berubah sehingga alert tidak berlaku lagi.")],
                ["table", ["Status", t("Alerts", "Alert")], [[name, self.n(h[k])] for k, name in (("open", t("New", "Baru")), ("acknowledged", t("Being handled", "Sedang ditangani")), ("resolved", t("Resolved", "Selesai")), ("closed", t("Closed automatically", "Tertutup otomatis")))], [110, 64]]])  # fmt: skip

    # ------------------------------------------------------------------- the whole
    def write(self, findings: list[dict[str, Any]]) -> dict[str, Any]:
        t, c = self.t, self.case
        hit, use = [e for e in c.exposures if e.cves], [a for a, _e in c.cves.values()]
        kev, exploit = sum(a.is_kev for a in use), sum(bool(a.detail.get("exploit")) for a in use)
        crit, high = sum(a.severity == "critical" for a in use), sum(a.severity == "high" for a in use)
        self.inventory()
        risk = self.risk()
        self.updates()
        self.exploited()
        self.per_asset()
        self.details(findings)
        seen = self.threats()
        self.news()
        self.named()
        self.unclear()
        self.domains()
        self.handled()
        vectors = self.db.execute(select(Vulnerability.id, Vulnerability.cvss_v3_vector, Vulnerability.cvss_v4_vector).where(Vulnerability.id.in_(list(c.cves)))).all()
        remote = {i for i, a, b in vectors if (p := vector_parts(a or b)).get("AV") == "N" and p.get("PR") == "N"}
        rating = "critical" if kev or any(a.item_type == "victim" for a in c.claims) else "high" if crit or exploit else "medium" if use else "low"
        reason = (t(f"{kev} vulnerabilities under active attack", f"{kev} kerentanan sedang dieksploitasi") if kev else t("a leak site names the customer", "leak site menyebut nama customer") if rating == "critical"
                  else t("critical vulnerabilities or public exploits", "ada kerentanan kritis atau exploit publik") if rating == "high" else t("vulnerabilities without known attacks", "ada kerentanan tanpa serangan yang diketahui") if use
                  else t("no affecting vulnerability found", "tidak ditemukan kerentanan yang berdampak"))  # fmt: skip
        for e in hit:
            level = "critical" if e.kev else "high" if e.count("critical", "high") else "medium"
            version, _inc, closes = target(e)
            name = f"{e.asset.name} ({e.product} {e.asset.version}, {e.ref})"
            text = t(f"Update {name}: {self.update(e).lower()}. This closes {self.n(closes)} CVEs", f"Perbarui {name}: {self.update(e).lower()}. Langkah ini menutup {self.n(closes)} CVE") if version else t(f"Follow the vendor advisory for {name}; the sources state no fixed version", f"Ikuti advisory vendor untuk {name}; sumber tidak mencantumkan versi perbaikan")
            self.actions.append((level, text + (t(f", and the asset has {e.kev} under active attack.", f"; aset ini punya {e.kev} celah yang sedang dieksploitasi.") if e.kev else ".")))
        attacked = [e.asset.name for e in hit if e.kev]
        if attacked:
            self.actions.append(("high", t(f"Review the logs of {self.join(attacked, 5)} for signs of compromise from before the update. Patching does not remove an attacker who is already inside.", f"Periksa log {self.join(attacked, 5)} untuk tanda kompromi sebelum pembaruan. Patch tidak mengeluarkan penyerang yang sudah masuk.")))
        open_to_all = [e.asset.name for e in hit if any(a.item_id in remote and a.severity in ("critical", "high") for a in e.cves)]
        if open_to_all:
            self.actions.append(("high", t(f"Until the update, limit access to {self.join(open_to_all, 5)} with a firewall or VPN, management interfaces first. They have flaws that can be attacked over the network without an account.", f"Sebelum diperbarui, batasi akses ke {self.join(open_to_all, 5)} dengan firewall atau VPN, dimulai dari antarmuka manajemennya. Ada celah yang bisa diserang lewat jaringan tanpa login.")))
        if vague := [e.asset.name for e in c.exposures if e.asset.version_note or not e.asset.products]:
            self.actions.append(("medium", t(f"Complete the product and version of {self.join(vague, 5)} in the asset list.", f"Lengkapi produk dan versi {self.join(vague, 5)} di daftar aset.")))
        self.actions.append(("low", t("Compare the asset list with what is really installed at least once a month, and make this report again after the updates.", "Cocokkan daftar aset dengan kondisi terpasang minimal sebulan sekali, lalu buat ulang laporan ini setelah pembaruan.")))
        name, size = c.customer.name, len(c.exposures)
        first = t(f"**{name}** has {size} registered assets. {len(hit)} of them are affected by {self.n(len(use))} known vulnerabilities, {self.n(crit)} critical and {self.n(high)} high.",
                  f"**{name}** punya {size} aset terdaftar. {len(hit)} di antaranya terdampak {self.n(len(use))} kerentanan yang diketahui: {self.n(crit)} kritis dan {self.n(high)} tinggi.") if use else t(
                  f"**{name}** has {size} registered assets. No stored vulnerability is certain to affect them. This is not proof that they are safe, because sources can be late or incomplete.",
                  f"**{name}** punya {size} aset terdaftar. Tidak ada kerentanan tersimpan yang dipastikan berdampak. Ini bukan bukti bahwa asetnya aman, karena sumber bisa terlambat atau tidak lengkap.")  # fmt: skip
        second = t(f"CISA confirms attacks on {kev} of these vulnerabilities. The most urgent asset is {hit[0].asset.name}.", f"CISA memastikan {kev} di antaranya sudah dipakai dalam serangan nyata. Aset yang paling mendesak adalah {hit[0].asset.name}.") if kev else ""
        linked = self.join([x for x in (t(f"{seen['actors']} threat actor{'s' * (seen['actors'] != 1)}", f"{seen['actors']} threat actor") if seen["actors"] else "", t(f"{seen['campaigns']} campaign{'s' * (seen['campaigns'] != 1)}", f"{seen['campaigns']} campaign") if seen["campaigns"] else "") if x])
        third = t(f"Linked by evidence to weaknesses of these assets: {linked}.", f"{linked} terkait lewat bukti dengan celah pada aset tersebut.") if linked else ""
        fourth = t(f"{len(c.claims)} reports name the customer as a victim. They need verification.", f"{len(c.claims)} laporan menyebut customer ini sebagai korban dan perlu diverifikasi.") if c.claims else ""
        scanned = [e.asset.scanned_at for e in c.exposures if e.asset.scanned_at]
        check = sum(len(e.check) for e in c.exposures)
        table = [[t("CIT RADAR rating", "Penilaian CIT RADAR"), f"{tr(rating, self.lang, cap=True)}: {reason}"], *([[t("Risk score", "Skor risiko"), t(f"{risk} of 100", f"{risk} dari 100")]] if risk is not None else []), [t("Assets affected", "Aset terdampak"), t(f"{len(hit)} of {size}", f"{len(hit)} dari {size}")],
                 [t("Affecting CVEs", "CVE yang berdampak"), t(f"{self.n(len(use))} ({self.n(crit)} critical, {self.n(high)} high)", f"{self.n(len(use))} ({self.n(crit)} kritis, {self.n(high)} tinggi)")], [t("Under active attack (CISA KEV)", "Sedang dieksploitasi (CISA KEV)"), self.n(kev)],
                 [t("Public exploit", "Exploit publik"), self.n(exploit)], [t("Attackable over the network without an account", "Bisa diserang lewat jaringan tanpa login"), self.n(len(remote))],
                 [t("Linked actors and campaigns", "Aktor dan campaign terkait"), self.n(seen["actors"] + seen["campaigns"])], [t("Reports that name the customer", "Laporan yang menyebut customer"), self.n(len(c.claims))], [t("Needs a check", "Perlu dicek"), self.n(check)],
                 [t("Last comparison", "Perbandingan terakhir"), day(max(scanned), self.lang) if scanned else "—"]]  # fmt: skip
        refs = {r["url"]: {"url": r["url"], "title": r.get("title") or ""} for o in self._referenced(findings) for r in ((x if isinstance(x, dict) else {"url": x}) for x in getattr(o, "references", None) or []) if str(r.get("url", "")).startswith("http")}
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return {"name": name, "kind": CUSTOMER, "aliases": [], "summary": [x for x in (first, second, third, fourth) if x], "assessment": table, "chapters": self.chapters,
                "figures": ({"score": risk} if risk is not None else {}) | {"assets": size, "affected_assets": len(hit), "cves": len(use), "critical": crit, "kev": kev, "actors": seen["actors"], "campaigns": seen["campaigns"], "claims": len(c.claims), "check": check},
                "kpis": [[self.n(size), t("Assets", "Aset")], [self.n(len(hit)), t("Affected", "Terdampak")], [self.n(len(use)), "CVE"], [self.n(crit), t("Critical", "Kritis")], [self.n(kev), "CISA KEV"]],
                "actions": [{"priority": a, "text": b} for a, b in sorted(dict.fromkeys(self.actions), key=lambda x: order[x[0]])], "references": list(refs.values())[:40]}  # fmt: skip

    def _referenced(self, findings: list[dict[str, Any]]) -> list[Any]:
        """Advisories of the CVEs that the report explains in detail."""
        top = [f["entity_id"] for f in findings if f["type"] == "vulnerability"][: DETAILS.get(self.detail, 8)]
        return list(self.db.scalars(select(Vulnerability).where(Vulnerability.id.in_(top)).order_by(Vulnerability.cve_id.desc())))


def summary_of(case: Case) -> dict[str, Any]:
    """What the report stores about the customer next to its chapters."""
    out = []
    for e in case.exposures:
        version, included, closes = target(e)
        out.append({"id": e.ref, "name": e.asset.name, "model": e.asset.model, "version": e.asset.version, "products": [p["product"] for p in e.asset.products], "scanned_at": e.asset.scanned_at.isoformat() if e.asset.scanned_at else None,
                    "cves": [{"cve": a.title, "severity": a.severity, "kev": a.is_kev, "range": a.detail.get("range") or "", "fixed": a.detail.get("fixed") or []} for a in e.cves],
                    "update": {"version": version, "still_affected": included, "closes": closes} if version else None})  # fmt: skip
    return {"id": case.customer.id, "name": case.customer.name, "assets": out, "handling": dict(case.handling), "linked": {}, "key": key_of(case)}


__all__ = ["CUSTOMER", "LABEL", "Writer", "for_ai", "key_of", "load", "rows", "summary_of"]
