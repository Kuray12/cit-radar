"""Actor, campaign and sharing-platform connectors: MITRE ATT&CK, MISP galaxy, MISP, OTX, OpenCTI, TAXII."""

import re
from collections import defaultdict

from sqlalchemy import select

from app.db import now
from app.ingest.base import ConnectorError, Context, clean, country_code, cves_in, not_future, parse_dt, slug
from app.ingest.threats import ioc_type_of, save_ioc
from app.intel.relations import RelationBatch
from app.models import Campaign, Ioc, Malware, ThreatActor, Vulnerability


# ----------------------------------------------------------------------- name resolution
class Names:
    """Exact resolution of names and aliases. An alias shared by several actors resolves to nothing."""

    def __init__(self, db, model):
        self.map: dict[str, set[int]] = defaultdict(set)
        for ident, name, aliases in db.execute(select(model.id, model.name, model.aliases)):
            self.add(ident, name, aliases)

    def add(self, ident: int, name: str, aliases) -> None:
        for n in {name, *(aliases or [])}:
            self.map[slug(n)].add(ident)

    def get(self, name: str) -> int | None:
        hits = self.map.get(slug(name), set())
        return next(iter(hits)) if len(hits) == 1 else None


# ----------------------------------------------------------------------- MITRE ATT&CK
def _ext(obj: dict) -> tuple[str, str]:
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id", ""), r.get("url", "")
    return "", ""


def _refs(obj: dict) -> list[dict]:
    return [{"url": r["url"], "title": clean(r.get("description") or r.get("source_name"), 300)}
            for r in obj.get("external_references") or [] if r.get("url")][:40]  # fmt: skip


def _cites(value: str) -> str:
    text = re.sub(r"\(Citation: [^)]*\)", "", value or "")
    return clean(re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text))


def sync_mitre(ctx: Context) -> None:
    objects = ctx.get(timeout=180).json().get("objects") or []
    live = {o["id"]: o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    if sum(o["type"] == "intrusion-set" for o in live.values()) < 50:
        raise ConnectorError("The ATT&CK bundle is incomplete")
    rels = [o for o in live.values() if o["type"] == "relationship"]
    techniques = {i: o for i, o in live.items() if o["type"] == "attack-pattern"}
    used: dict[str, list] = defaultdict(list)
    for r in rels:
        if r["relationship_type"] == "uses" and r["target_ref"] in techniques:
            t = techniques[r["target_ref"]]
            used[r["source_ref"]].append({
                "id": _ext(t)[0], "name": t["name"], "use": _cites(r.get("description", ""))[:300],
                "tactic": ", ".join(p["phase_name"].replace("-", " ") for p in t.get("kill_chain_phases") or [])})  # fmt: skip
    ids: dict[str, tuple[str, int]] = {}
    slugs = [slug(o["name"]) for o in live.values() if o["type"] in ("intrusion-set", "malware", "tool")]
    for etype in ("actor", "malware"):
        ctx.preload(etype, "slug", slugs)
        ctx.known(etype, [_ext(o)[0] for o in live.values()])
    for sid, o in live.items():
        ext, url = _ext(o)
        desc = _cites(o.get("description", ""))
        modified = parse_dt(o.get("modified"))
        raw = {"id": sid, "modified": o.get("modified"), "name": o.get("name")}
        techs = sorted(used[sid], key=lambda t: t["id"]) if sid in used else []
        base = {"name": o.get("name"), "description": desc, "confidence": "high", "observed_at": not_future(modified)}
        if o["type"] == "intrusion-set":
            aliases = [a for a in o.get("aliases") or [] if a != o["name"]]
            ctx.save("actor", ext, {"slug": slug(o["name"])},
                     {**base, "mitre_id": ext, "aliases": aliases, "severity": "medium", "techniques": techs,
                      "references": _refs(o), "attribution_confidence": "unknown",
                      "search_text": f"{o['name']} {ext} {' '.join(aliases)} {desc}"[:8000]},
                     url=url, payload=raw | {"techniques": len(techs)}, union=("aliases",),
                     fill_only=("attribution_confidence", "severity"))  # fmt: skip
        elif o["type"] in ("malware", "tool"):
            aliases = [a for a in o.get("x_mitre_aliases") or [] if a != o["name"]]
            ctx.save("malware", ext, {"slug": slug(o["name"])},
                     {**base, "mitre_id": ext, "kind": o["type"], "aliases": aliases, "severity": "info",
                      "platforms": o.get("x_mitre_platforms") or [],
                      "search_text": f"{o['name']} {ext} {' '.join(aliases)} {desc}"[:8000]},
                     url=url, payload=raw)  # fmt: skip
        elif o["type"] == "campaign":
            last = parse_dt(o.get("last_seen"))
            ctx.save("campaign", ext, {"external_id": ext},
                     {**base, "aliases": [a for a in o.get("aliases") or [] if a != o["name"]], "severity": "high",
                      "techniques": techs, "references": _refs(o), "first_seen": parse_dt(o.get("first_seen")),
                      "last_seen": last, "observed_at": not_future(last or modified),
                      "search_text": f"{o['name']} {ext} {desc}"[:8000]}, url=url, payload=raw)  # fmt: skip
    ctx.commit()
    for etype, model, col in (("actor", ThreatActor, "mitre_id"), ("malware", Malware, "mitre_id"),
                              ("campaign", Campaign, "external_id")):  # fmt: skip
        by_ext = {e: i for i, e in ctx.db.execute(select(model.id, getattr(model, col))) if e}
        for sid, o in live.items():
            if _ext(o)[0] in by_ext and o["type"] in {"actor": ("intrusion-set",), "malware": ("malware", "tool"),
                                                      "campaign": ("campaign",)}[etype]:  # fmt: skip
                ids[sid] = (etype, by_ext[_ext(o)[0]])
    cve_ids = dict(ctx.db.execute(select(Vulnerability.cve_id, Vulnerability.id)).tuples().all())
    batch = RelationBatch(ctx.db)
    for r in rels:
        src, dst = ids.get(r["source_ref"]), ids.get(r["target_ref"])
        desc = _cites(r.get("description", ""))
        url = _ext(live.get(r["source_ref"], {}))[1]
        if not src or not url:
            continue
        when = parse_dt(r.get("modified"))
        if dst and r["relationship_type"] in ("uses", "attributed-to"):
            batch.add(src, dst, r["relationship_type"], "mitre_stix_relationship", "high", source=ctx.key,
                      url=url, excerpt=desc, published=when)  # fmt: skip
        if src[0] in ("actor", "campaign") and r["relationship_type"] == "uses":
            for cve in cves_in(desc):
                if cve in cve_ids:
                    batch.add(src, ("vulnerability", cve_ids[cve]), "exploits", "mitre_stix_relationship", "high",
                              source=ctx.key, url=url, excerpt=desc, published=when)  # fmt: skip
    batch.flush()


# ----------------------------------------------------------------------- MISP galaxy (actor attribution)
def sync_misp_galaxy(ctx: Context) -> None:
    values = ctx.get(timeout=90).json().get("values") or []
    names = Names(ctx.db, ThreatActor)
    ctx.known("actor", [v.get("uuid") or "" for v in values])
    for v in values:
        name = clean(v.get("value"), 160)
        meta = v.get("meta") or {}
        aliases = [clean(a, 120) for a in meta.get("synonyms") or [] if a]
        hits = {h for h in (names.get(n) for n in [name, *aliases]) if h}
        # Synonyms pointing at different actors mean the catalogs disagree, so nothing is merged.
        ident = names.get(name) or (next(iter(hits)) if len(hits) == 1 else None)
        target = ctx.db.get(ThreatActor, ident) if ident else None
        if target and slug(name) != slug(target.name) and name not in aliases:
            aliases.insert(0, name)  # the main name of this catalog is an alias in the other
            v = v | {"alias_of": target.name}  # part of the stored record, so that known records are read again
        try:
            score = int(meta.get("attribution-confidence") or 0)
        except ValueError:
            score = 0
        origin = country_code(meta.get("country"))
        countries = sorted({c for c in (country_code(x) for x in meta.get("cfr-suspected-victims") or []) if c})
        desc = clean(v.get("description"))
        actor = ctx.save(
            "actor", v.get("uuid") or name, {"slug": target.slug if target else slug(name)},
            {"name": target.name if target else name, "aliases": aliases, "description": desc, "severity": "medium",
             "confidence": "medium", "attribution": origin or "", "observed_at": now(),
             "target_countries": countries,
             "target_sectors": sorted({clean(s, 80) for s in meta.get("cfr-target-category") or []}),
             "references": [{"url": u, "title": ""} for u in (meta.get("refs") or [])[:20] if str(u).startswith("http")],
             "search_text": f"{name} {' '.join(aliases)} {desc}"[:8000]},
            url="https://www.misp-galaxy.org/threat-actor/", payload=v, owner=False, union=("aliases",),
        )  # fmt: skip
        if actor is not None:
            ctx.db.flush()
            if origin:
                actor.attribution = origin
                actor.attribution_confidence = "high" if score >= 75 else "medium" if score >= 40 else "low"
            names.add(actor.id, actor.name, aliases)


# ----------------------------------------------------------------------- MISP events
_GALAXY = re.compile(r'misp-galaxy:([a-z0-9-]+)="([^"]+)"')
_MISP_TYPES = {
    "ip-src": None, "ip-dst": None, "domain": "domain", "hostname": "domain", "url": "url", "md5": "md5",
    "sha1": "sha1", "sha256": "sha256", "email-src": "email", "email-dst": "email", "filename": "filename",
    "ip-dst|port": None, "filename|sha256": "sha256", "filename|md5": "md5", "filename|sha1": "sha1",
}  # fmt: skip
_BULK_LIST = re.compile(r"\bIOCs? for \d{4}-|^(daily|maltrail)\b|\bblock ?list\b", re.I)
_ACTOR_GALAXIES = {"threat-actor", "mitre-intrusion-set", "mitre-enterprise-attack-intrusion-set"}
_MALWARE_GALAXIES = {"mitre-malware", "mitre-tool", "malpedia", "ransomware", "tool", "rat", "stealer", "botnet"}


def _misp_attr(kind: str, value: str) -> tuple[str | None, str]:
    if "|" in kind:
        left, _, right = value.partition("|")
        value = left if kind.startswith("ip-") else right
    return _MISP_TYPES.get(kind) or ioc_type_of(value), value


def save_misp_event(ctx: Context, event: dict, url: str, lookup: dict) -> None:
    info = clean(event.get("info"), 400)
    tags = [t.get("name", "") for t in event.get("Tag") or []]
    when = parse_dt(event.get("date"))
    uuid = event.get("uuid") or info
    attrs = [*(event.get("Attribute") or []),
             *(a for o in event.get("Object") or [] for a in o.get("Attribute") or [])]  # fmt: skip
    pairs = _GALAXY.findall(" ".join(tags))
    malware = {clean(re.sub(r" - S\d+$", "", v), 120) for g, v in pairs if g in _MALWARE_GALAXIES}
    actors = {clean(re.sub(r" - G\d+$", "", v), 120) for g, v in pairs if g in _ACTOR_GALAXIES}
    cves = set(cves_in(info, *(a.get("value", "") for a in attrs if a.get("type") == "vulnerability")))
    links = [a["value"] for a in attrs if a.get("type") == "link" and str(a.get("value", "")).startswith("http")]
    iocs = []
    for a in attrs:
        if a.get("to_ids") and a.get("type") in _MISP_TYPES and len(iocs) < 500:
            kind, value = _misp_attr(a["type"], str(a["value"]))
            if not kind:
                continue
            seen = parse_dt(a.get("timestamp")) or when
            save_ioc(ctx, value, ioc_type=kind, malware=next(iter(malware)) if len(malware) == 1 else "",
                     label=info[:180], first=when, last=seen, confidence="medium", severity="medium",
                     url=url, payload={"event": uuid, "type": a["type"], "value": value})  # fmt: skip
            iocs.append((kind, value.lower() if kind != "url" else value))
    if not iocs and not actors and not cves:
        ctx.reject()
        return
    if _BULK_LIST.search(info):
        return  # a daily indicator dump is not a campaign; its indicators are already saved
    level = {"1": "high", "2": "medium", "3": "low"}.get(str(event.get("threat_level_id")), "info")
    ctx.save("campaign", uuid, {"external_id": f"misp:{uuid}"},
             {"name": info, "description": f"MISP event published by {clean((event.get('Orgc') or {}).get('name'), 80)}.",
              "severity": level, "confidence": "medium", "first_seen": when, "last_seen": when,
              "observed_at": not_future(when), "references": [{"url": u, "title": ""} for u in links[:20]],
              "search_text": f"{info} {' '.join(actors | malware | cves)}"},
             url=url, payload={"uuid": uuid, "timestamp": event.get("timestamp"), "tags": tags, "iocs": len(iocs)})  # fmt: skip
    ctx.settle()
    camp = ("campaign", ctx.db.scalar(select(Campaign.id).where(Campaign.external_id == f"misp:{uuid}")))
    batch = RelationBatch(ctx.db)
    ev = {"source": ctx.key, "url": url, "excerpt": info, "published": when}
    values = [v for _, v in iocs]
    for ident in ctx.db.scalars(select(Ioc.id).where(Ioc.value.in_(values))):
        batch.add(("ioc", ident), camp, "indicates", "misp_event_context", "medium", **ev)
    for etype, found in (("actor", actors), ("malware", malware)):
        for n in found:
            ident = lookup[etype].get(n)
            if ident:
                batch.add(camp, (etype, ident), "attributed-to" if etype == "actor" else "uses",
                          "misp_event_context", "medium", **ev)  # fmt: skip
    for ident in ctx.db.scalars(select(Vulnerability.id).where(Vulnerability.cve_id.in_(cves))):
        batch.add(camp, ("vulnerability", ident), "exploits", "misp_event_context", "medium", **ev)
    batch.flush()


def _lookup(ctx: Context) -> dict:
    return {"actor": Names(ctx.db, ThreatActor), "malware": Names(ctx.db, Malware)}


def sync_misp_feed(ctx: Context) -> None:
    """Public MISP feed directory: a manifest plus one JSON file for each event."""
    base = ctx.source.endpoint.rstrip("/")
    manifest = ctx.get(f"{base}/manifest.json").json()
    since = int(ctx.source.cursor.get("timestamp") or 0)
    rows = sorted(((int(m.get("timestamp") or 0), uid) for uid, m in manifest.items()), reverse=True)
    todo = [r for r in rows if r[0] > since][:60 if not since else 40]
    lookup = _lookup(ctx)
    for _ts, uid in todo:
        if not re.fullmatch(r"[0-9a-f-]{36}", uid):
            ctx.reject()
            continue
        url = f"{base}/{uid}.json"
        save_misp_event(ctx, ctx.get(url).json()["Event"], url, lookup)
        ctx.commit()
    if todo:
        ctx.source.cursor = {"timestamp": todo[0][0]}


def sync_misp(ctx: Context) -> None:
    base = ctx.source.endpoint.rstrip("/")
    since = ctx.source.cursor.get("timestamp") or "30d"
    lookup, page = _lookup(ctx), 1
    started = int(now().timestamp())
    while page <= 50:
        body = ctx.get(f"{base}/events/restSearch", method="POST", verify=ctx.source.config.get("verify_tls", True),
                       json={"returnFormat": "json", "timestamp": since, "limit": 50, "page": page, "published": True},
                       headers={"Authorization": ctx.api_key or "", "Accept": "application/json"}).json()  # fmt: skip
        rows = body.get("response") or []
        for r in rows:
            save_misp_event(ctx, r["Event"], f"{base}/events/view/{r['Event'].get('id')}", lookup)
        ctx.commit()
        if len(rows) < 50:
            break
        page += 1
    ctx.source.cursor = {"timestamp": started}


# ----------------------------------------------------------------------- AlienVault OTX
_OTX_TYPES = {"IPv4": "ipv4", "IPv6": "ipv6", "domain": "domain", "hostname": "domain", "URL": "url",
              "FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256", "email": "email"}  # fmt: skip


def sync_otx(ctx: Context) -> None:
    params = {"limit": 50, "modified_since": ctx.source.cursor.get("since") or ""}
    url, started, lookup = ctx.source.endpoint, now(), _lookup(ctx)
    for _page in range(10):
        body = ctx.get(url, params=params, headers={"X-OTX-API-KEY": ctx.api_key or ""}).json()
        for p in body.get("results") or []:
            tags = [f'misp-galaxy:threat-actor="{p["adversary"]}"'] if p.get("adversary") else []
            tags += [f'misp-galaxy:malpedia="{m}"' for m in p.get("malware_families") or [] if isinstance(m, str)]
            attrs = []
            for i in p.get("indicators") or []:
                kind = _OTX_TYPES.get(i.get("type"))
                if kind:
                    misp = {"ipv4": "ip-dst", "ipv6": "ip-dst", "email": "email-src"}.get(kind, kind)
                    attrs.append({"type": misp, "value": i["indicator"], "to_ids": True})
                elif i.get("type") == "CVE":
                    attrs.append({"type": "vulnerability", "value": i["indicator"]})
            save_misp_event(ctx, {"uuid": f"otx-{p['id']}", "info": p.get("name"), "date": (p.get("created") or "")[:10],
                                  "timestamp": p.get("modified"), "Tag": [{"name": t} for t in tags],
                                  "Attribute": attrs, "threat_level_id": 2, "Orgc": {"name": p.get("author_name")}},
                            f"https://otx.alienvault.com/pulse/{p['id']}", lookup)  # fmt: skip
        ctx.commit()
        if not body.get("next"):
            break
        url, params = body["next"], None
    ctx.source.cursor = {"since": started.isoformat()}


# ----------------------------------------------------------------------- STIX 2.1 (TAXII, OpenCTI)
_PATTERN = re.compile(r"\[(?:ipv4-addr|ipv6-addr|domain-name|url|email-addr):value\s*=\s*'([^']+)'\]"
                      r"|\[file:hashes\.(?:'[^']+'|\w+)\s*=\s*'([^']+)'\]")  # fmt: skip


def save_stix(ctx: Context, objects: list[dict], ids: dict[str, tuple[str, int]] | None = None) -> None:
    """Store STIX objects. Pass the same ids for every page, so relationships can reach objects of earlier pages."""
    ids = {} if ids is None else ids
    for o in objects:
        kind, name = o.get("type"), clean(o.get("name"), 300)
        desc = clean(o.get("description"))
        refs = [{"url": r["url"], "title": ""} for r in o.get("external_references") or [] if r.get("url")][:20]
        url = refs[0]["url"] if refs else ctx.source.endpoint
        when = parse_dt(o.get("last_seen") or o.get("modified") or o.get("created"))
        base = {"name": name, "description": desc, "confidence": "medium", "observed_at": not_future(when),
                "search_text": f"{name} {' '.join(o.get('aliases') or [])} {desc}"[:8000]}  # fmt: skip
        raw = {k: o.get(k) for k in ("id", "type", "name", "modified")}
        if kind == "indicator":
            for a, b in _PATTERN.findall(o.get("pattern") or ""):
                value = a or b
                level = o.get("confidence") or 50
                save_ioc(ctx, value, label=name, first=o.get("valid_from"), url=url, payload=raw | {"value": value},
                         confidence="high" if level >= 75 else "medium" if level >= 40 else "low")  # fmt: skip
                ctx.db.flush()
                found = ctx.db.scalar(select(Ioc.id).where(Ioc.value.in_([value, value.lower()])))
                if found:
                    ids[o["id"]] = ("ioc", found)
        elif kind in ("intrusion-set", "threat-actor", "malware", "tool") and name:
            etype = "actor" if kind in ("intrusion-set", "threat-actor") else "malware"
            ctx.save(etype, o["id"], {"slug": slug(name)},
                     {**base, "aliases": o.get("aliases") or [], "severity": "medium"},
                     url=url, payload=raw, owner=False, union=("aliases",))  # fmt: skip
            model = ThreatActor if etype == "actor" else Malware
            ids[o["id"]] = (etype, ctx.db.scalar(select(model.id).where(model.slug == slug(name))))
        elif kind == "campaign" and name:
            ctx.save("campaign", o["id"], {"external_id": o["id"]},
                     {**base, "severity": "medium", "first_seen": parse_dt(o.get("first_seen")), "last_seen": when,
                      "references": refs}, url=url, payload=raw)  # fmt: skip
            ids[o["id"]] = ("campaign", ctx.db.scalar(select(Campaign.id).where(Campaign.external_id == o["id"])))
        elif kind == "vulnerability":
            found = ctx.db.scalar(select(Vulnerability.id).where(Vulnerability.cve_id.in_(cves_in(name))))
            if found:
                ids[o["id"]] = ("vulnerability", found)
    batch = RelationBatch(ctx.db)
    for r in objects:
        if r.get("type") == "relationship" and r.get("source_ref") in ids and r.get("target_ref") in ids:
            batch.add(ids[r["source_ref"]], ids[r["target_ref"]], clean(r["relationship_type"], 32),
                      "stix_relationship", "medium", source=ctx.key, url=ctx.source.endpoint,
                      excerpt=clean(r.get("description"), 500), published=parse_dt(r.get("modified")))  # fmt: skip
    batch.flush()


def sync_taxii(ctx: Context) -> None:
    """TAXII 2.1 collection. The endpoint is the collection URL, the key is 'user:password' or a bearer token."""
    headers = {"Accept": "application/taxii+json;version=2.1"}
    if ctx.api_key and ":" in ctx.api_key:
        import base64

        headers["Authorization"] = "Basic " + base64.b64encode(ctx.api_key.encode()).decode()
    elif ctx.api_key:
        headers["Authorization"] = f"Bearer {ctx.api_key}"
    base, started, ids = ctx.source.endpoint.rstrip("/"), now(), {}
    params = {"limit": 500}
    if ctx.source.cursor.get("added_after"):
        params["added_after"] = ctx.source.cursor["added_after"]
    for _page in range(40):
        body = ctx.get(f"{base}/objects/", params=params, headers=headers).json()
        save_stix(ctx, body.get("objects") or [], ids)
        ctx.commit()
        if not body.get("more") or not body.get("next"):
            break
        params["next"] = body["next"]
    ctx.source.cursor = {"added_after": started.strftime("%Y-%m-%dT%H:%M:%SZ")}


# Read in this order: relationships can only connect objects that are already stored. Each group has its own page limit, so
# a platform with many indicators does not crowd out its actors and campaigns.
_OPENCTI_GROUPS = [(["Intrusion-Set", "Threat-Actor", "Campaign", "Malware", "Tool"], 10), (["Vulnerability"], 5), (["Indicator"], 10)]
_OPENCTI_TYPES = [t for types, _pages in _OPENCTI_GROUPS for t in types]
_OPENCTI_OBJECTS = """query Objects($after: ID, $types: [String]) { page: stixCoreObjects(first: 200, after: $after, types: $types,
 orderBy: updated_at, orderMode: desc) { pageInfo { hasNextPage endCursor } edges { node { toStix } } } }"""
_OPENCTI_RELATIONS = """query Relations($after: ID, $types: [String]) { page: stixCoreRelationships(first: 200, after: $after,
 fromTypes: $types, toTypes: $types, orderBy: updated_at, orderMode: desc) { pageInfo { hasNextPage endCursor }
 edges { node { toStix } } } }"""
# Reads one object the same way the synchronization does, so a passed test means that the synchronization can read too.
OPENCTI_TEST = """query Test($types: [String]) { about { version } me { name }
 stixCoreObjects(first: 1, types: $types) { edges { node { toStix } } } }"""


def opencti_url(endpoint: str) -> str:
    """GraphQL address, also when a page address such as .../dashboard was pasted."""
    return re.sub(r"/(?:graphql|dashboard)(?:/.*)?$", "", endpoint.split("?")[0].rstrip("/")) + "/graphql"


def opencti_data(content: bytes) -> dict:
    """OpenCTI answers HTTP 200 also when it refuses a request; the reason is in the body."""
    import json

    try:
        body = json.loads(content)
        errors, data = body.get("errors"), body.get("data")
    except (ValueError, AttributeError) as exc:
        raise ConnectorError("This address did not answer like OpenCTI. Enter the address you use to open OpenCTI") from exc
    if errors:
        message = clean(errors[0].get("message"), 200)
        code = str((errors[0].get("extensions") or {}).get("code") or "")
        if code == "AUTH_REQUIRED" or "logged in" in message:
            raise ConnectorError(
                "OpenCTI does not accept this API token. It may be incomplete, expired or revoked, or its user may lack the "
                "right to use API tokens. Generate a new token in OpenCTI (Profile, API access) and copy it at once: "
                "the list shows only a masked version")  # fmt: skip
        if code == "FORBIDDEN_ACCESS" or "not allowed" in message:
            raise ConnectorError("The OpenCTI token is valid, but its user may not read knowledge. Give the user a role with "
                                 "the capability Access knowledge")  # fmt: skip
        raise ConnectorError(f"OpenCTI: {message}")
    if not isinstance(data, dict):
        raise ConnectorError("OpenCTI returned an empty answer")
    return data


def sync_opencti(ctx: Context) -> None:
    import json

    url, ids = opencti_url(ctx.source.endpoint), {}
    plan = [(_OPENCTI_OBJECTS, types, pages) for types, pages in _OPENCTI_GROUPS] + [(_OPENCTI_RELATIONS, _OPENCTI_TYPES, 25)]
    for query, types, pages in plan:
        after = None
        for _page in range(pages):
            page = opencti_data(ctx.get(
                url, method="POST", json={"query": query, "variables": {"after": after, "types": types}}, timeout=120,
                headers={"Authorization": f"Bearer {ctx.api_key}"}, verify=ctx.source.config.get("verify_tls", True)).content)["page"]  # fmt: skip
            save_stix(ctx, [json.loads(e["node"]["toStix"]) for e in page["edges"] if e["node"].get("toStix")], ids)
            ctx.commit()
            if not page["pageInfo"]["hasNextPage"]:
                break
            after = page["pageInfo"]["endCursor"]
