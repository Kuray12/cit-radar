"""Registration data of a domain: RDAP where the registry offers it, otherwise the WHOIS protocol on port 43."""

import re
import socket
import threading
import time
from datetime import UTC, datetime
from typing import Any

from app.net import FetchError, _addresses, _is_public, fetch

BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
_cache: dict[str, Any] = {"at": 0.0, "map": {}, "whois": {}}
_lock = threading.Lock()
_FREE = re.compile(r"no match|not found|no entries found|no data found|no object found|object does not exist|domain (is )?available|status:\s*(free|available)|is free|not registered", re.I)
_HIDDEN = re.compile(r"redacted|privacy|not disclosed|withheld|data protected|proxy", re.I)


def _rdap_server(tld: str) -> str | None:
    with _lock:
        if time.monotonic() - _cache["at"] > 86400 or not _cache["map"]:
            data = fetch(BOOTSTRAP, timeout=20, retries=2).json()
            _cache["map"] = {t: next((u for u in urls if u.startswith("https:")), urls[0]) for tlds, urls in data["services"] for t in tlds}
            _cache["at"] = time.monotonic()
        return _cache["map"].get(tld)


def when(text: Any) -> str | None:
    """An ISO date in UTC from the date formats that registries use."""
    raw = str(text or "").strip().rstrip(".")
    try:
        d = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        head = re.sub(r"\s*\(?(?:UTC|GMT|CLST)\)?$|(?<=:\d\d)\s*[+-]\d\d:?\d\d$", "", raw)
        for f in ("%d-%b-%Y %H:%M:%S", "%d-%b-%Y", "%d-%B-%Y", "%Y/%m/%d %H:%M:%S", "%Y/%m/%d", "%Y.%m.%d %H:%M:%S", "%Y.%m.%d", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y", "%d.%m.%Y %H:%M:%S",
                  "%d.%m.%Y", "%Y-%m-%d %H:%M:%S", "%Y%m%d", "%a %b %d %H:%M:%S %Y", "%d %b %Y", "%B %d %Y"):  # fmt: skip
            try:
                d = datetime.strptime(head, f)
                break
            except ValueError:
                continue
        else:
            return None
    d = d if d.tzinfo else d.replace(tzinfo=UTC)
    return d.astimezone(UTC).isoformat() if 1980 < d.year < 2200 else None


def _open(value: Any) -> str:
    """A contact field, or nothing when the registry hides it."""
    text = " ".join(str(value or "").split())[:200]
    return "" if _HIDDEN.search(text) else text


def _card(entity: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        key, params, value = item[0], item[1] if isinstance(item[1], dict) else {}, item[3]
        if key == "fn":
            out["name"] = _open(value)
        elif key == "org":
            out["organization"] = _open(value if isinstance(value, str) else " ".join(map(str, value)))
        elif key == "email":
            out.setdefault("email", _open(value))
        elif key == "tel":
            out.setdefault("phone", _open(str(value).removeprefix("tel:")))
        elif key == "adr":
            parts = value if isinstance(value, list) else []
            out["country"] = _open(params.get("cc") or (parts[6] if len(parts) > 6 else ""))
            out["region"] = ", ".join(x for x in (_open(p) for p in parts[3:5]) if x)
    return {k: v for k, v in out.items() if v}


def _people(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    todo = list(data.get("entities") or [])
    while todo:
        e = todo.pop(0)
        if isinstance(e, dict):
            for role in e.get("roles") or []:
                out.setdefault(role, e)
            todo += e.get("entities") or []
    return out


def parse_rdap(data: dict[str, Any]) -> dict[str, Any]:
    dates: dict[str, Any] = {}
    for e in data.get("events") or []:
        dates.setdefault(e.get("eventAction"), e.get("eventDate"))
    who = _people(data)
    registrar, abuse, owner = who.get("registrar", {}), _card(who.get("abuse", {})), _card(who.get("registrant", {}))
    card = _card(registrar)
    return {"registrar": card.get("name") or card.get("organization", ""), "registrar_country": card.get("country", ""),
            "registrar_id": next((str(p.get("identifier")) for p in registrar.get("publicIds") or [] if "IANA" in str(p.get("type"))), ""),
            "abuse_email": abuse.get("email", ""), "abuse_phone": abuse.get("phone", ""), "registrant": owner,
            "created": when(dates.get("registration")), "updated": when(dates.get("last changed")), "expires": when(dates.get("expiration")),
            "status": [str(s)[:80] for s in data.get("status") or []][:12],
            "nameservers": sorted({str(n.get("ldhName", "")).lower().rstrip(".") for n in data.get("nameservers") or []} - {""})[:12],
            "dnssec": (data.get("secureDNS") or {}).get("delegationSigned")}  # fmt: skip


def _rdap(base: str, name: str) -> dict[str, Any] | None:
    url = f"{base.rstrip('/')}/domain/{name}"
    try:
        data = fetch(url, headers={"Accept": "application/rdap+json"}, timeout=15, retries=2, max_bytes=2_000_000).json()
    except FetchError as exc:
        if "HTTP 404" in str(exc):
            return None
        raise
    except ValueError as exc:
        raise FetchError("The registry sent an unreadable answer") from exc
    out = parse_rdap(data) | {"source": "RDAP", "server": url.split("/")[2]}
    more = next((x.get("href") for x in data.get("links") or [] if x.get("rel") == "related" and "/domain/" in str(x.get("href"))), None)
    if more and not out["registrant"]:  # registries such as .com know only the registrar; the registrar knows the rest
        try:
            extra = parse_rdap(fetch(more, headers={"Accept": "application/rdap+json"}, timeout=10, retries=1, max_bytes=2_000_000).json())
            out["registrant"] = extra["registrant"]
            out = {k: v or extra.get(k) for k, v in out.items()}
        except (FetchError, ValueError, AttributeError, TypeError):
            pass
    return out


def _ask(server: str, query: str) -> str:
    try:
        ip = _addresses(server, 43)[0]
        if not _is_public(ip):
            raise FetchError("The WHOIS server has a private address")
        with socket.create_connection((ip, 43), 10) as s:
            s.settimeout(10)
            s.sendall(f"{query}\r\n".encode())
            data, end = b"", time.monotonic() + 15
            while len(data) < 60_000 and time.monotonic() < end and (part := s.recv(4096)):
                data += part
    except OSError as exc:
        raise FetchError(f"The WHOIS server {server} does not answer") from exc
    return data.decode("utf-8", "replace").replace("\0", "")


_FIELDS = {"registrar": r"registrar(?: name)?|sponsoring registrar", "registrar_id": r"registrar iana id", "abuse_email": r"registrar abuse contact email", "abuse_phone": r"registrar abuse contact phone",
           "created": r"creation date|created(?: on| date)?|registered(?: on| date)?|registration (?:time|date)|domain registered", "updated": r"updated date|last[ -](?:updated?|modified)(?: on| date)?|changed|modified",
           "expires": r"registry expiry date|registrar registration expiration date|expir(?:y|ation|es)(?: on| date| time)?|paid-till|renewal date", "organization": r"registrant organi[sz]ation|org",
           "country": r"registrant country(?:/economy)?", "region": r"registrant state/province"}  # fmt: skip


def parse_whois(text: str) -> dict[str, Any] | None:
    """The fields of a WHOIS answer, None when it says that nobody registered the name."""
    found: dict[str, str] = {}
    servers, states = set(), []
    for line in text.splitlines():
        if line.lstrip().startswith(("%", "#", ">>>")) or not (m := re.match(r"\s*([A-Za-z][A-Za-z /-]{1,40}?)\s*\.*:\s*(\S.*)", line)):
            continue
        key, value = m[1].lower(), m[2].strip()
        if re.fullmatch(r"name ?servers?|nserver", key):
            servers.add(value.split()[0].lower().rstrip("."))
        elif re.fullmatch(r"domain status|status|state", key):
            states.append(value.split(" http")[0][:80])
        for name, pattern in _FIELDS.items():
            if name not in found and re.fullmatch(pattern, key):
                found[name] = value
    if not (found.get("created") or found.get("registrar") or servers):
        if _FREE.search(text):
            return None
        raise FetchError("The registry sent an unreadable answer")
    owner = {k: _open(found.get(k)) for k in ("organization", "country", "region")}
    return {"registrar": _open(found.get("registrar")), "registrar_country": "", "registrar_id": found.get("registrar_id", "")[:20], "abuse_email": _open(found.get("abuse_email")),
            "abuse_phone": _open(found.get("abuse_phone")), "registrant": {k: v for k, v in owner.items() if v}, "created": when(found.get("created")), "updated": when(found.get("updated")),
            "expires": when(found.get("expires")), "status": states[:12], "nameservers": sorted(servers)[:12], "dnssec": None}  # fmt: skip


def _port43(name: str, tld: str) -> dict[str, Any] | None:
    server = _cache["whois"].get(tld)
    if server is None:
        m = re.search(r"^whois:\s*([a-z0-9.-]+)", _ask("whois.iana.org", tld), re.M | re.I)
        server = _cache["whois"][tld] = m[1].lower() if m else ""
    if not server:
        raise FetchError("The registry of this domain ending publishes no registration data")
    out = parse_whois(_ask(server, name))
    return out and out | {"source": "WHOIS", "server": server}


def registration(name: str) -> dict[str, Any] | None:
    """None when the registry says that the name is not registered. Raises FetchError when it cannot be asked."""
    tld = name.rsplit(".", 1)[-1]
    base = _rdap_server(tld)
    return _rdap(base, name) if base else _port43(name, tld)
