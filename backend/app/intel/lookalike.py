"""Names that can be mistaken for a domain, and how risky a registered one looks. No network access here."""

import re
from datetime import datetime
from typing import Any

import idna

LIMIT = 1600
# Second-level names that registries sell under, so that the brand of "bank.co.id" is "bank" and not "co".
SECOND = {"co", "com", "net", "org", "or", "ac", "go", "gov", "edu", "web", "my", "sch", "biz", "desa", "mil", "ne", "ltd", "plc", "gob", "nom", "in", "ponpes"}
TLDS = ["com", "net", "org", "id", "co.id", "web.id", "my.id", "biz.id", "info", "biz", "co", "io", "me", "cc", "xyz", "top", "online", "site", "shop", "store", "click", "link", "live", "icu", "vip", "app", "dev", "cloud", "tech", "club", "work", "life", "asia", "sg", "my", "cn", "us", "in", "ru", "pro", "mobi", "fun", "space", "website", "digital", "services", "support", "bond", "sbs", "cfd"]  # fmt: skip
WORDS = ["login", "signin", "secure", "security", "verify", "verifikasi", "account", "akun", "update", "support", "help", "cs", "care", "bantuan", "layanan", "online", "portal", "web", "app", "apps", "mobile", "my", "official", "resmi", "promo", "hadiah", "undian", "bonus", "klaim", "payment", "pay", "bayar", "invoice", "billing", "mail", "email", "webmail", "vpn", "admin", "id", "indonesia", "group", "corp"]  # fmt: skip
KEYS = {"q": "12wa", "w": "qes23", "e": "wrd34", "r": "etf45", "t": "ryg56", "y": "tuh67", "u": "yij78", "i": "uok89", "o": "ipl90", "p": "ol0", "a": "qsz", "s": "awdxz",
        "d": "sefcx", "f": "drgvc", "g": "fthbv", "h": "gyjnb", "j": "huknm", "k": "jilm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm",
        "m": "njk", "0": "9op", "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y", "7": "68u", "8": "79i", "9": "80o"}  # fmt: skip
TWINS = {"a": ["4"], "b": ["8", "lb"], "d": ["cl"], "e": ["3"], "g": ["9", "q"], "i": ["1", "l"], "l": ["1", "i"], "m": ["rn", "nn"], "n": ["m"], "o": ["0"], "q": ["g"], "s": ["5"],
         "u": ["v"], "v": ["u"], "w": ["vv"], "z": ["2"], "0": ["o"], "1": ["l", "i"], "5": ["s"], "rn": ["m"], "cl": ["d"], "vv": ["w"]}  # fmt: skip
# Letters of other alphabets that look the same.
FOREIGN = {"a": "аáàä", "c": "сç", "d": "ԁ", "e": "еéè", "g": "ɡ", "h": "һ", "i": "іí", "j": "ј", "k": "ķ", "l": "ӏł", "n": "ńñ", "o": "оóö", "p": "р", "s": "ѕś", "t": "ţ", "u": "úü",
           "v": "ѵ", "w": "ԝ", "x": "х", "y": "уý", "z": "ź"}  # fmt: skip
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


def split(name: str) -> tuple[str, str]:
    """(brand, suffix) of a domain that can be registered."""
    parts = name.split(".")
    cut = 2 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND else 1
    return parts[-cut - 1], ".".join(parts[-cut:])


def registrable(text: str) -> str:
    """The registered domain in an address that a person typed. Raises ValueError when there is none."""
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip().lower()).split("/")[0].split("?")[0].rsplit("@", 1)[-1].split(":")[0].strip(".")
    try:
        host = idna.encode(host, uts46=True).decode() if not host.isascii() else host
    except idna.IDNAError as exc:
        raise ValueError("not a domain") from exc
    parts = host.split(".")
    if len(host) > 253 or len(parts) < 2 or not all(_LABEL.fullmatch(x) for x in parts) or not re.fullmatch(r"[a-z]{2,}|xn--[a-z0-9-]+", parts[-1]):
        raise ValueError("not a domain")
    if len(parts) == 2 and len(parts[1]) == 2 and parts[0] in SECOND - {"my", "in", "web", "biz"}:
        raise ValueError("a public suffix")
    brand, suffix = split(host)
    return f"{brand}.{suffix}"


def display(name: str) -> str:
    try:
        return idna.decode(name) if "xn--" in name else name
    except idna.IDNAError:
        return name


def variants(domain: str) -> dict[str, str]:
    """Look-alike name -> technique, the most deceptive techniques first."""
    b, suffix = split(domain)
    ends = list(dict.fromkeys([suffix, "com", *(["co.id", "id"] if suffix.endswith("id") else [])]))
    out: dict[str, str] = {}

    def add(kind: str, labels: Any, suffixes: list[str]) -> None:
        for x in labels:
            if x != b and _LABEL.fullmatch(x):
                for s in suffixes:
                    if len(out) < LIMIT:
                        out.setdefault(f"{x}.{s}", kind)

    spots = range(len(b))
    foreign = []
    for i in spots:
        for c in FOREIGN.get(b[i], ""):
            try:
                foreign.append(idna.encode(b[:i] + c + b[i + 1 :]).decode())
            except idna.IDNAError:
                continue
    for s in TLDS:
        if s != suffix:
            out[f"{b}.{s}"] = "tld"
    twins = [b[:i] + x + b[i + len(k) :] for k, v in TWINS.items() for i in spots if b.startswith(k, i) for x in v]
    add("homoglyph", twins, ends)
    add("foreign", foreign, ends[:2])
    add("dictionary", [y for w in WORDS for y in (f"{b}-{w}", f"{b}{w}", f"{w}-{b}", f"{w}{b}")], ends[:2])
    add("omission", [b[:i] + b[i + 1 :] for i in spots] if len(b) > 3 else [], ends)
    add("transposition", [b[:i] + b[i + 1] + b[i] + b[i + 2 :] for i in spots[:-1]], ends)
    add("repetition", [b[:i] + b[i] + b[i:] for i in spots], ends)
    add("hyphenation", [b[:i] + "-" + b[i:] for i in spots[1:]], ends)
    add("subdomain", [f"www{b}", f"www-{b}", f"{b}{suffix.replace('.', '')}", f"{b}-{suffix.replace('.', '-')}"], ends)
    add("replacement", [b[:i] + c + b[i + 1 :] for i in spots for c in KEYS.get(b[i], "")], ends[:2])
    add("vowel", [b[:i] + c + b[i + 1 :] for i in spots if b[i] in "aeiou" for c in "aeiou"], ends[:2])
    add("insertion", [b[:i] + c + b[i:] for i in spots[1:] for c in KEYS.get(b[i], "")], ends[:1])
    out.pop(domain, None)
    return out


RISKS = {"critical": 4, "high": 3, "medium": 2, "low": 1}
YOUNG = 730


def rate(data: dict[str, Any], technique: str, registered: datetime | None, listed: bool, at: datetime) -> tuple[str, list[str]]:
    """(risk, reasons). A look-alike name alone is no proof of bad intent, so only evidence raises the level."""
    web, mail = data.get("web") or {}, bool((data.get("dns") or {}).get("mx"))
    age = (at - registered).days if registered else None
    live, parked = web.get("status") is not None, bool(web.get("parked"))
    login, brand, back = bool(web.get("login")), bool(web.get("brand")) and not parked, bool(web.get("official"))
    why = [k for k, on in (("listed", listed), ("login", login), ("brand", brand), ("official", back), ("new30", age is not None and age <= 30),
                           ("new90", age is not None and 30 < age <= 90), ("foreign", technique == "foreign"), ("mail", mail), ("parked", parked),
                           ("web", live and not parked), ("quiet", not live and not mail)) if on]  # fmt: skip
    recent = age is None or age <= YOUNG
    if listed or (login and brand and recent and not back):
        return "critical", why
    if back:
        return "medium" if age is not None and age <= 90 else "low", why
    if (login and brand) or (brand and recent) or (age is not None and age <= 30 and (mail or (live and not parked))):
        return "high", why
    year = age is not None and age <= 365
    if brand or (age is not None and age <= 90) or (year and (login or mail)) or (technique == "foreign" and (live or mail)):
        return "medium", why
    return "low", why


__all__ = ["RISKS", "display", "rate", "registrable", "split", "variants"]
