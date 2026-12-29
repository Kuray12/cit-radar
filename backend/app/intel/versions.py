"""Decide whether a version lies in the affected range that a CVE record states.

Records write ranges in many ways. What cannot be read or compared with certainty becomes "check", never "affected".
"""

import re
from typing import Any, NamedTuple

_NOISE = {"version", "versions", "ver", "v", "lts", "ga", "build", "release", "final", "stable"}
_PRE = {"alpha", "beta", "rc", "dev", "preview", "pre", "snapshot", "cr", "milestone", "canary", "nightly"}
_ZERO = (1, 0, "")
_OPEN = {"", "0", "*", "-", "all", "all versions", "versions", "unspecified", "n/a", "unknown"}
_RANGE = re.compile(r"^(.*?)\s*(<=|<|\bthrough\b|\bthru\b|\bto\b|\s-\s|\bbefore\b|\bprior to\b|\bup to(?: and including)?\b)\s*(.+)$")
_OPS = re.compile(r"(>=|<=|>|<|=)\s*([^\s,<>=]+)")


class Verdict(NamedTuple):
    state: str  # affected | check
    why: str  # in_range | all_versions | no_range | general | scheme
    spec: str = ""  # the range as the record states it


def tokens(value: str) -> list[int | str]:
    found = re.findall(r"\d+|[a-z]+", value.lower())
    return [int(x) if x.isdigit() else x for x in found if x not in _NOISE]


def comparable(value: str) -> bool:
    """A dotted version. Commit hashes and package versions with an epoch cannot be compared with it."""
    v = value.strip().lower()
    return bool(re.match(r"v?\d", v)) and ":" not in v and not (re.fullmatch(r"[0-9a-f]{10,}", v) and re.search("[a-f]", v))


def _rank(token: int | str) -> tuple[int, int, str]:
    if isinstance(token, int):
        return (3, token, "") if token else _ZERO
    return (0, 0, token) if token in _PRE else (2, 0, token)  # 1.0-rc1 < 1.0 < 1.0-h1 < 1.0.1


def compare(a: str, b: str) -> int:
    x, y = [_rank(t) for t in tokens(a)], [_rank(t) for t in tokens(b)]
    size = max(len(x), len(y))
    x, y = x + [_ZERO] * (size - len(x)), y + [_ZERO] * (size - len(y))
    return (x > y) - (x < y)


def _starts(value: str, prefix: str) -> bool:
    v, p = tokens(value), tokens(prefix)
    return v[: len(p)] == p


def _shorter(value: str, bound: str) -> bool:
    """ "7.2" says too little to be compared with "7.2.7". "10.2.9" is complete: it is 10.2.9-h1 without the hotfix."""
    v, b = tokens(value), tokens(bound)
    return len(v) < len(b) and b[: len(v)] == v and isinstance(b[len(v)], int)


def _wild(bound: str) -> str | None:
    m = re.fullmatch(r"(.*\d)\.[x*](?:\.[x*])*", bound)
    return m[1] if m else None


def _strip_name(text: str) -> str:
    """ "FortiOS 7.0.0" -> "7.0.0"; words that state a range stay."""
    return re.sub(r"^(?!before|prior|up to|through)[a-z][a-z _/-]*\s+(?=v?\d)", "", text.strip())


def _mismatch(version: str, bound: str) -> bool:
    """A year-like number against a small one, such as 2019 against 10.0.17763, is another numbering scheme."""
    a, b = tokens(version), tokens(bound)
    if not a or not b or not isinstance(a[0], int) or not isinstance(b[0], int):
        return False
    return (a[0] >= 1900) != (b[0] >= 1900)


def _bounded(version: str, low: str, high: str, inclusive: bool, spec: str, branches: bool = False) -> Verdict | None:
    low, high = _strip_name(low), high.strip()
    start = "" if low in _OPEN or not re.search(r"\d", low) else low
    if start and not comparable(start):
        return Verdict("check", "no_range", spec)
    if high == "*":
        return Verdict("affected", "in_range" if start else "all_versions", spec) if not start or compare(version, start) >= 0 else None
    if prefix := _wild(high):
        inside = (compare(version, prefix) <= 0 or (inclusive and _starts(version, prefix))) and (not start or compare(version, start) >= 0)
        return Verdict("affected", "in_range", spec) if inside else None
    if not comparable(high):
        # The end cannot be read; only versions before the start are certainly outside.
        return None if start and compare(version, start) < 0 else Verdict("check", "no_range", spec)
    if start and (branches or compare(start, high) > 0):
        # Branch and build: "14.1 < 8.50" means builds of 14.1 before 8.50.
        if not _starts(version, start):
            return Verdict("check", "general", spec) if _shorter(version, start) else None
        rest = tokens(version)[len(tokens(start)) :]
        if not rest:
            return Verdict("check", "general", spec)
        order = compare(".".join(map(str, rest)), high)
        return Verdict("affected", "in_range", spec) if order < 0 or (inclusive and order == 0) else None
    if branches and len(tokens(high)) > 2 and tokens(version)[:2] != tokens(high)[:2]:
        return None  # every branch has its own fixed build
    if _mismatch(version, high):
        return Verdict("check", "scheme", spec)
    if start and compare(version, start) < 0:
        return Verdict("check", "general", spec) if _shorter(version, start) else None
    order = compare(version, high)
    if order > 0 and inclusive and _starts(version, high):
        return Verdict("check", "general", spec)  # 7.4.2.1 against "up to 7.4.2"
    if order > 0 or (order == 0 and not inclusive):
        return None
    return Verdict("check", "general", spec) if _shorter(version, high) else Verdict("affected", "in_range", spec)


def _single(version: str, value: str, spec: str) -> Verdict | None:
    value = _strip_name(value)
    if value in _OPEN:
        return Verdict("check", "no_range", spec)
    if prefix := _wild(value):
        return Verdict("affected", "in_range", spec) if _starts(version, prefix) else None
    if not comparable(value):
        return Verdict("check", "no_range", spec)
    if compare(version, value) == 0:
        return Verdict("affected", "in_range", spec)
    if _mismatch(version, value):
        return Verdict("check", "scheme", spec)
    return Verdict("check", "general", spec) if _shorter(version, value) or _shorter(value, version) else None


def _spec(version: str, raw: str, branches: bool = False) -> list[Verdict | None]:
    text = raw.lower().replace("≤", "<=").replace("≥", ">=").strip()
    if re.match(r"[<>=]", text):
        low = high = ""
        inclusive = False
        for op, value in _OPS.findall(text):
            if op in (">", ">="):
                low = value
            elif op == "=":
                return [_single(version, value, raw)]
            else:
                high, inclusive = value, op == "<="
        return [_bounded(version, low, high or "*", inclusive, raw, branches)]
    out = []
    for part in re.split(r"\s*[,;]\s*", text):
        if m := _RANGE.match(part):
            out.append(_bounded(version, m[1], m[3], m[2] not in ("<", "before", "prior to"), raw, branches))
        elif part:
            out.append(_single(version, part, raw))
    return out


def evaluate(version: str, product_key: str, entry: dict[str, Any]) -> Verdict | None:
    """The strongest statement of one affected-product entry about a version; None when it is not affected."""
    specs = [s for s in entry.get("affected") or [] if s]
    version = re.sub(r"\s*\(.*?\)|[\s,-]*\bbuild\s*\d+(?![\d.])", "", version, flags=re.I)
    if not specs:
        return Verdict("check", "no_range")
    if not comparable(version):
        return Verdict("check", "scheme", specs[0])
    edition = "".join(map(str, tokens(version)))
    if product_key.endswith(edition) or (product_key.startswith("windows") and not re.match(r"(10|6)\.\d", version.strip())):
        # "2019" names the edition of Windows Server 2019, not the build that the ranges are about.
        return Verdict("check", "scheme", specs[0])
    found = [v for s in specs for v in _spec(version, s, product_key.startswith("netscaler")) if v]
    if hit := next((v for v in found if v.state == "affected"), None):
        return hit
    if entry.get("unaffected"):
        # Everything from the first affected version on, except the ranges that the record lists as safe.
        if any(v and v.state == "affected" for s in entry["unaffected"] for v in _spec(version, s)):
            return None
        begin = [s for s in specs if comparable(s) and not re.search("[<≤]", s)]
        if any(compare(version, s) >= 0 for s in begin):
            return Verdict("affected", "in_range", f"≥ {begin[0]}")
    elif product_key == "linux" and not any(re.search(r"^[\d.]+ [<≤]", s) for s in specs):
        return Verdict("check", "no_range", specs[0])
    if any(comparable(re.split(r"\s*[<≤]\s*", s)[-1]) for s in specs):
        found = [v for v in found if v.why != "no_range"]  # a readable range decides; commit hashes next to it do not
    return min(found, key=lambda v: v.why == "no_range", default=None)


def end_of_range(version: str, spec: str, product_keys: list[str] | tuple[str, ...] = ()) -> tuple[str, bool] | None:
    """Where the affected range around a version ends: (version, whether that version is still affected). None when no end is stated."""
    branches = any(k.startswith("netscaler") for k in product_keys)
    for part in [spec] if re.match(r"[<>=≥≤]", spec.strip()) else re.split(r"\s*[,;]\s*", spec):
        text = part.lower().replace("≤", "<=").replace("≥", ">=").strip()
        if not any(v and v.state == "affected" for v in _spec(version, part, branches)):
            continue
        if re.match(r"[<>=]", text):
            ends = [(v, op != "<") for op, v in _OPS.findall(text) if op in ("<", "<=")]
            return ends[-1] if ends and comparable(ends[-1][0]) else None
        if m := _RANGE.match(text):
            low, high = _strip_name(m[1]), m[3].strip()
            if _wild(high) or not comparable(high):
                return None
            if low not in _OPEN and comparable(low) and (branches or compare(low, high) > 0) and not _starts(high, low):
                high = f"{low}-{high}"  # branch and build
            return high, m[2] not in ("<", "before", "prior to")
        return None  # a list of single versions does not say where the flaw ends
    return None
