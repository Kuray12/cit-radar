"""Interface dictionaries: list the texts to translate and check that every language has them.

python scripts/i18n.py            check all languages (exit code 1 when texts are missing)
python scripts/i18n.py keys       print the English texts as JSON
python scripts/i18n.py build DIR  write frontend/public/i18n/<language>.js from DIR/<language>.json
"""

import ast
import itertools
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP, WEB = ROOT / "backend" / "app", ROOT / "frontend"
OUT = WEB / "public" / "i18n"
LITERAL = re.compile(r'\bt[sx]?\(\s*("(?:[^"\\]|\\.)*")')
# Server texts that the interface shows. Values of enumerations are listed in ENUMS.
WHOLE = ["intel/explain.py", "intel/relations.py", "intel/correlate.py", "ingest/registry.py"]
RAISED = ["net.py", "deliver.py", "api", "ai", "ingest", "worker", "reports/investigation.py", "main.py"]
ENUMS = """Connected|Healthy|Success|Succeeded|Completed|Verified|Validated|Active|Confirmed|High|Passed|Correlated|Running|Syncing|Reported|Single source|Queued
Medium|Degraded|Partial|Credentials required|Unconfirmed|Unconfirmed claim|Reported claim|Unverified|Timeout|Blocked|Denied|Low|Failed|Failure|Down|Locked|Critical|Info
Unrated|Not correlated|Never synced|Error|Disabled|Pending|Unknown|Malicious|Suspicious|Benign|Fact|Assessment|Inference|Ransomware|Phishing|Malware|Data breach|DDoS|Ddos|Defacement
Exploitation|Botnet|Cyberattack|Other|Vulnerability|Advisory|Ransomware group|Victim|Incident|News|Actor|Campaign|Tool|Uses|Exploits|Targets|Indicates|Attributed to|Related to|Mentions
Affects|Threat actor|Group|Critical Alerts|Cyber Attack|IOC|CVE|Manual|Scheduled|Source IP|Hosting|Reported location|Data collection|Normalization|Deduplication|Correlation|Evidence validation
AI analysis|Report generation|Final validation|Collection|Generation|Validation|Assistant|Report|Reports|Generated|Not configured|Analysis|Vulnerabilities|Actors|Campaigns|Sources
Observed|Live|Online|Offline|Not found|Found|Skipped|Local|External|Alert|Policy|Research|General|Threat intelligence|Law enforcement|Super Admin|Administrator|Security Analyst|Viewer""".replace("\n", "|").split("|")
# Other server texts, from modules that hold mostly texts that are not shown.
MORE = ["{0} dangerous look-alikes of {1} ({2})", "{0} resembles {1} of {2}", "The registration of {0} of {1} ends on {2}", "Renew it, otherwise someone else can register it.", "not in the registry",
        "The registry sent an unreadable answer", "The WHOIS server {0} does not answer", "The registry of this domain ending publishes no registration data", "The WHOIS server has a private address",
        "The DNS resolvers cannot be reached. The server needs HTTPS access to cloudflare-dns.com or dns.google", "Only Excel (.xlsx) and CSV files are accepted. Save an old .xls file as .xlsx first",
        "The file cannot be read. Open it in Excel, save it again as .xlsx and try once more", "The file is too large. Split it into parts of at most 1,000 rows",
        "The first row must name the columns: Asset name, Model (optional) and Version", "The file has no rows below the column names", "Expired", "Revoked", "New", "{0} alerts of {1} passed their deadline", "Cannot send to {0}", "Customer Exposure Report", "Every affected asset has a CVE record whose version range contains its version", "The alerts changed while the report was made", "{0} threats affect {1} of {2}", "{0} affects {1} of {2}", "{0} is named in a reported attack", "Customer assets at risk", "7 days", "90 days", "in KEV", "Active Groups ({0})", "Malicious Domains ({0})", "Incidents ({0})", "previous {0}", "Weekly", "Daily", "Monthly", "Investigation", "Complete loss", "Limited loss", "No loss", "Claimed by", "Geolocation", "Answering this request", "{0} used", "{0} GB free", "Heartbeat received", "No heartbeat in 90 seconds", "No report generated yet", "{0} of the last {1} reports failed", "Failing: {0}", "{0} of {1} enabled sources synchronized", "Add a provider in AI Integration", "Backend API", "Background Worker", "Scheduler", "Report Generation", "MISP event published by {0}.", "Both catalogs name this entity '{0}'", "Analyzed", "Awaiting analysis", "Undergoing analysis", "Received", "Modified", "Deferred", "Organization as a separate field", "Number of records"]


def expand(node: ast.AST) -> list[str]:
    """All forms of a text expression. Values become \\0, and both branches of a condition are followed."""
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else ["\0"]
    if isinstance(node, ast.JoinedStr):
        parts = [expand(v.value) if isinstance(v, ast.FormattedValue) else expand(v) for v in node.values]
        return ["".join(p) for p in itertools.islice(itertools.product(*parts), 64)]
    if isinstance(node, ast.IfExp):
        return expand(node.body) + expand(node.orelse)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [a + b for a, b in itertools.islice(itertools.product(expand(node.left), expand(node.right)), 64)]
    return ["\0"]


def template(text: str) -> str:
    n = itertools.count()
    return re.sub("\0", lambda _: f"{{{next(n)}}}", text).strip()


def is_text(s: str) -> bool:
    plain = re.sub(r"\{\d\}", " ", s)
    return bool(re.search(r"[A-Za-z]{3}", plain)) and s.count("{") < 10 and not re.search(
        r"SELECT |UPDATE |INSERT |DELETE |WHERE |CASE |^https?:|^https\?|^/|\\|\w\|\w|^[a-z_./:-]+$|^[a-z]+ [a-z]+$|^\{0\}[^ ]*$|^[a-z_-]+:\{0\}|%\(|\n"
        r"|^CWE-\d+$|^[a-z]+\d+$|^[a-z_\d]+$|^[a-z]+[A-Z]\w+$|^[A-Z-]{2,}$|^X-|^Mozilla", s)  # fmt: skip


def server_texts() -> set[str]:
    out: set[str] = set()
    files = {APP / p: True for p in WHOLE}
    for p in RAISED:
        for f in [APP / p] if p.endswith(".py") else (APP / p).rglob("*.py"):
            files.setdefault(f, False)
    for path, whole in files.items():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        inner = {id(c) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr | ast.BinOp | ast.IfExp) for c in ast.walk(n) if c is not n}
        docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
        nodes: list[ast.AST] = []
        if whole:
            nodes = [n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr | ast.BinOp | ast.IfExp | ast.Constant) and id(n) not in inner | docs]
            nodes += [v for n in ast.walk(tree) if isinstance(n, ast.BoolOp) for v in n.values if isinstance(v, ast.Constant)]
        else:
            for n in ast.walk(tree):
                if isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call):
                    nodes += n.exc.args[-1:]
        out |= {template(t) for n in nodes for t in expand(n)}
    from app.notify import CATEGORIES
    from app.reports import pipeline
    from app.security import PERMISSIONS

    out |= set(CATEGORIES.values()) | set(PERMISSIONS.values()) | {pipeline.category_label(k) for k in pipeline.CATEGORIES}
    return {t for t in out if is_text(t)}


def keys() -> list[str]:
    web = {json.loads(m[1]) for f in (WEB / "src").rglob("*.ts*") for m in LITERAL.finditer(f.read_text(encoding="utf-8"))}
    web |= {json.loads(m) for m in re.findall(r'"(?:[^"\\]|\\.)*"', (WEB / "src/lib/format.ts").read_text(encoding="utf-8")) if "{0}" in m}
    return sorted(web | server_texts() | set(ENUMS) | set(MORE))


def read(path: Path) -> dict[str, str]:
    return json.loads(path.read_text(encoding="utf-8").split('"text":', 1)[1].rstrip().removesuffix("};"))


def problems(wanted: list[str], have: dict[str, str]) -> list[str]:
    slots = lambda s: sorted(set(re.findall(r"\{\d\}", s)))
    return [k for k in wanted if not have.get(k, "").strip() or slots(have[k]) != slots(k)]


def main() -> int:
    sys.path.insert(0, str(ROOT / "backend"))
    sys.stdout.reconfigure(encoding="utf-8")
    wanted = keys()
    if sys.argv[1:2] == ["keys"]:
        print(json.dumps(wanted, ensure_ascii=False))
        return 0
    if sys.argv[1:2] == ["build"]:
        OUT.mkdir(parents=True, exist_ok=True)
        for f in Path(sys.argv[2]).glob("??.json"):
            data = json.loads(f.read_text(encoding="utf-8"))
            text = json.dumps({k: data[k] for k in wanted if k in data}, ensure_ascii=False, indent=0)
            (OUT / f"{f.stem}.js").write_bytes(f'globalThis.__I18N = {{ "lang": "{f.stem}", "text": {text} }};\n'.encode())
    bad = 0
    for f in sorted(OUT.glob("??.js")):
        missing = problems(wanted, read(f))
        bad += len(missing)
        print(f"{f.stem}: {len(wanted) - len(missing)} of {len(wanted)} texts", *(f"\n  {k[:150]}" for k in missing[:20]))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
