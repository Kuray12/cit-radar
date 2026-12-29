#!/usr/bin/env python3
"""Turn MITRE's CWE list into the compact file the application uses. Run it to update the catalog:

curl -o cwec.zip https://cwe.mitre.org/data/xml/cwec_latest.xml.zip && python3 scripts/build_cwe.py cwec.zip
"""

import json
import re
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

OUT = Path(__file__).resolve().parent.parent / "backend/app/data/cwe.json"


def text(node, limit: int) -> str:
    value = re.sub(r"\s+", " ", " ".join(node.itertext())).strip() if node is not None else ""
    value = re.sub(r"\s*\[REF-\d+\]", "", value)
    if len(value) <= limit:
        return value
    cut = value[:limit]
    end = max(cut.rfind(". "), cut.rfind("; "))
    return cut[: end + 1] if end > limit // 3 else cut.rsplit(" ", 1)[0] + "…"


def main() -> None:
    with zipfile.ZipFile(sys.argv[1]) as z:
        root = ET.fromstring(z.read(next(n for n in z.namelist() if n.endswith(".xml"))))
    ns = {"c": root.tag[1:].split("}")[0]}
    items = {}
    for w in root.findall(".//c:Weakness", ns):
        if w.get("Status") == "Deprecated":
            continue
        impacts = []
        for c in w.findall("c:Common_Consequences/c:Consequence", ns):
            scope = ", ".join(s.text for s in c.findall("c:Scope", ns) if s.text)
            impact = ", ".join(s.text for s in c.findall("c:Impact", ns) if s.text)
            impacts.append([scope, impact, text(c.find("c:Note", ns), 260)])
        fixes = [[m.findtext("c:Phase", "", ns), text(m.find("c:Description", ns), 360)]
                 for m in w.findall("c:Potential_Mitigations/c:Mitigation", ns)]  # fmt: skip
        items[f"CWE-{w.get('ID')}"] = {"name": w.get("Name"), "description": text(w.find("c:Description", ns), 700),
                                       "impacts": impacts[:4], "mitigations": [f for f in fixes if f[1]][:4]}  # fmt: skip
    data = {"version": root.get("Version"), "date": root.get("Date"), "source": "https://cwe.mitre.org/",
            "notice": "Copyright The MITRE Corporation. CWE is a trademark of The MITRE Corporation. Used under the CWE Terms of Use: "
                      "https://cwe.mitre.org/about/termsofuse.html", "items": items}  # fmt: skip
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(items)} weaknesses, CWE {data['version']}, {OUT.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
