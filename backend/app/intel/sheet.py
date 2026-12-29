"""Read an asset list from an Excel or CSV file. The file comes from outside, so its size is limited before it is opened."""

import csv
import io
import re
import zipfile
from dataclasses import dataclass
from datetime import date, datetime, time
from typing import Any

import openpyxl
from openpyxl.styles import Font, PatternFill

MAX_ROWS, MAX_UNPACKED = 1000, 40_000_000
HEADS = {
    "name": {"name", "asset", "assets", "assetname", "nama", "namaaset", "namaasset", "namaassets", "aset", "hostname", "host", "perangkat", "device", "devicename", "namaperangkat"},
    "model": {"model", "type", "tipe", "product", "produk", "software", "aplikasi", "merk", "merek", "brand", "jenis", "os"},
    "version": {"version", "versi", "ver", "firmware", "firmwareversion", "versifirmware", "build", "softwareversion", "osversion", "versios"},
}  # fmt: skip
PROBLEMS = {
    "kind": "Only Excel (.xlsx) and CSV files are accepted. Save an old .xls file as .xlsx first",
    "broken": "The file cannot be read. Open it in Excel, save it again as .xlsx and try once more",
    "large": "The file is too large. Split it into parts of at most 1,000 rows",
    "heads": "The first row must name the columns: Asset name, Model (optional) and Version",
    "empty": "The file has no rows below the column names",
}


@dataclass
class Row:
    row: int
    name: str = ""
    model: str = ""
    version: str = ""
    problem: str = ""  # name | version | date | long | repeated
    warning: str = ""  # number


def _head(value: Any) -> str:
    return re.sub(r"\([^)]*\)|[^a-z]", "", str(value or "").lower())


def _csv(data: bytes) -> list[list[Any]]:
    if b"\0" in data[:4096] and data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        raise ValueError("broken")
    for enc in ("utf-16",) if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp1252"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise ValueError("broken")
    first = next((x for x in text.splitlines() if x.strip()), "")
    if m := re.fullmatch(r"sep=(.)", first.strip()):
        text, sep = text.split(first, 1)[1].lstrip("\r\n"), m[1]
    else:
        sep = max(";,\t|", key=first.count)
    try:
        return [list(r) for _, r in zip(range(MAX_ROWS + 50), csv.reader(io.StringIO(text), delimiter=sep), strict=False)]
    except csv.Error as exc:
        raise ValueError("broken") from exc


def _xlsx(data: bytes) -> list[list[Any]]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if sum(i.file_size for i in z.infolist()) > MAX_UNPACKED:
                raise ValueError("large")
        book = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        try:
            return [list(r) for r in book.worksheets[0].iter_rows(max_row=MAX_ROWS + 50, max_col=40, values_only=True)]
        finally:
            book.close()
    except ValueError as exc:
        raise ValueError(str(exc) if str(exc) in PROBLEMS else "broken") from exc
    except Exception as exc:  # the library raises many kinds of errors for damaged files
        raise ValueError("broken") from exc


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return " ".join(str(value).replace("\0", "").split())


def read(filename: str, data: bytes) -> list[Row]:
    """The rows of a file. Raises ValueError with a key of PROBLEMS."""
    if filename.lower().endswith(".xlsx") and data[:2] == b"PK":
        table = _xlsx(data)
    elif filename.lower().endswith((".csv", ".txt")) and data[:2] != b"PK":
        table = _csv(data)
    else:
        raise ValueError("kind")
    columns: dict[str, int] = {}
    start = 0
    for i, line in enumerate(table[:10]):  # a title above the table is common
        columns = {}
        for j, cell in enumerate(line):
            for field, names in HEADS.items():
                if _head(cell) in names:
                    columns.setdefault(field, j)
        if "name" in columns and "version" in columns:
            start = i + 1
            break
    else:
        raise ValueError("heads")
    out = []
    for n, line in enumerate(table[start:], start + 1):
        cell = {k: line[j] if j < len(line) else None for k, j in columns.items()}
        r = Row(n, _text(cell.get("name")), _text(cell.get("model")), _text(cell["version"]))
        if not (r.name or r.model or r.version):
            continue
        if isinstance(cell["version"], datetime | date | time):
            r.problem = "date"  # Excel turned 10.2.7 into a date, and the original text is lost
        elif len(r.name) < 2:
            r.problem = "name"
        elif not r.version:
            r.problem = "version"
        elif isinstance(cell["version"], int | float):
            r.warning = "number"  # 7.10 typed into a number cell becomes 7.1
        r.name, r.model, r.version = r.name[:300], r.model[:300], r.version[:120]
        out.append(r)
    if len(out) > MAX_ROWS:
        raise ValueError("large")
    if not out:
        raise ValueError("empty")
    return out


def template() -> bytes:
    book = openpyxl.Workbook()
    page = book.active
    page.title = "Assets"
    page.append(["Asset name", "Model (optional)", "Version"])
    for r in (("Firewall HQ", "FortiGate 100F", "7.2.5"), ("Web Portal", "Apache Tomcat", "9.0.80"), ("Domain Controller", "Windows Server 2022", "10.0.20348.2113")):
        page.append(r)
    for cell in page[1]:
        cell.font, cell.fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="0B3558")
    for col, width in (("A", 32), ("B", 32), ("C", 24)):
        page.column_dimensions[col].width = width
        for i in range(1, 501):
            page[f"{col}{i}"].number_format = "@"  # text, so that Excel keeps a version as it is typed
    page.freeze_panes = "A2"
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()
