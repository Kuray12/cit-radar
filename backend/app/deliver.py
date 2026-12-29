"""Send notifications and reports out of the platform, by e-mail or Telegram.

A channel that belongs to a customer only ever gets that customer's asset alerts and reports. Text from outside sources
is escaped, and errors never contain a password or a bot token.
"""

import html
import ipaddress
import re
import smtplib
import ssl
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from typing import Any

import httpx
from sqlalchemy import exists, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.config import APP_NAME, get_settings
from app.db import now
from app.ingest.base import ConnectorError
from app.models import AppSetting, Channel, ChannelLog, Customer, Notification, NotificationDelivery, Report
from app.net import FetchError, _addresses, make_client
from app.notify import notify
from app.security import decrypt

SMTP_DEFAULTS = {"host": "", "port": 587, "security": "starttls", "username": "", "password_enc": None, "from_address": "no-reply@citradar", "from_name": APP_NAME}
RANK = {"info": 0, "unrated": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LIMIT = 15  # notifications in one message; the rest is counted
WINDOW = timedelta(hours=24)  # older notifications are not sent after a long outage
MAX_FILES = 20 * 1024 * 1024
SEVERITY_ID = {"critical": "KRITIS", "high": "TINGGI", "medium": "SEDANG", "low": "RENDAH", "info": "INFO"}
COLOR = {"critical": "#c62828", "high": "#e65100", "medium": "#b8860b", "low": "#1565c0", "info": "#00838f"}
MARK = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "ℹ️"}

# Titles are stored in English. These are the Indonesian forms of every title the platform writes itself.
_TITLES = [(re.compile(p, re.S), r) for p, r in (
    (r"(\d+) threats affect (.+) of (.+)", r"\1 ancaman berdampak pada \2 milik \3"), (r"(\S+) affects (.+) of (.+)", r"\1 berdampak pada \2 milik \3"),
    (r"(.+) affects (.+) of (.+)", r"\1 berdampak pada \2 milik \3"), (r"(.+) is named in a reported attack", r"\1 disebut dalam laporan serangan"),
    (r"(\d+) alerts of (.+) passed their deadline", r"\1 alert \2 melewati tenggat"), (r"New CISA KEV entry: (.+)", r"Entri baru CISA KEV: \1"),
    (r"New critical CVE: (.+)", r"CVE kritis baru: \1"), (r"High exploitation probability: (.+)", r"Peluang eksploitasi tinggi: \1"),
    (r"(\d+) new ransomware claim\(s\)", r"\1 klaim ransomware baru"), (r"(\d+) new phishing indicators target financial brands", r"\1 indikator phishing baru menyasar merek keuangan"),
    (r"Source failing: (.+)", r"Sumber bermasalah: \1"), (r"Report failed: (.+)", r"Laporan gagal: \1"), (r"Report ready: (.+)", r"Laporan siap: \1"),
    (r"Cannot send to (.+)", r"Gagal mengirim ke \1"), (r"AI token usage at (\d+%) (.+)", r"Pemakaian token AI \1 \2"))]  # fmt: skip


class DeliveryError(ConnectorError):
    """A failed delivery with a message that is safe to show."""


def title_in(title: str, lang: str) -> str:
    if lang == "id":
        for pattern, form in _TITLES:
            if pattern.fullmatch(title):
                return pattern.sub(form, title)
    return title


def smtp_settings(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, "smtp")
    return SMTP_DEFAULTS | (row.value if row else {})


# ----------------------------------------------------------------------- e-mail
def _clean(value: str) -> str:
    return " ".join(value.split())


def send_email(cfg: dict[str, Any], recipients: list[str], subject: str, text: str, page: str, files: list[tuple[str, bytes]] = ()) -> None:
    host, port = cfg["host"], int(cfg["port"])
    if not host:
        raise DeliveryError("Set up the mail server first")
    m = EmailMessage()
    m["Subject"], m["To"] = _clean(subject)[:200], ", ".join(recipients)
    m["From"] = formataddr((_clean(cfg["from_name"]), cfg["from_address"]))
    m["Date"], m["Message-ID"] = formatdate(), make_msgid(domain=cfg["from_address"].rsplit("@", 1)[-1])
    m["Auto-Submitted"] = "auto-generated"
    m.set_content(text)
    m.add_alternative(page, subtype="html")
    for name, data in files:
        kind = "pdf" if name.endswith(".pdf") else "vnd.openxmlformats-officedocument.wordprocessingml.document" if name.endswith(".docx") else "octet-stream"
        m.add_attachment(data, maintype="application", subtype=kind, filename=name)
    try:
        for ip in _addresses(host, port):
            if ipaddress.ip_address(ip.split("%")[0]).is_link_local:
                raise DeliveryError(f"{host} is not a permitted mail server address")
        tls = ssl.create_default_context()
        with (smtplib.SMTP_SSL(host, port, timeout=30, context=tls) if cfg["security"] == "ssl" else smtplib.SMTP(host, port, timeout=30)) as s:
            if cfg["security"] == "starttls":
                s.starttls(context=tls)
            if cfg["username"]:
                s.login(cfg["username"], decrypt(cfg["password_enc"]) or "")
            refused = s.send_message(m, from_addr=cfg["from_address"], to_addrs=recipients)
    except DeliveryError:
        raise
    except FetchError as exc:
        raise DeliveryError(str(exc)) from exc
    except smtplib.SMTPAuthenticationError as exc:
        raise DeliveryError("The mail server rejected the username or password. Gmail and Microsoft 365 need an app password") from exc
    except smtplib.SMTPSenderRefused as exc:
        raise DeliveryError(f"The mail server does not accept the sender {cfg['from_address']}. Use an address of your own domain") from exc
    except smtplib.SMTPRecipientsRefused as exc:
        raise DeliveryError("The mail server refused every recipient. Check the addresses, and whether it accepts this sender") from exc
    except smtplib.SMTPNotSupportedError as exc:
        raise DeliveryError("The mail server does not support this security setting or sign-in") from exc
    except ssl.SSLError as exc:
        raise DeliveryError(f"No secure connection to {host}:{port}. Check the port and the security setting") from exc
    except smtplib.SMTPResponseException as exc:
        raise DeliveryError(f"The mail server refused the message (code {exc.smtp_code})") from exc
    except (OSError, smtplib.SMTPException) as exc:
        raise DeliveryError(f"Cannot connect to {host}:{port}") from exc
    if refused:
        raise DeliveryError(f"Sent, but refused for: {', '.join(sorted(refused))}")


def _page(heading: str, inner: str, foot: str) -> str:
    return ('<!doctype html><html><body style="margin:0;background:#eef3f8;font-family:Segoe UI,Arial,sans-serif;color:#1d2b3a">'
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px">'
            '<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#fff;border-radius:8px">'
            '<tr><td style="background:#0a3557;border-bottom:4px solid #ffc72c;border-radius:8px 8px 0 0;padding:18px 24px;color:#fff;font-size:13px;letter-spacing:1px">CLARUS CIT RADAR'
            f'<div style="font-size:20px;letter-spacing:0;margin-top:4px">{html.escape(heading)}</div></td></tr><tr><td style="padding:20px 24px;font-size:14px;line-height:1.5">{inner}</td></tr>'
            f'<tr><td style="padding:14px 24px;border-top:1px solid #dde6ee;font-size:12px;color:#5b6b7b">{html.escape(foot)}</td></tr></table></td></tr></table></body></html>')  # fmt: skip


# ----------------------------------------------------------------------- Telegram
TOKEN = re.compile(r"\d{5,20}:[\w-]{30,64}")


def telegram(token: str, method: str, data: dict[str, Any] | None = None, file: tuple[str, bytes] | None = None) -> Any:
    if not TOKEN.fullmatch(token or ""):
        raise DeliveryError("This is not a Telegram bot token. Copy it from @BotFather")
    try:
        with make_client(timeout=60) as client:
            r = client.post(f"https://api.telegram.org/bot{token}/{method}", data=data or {}, files={"document": file} if file else None)
            body = r.json()
    except FetchError as exc:
        raise DeliveryError(str(exc)) from None
    except (httpx.HTTPError, ValueError) as exc:  # their text can contain the address with the token
        raise DeliveryError(f"Cannot connect to api.telegram.org ({type(exc).__name__})") from None
    if body.get("ok"):
        return body.get("result")
    if r.status_code in (401, 404):
        raise DeliveryError("Telegram rejected the bot token")
    raise DeliveryError(f"Telegram: {_clean(str(body.get('description', 'request refused')))[:200]}")


def telegram_chats(token: str) -> list[dict[str, str]]:
    """The chats that wrote to the bot in the last day, so nobody has to look up a chat ID."""
    found = {}
    for u in telegram(token, "getUpdates", {"limit": 100}):
        for part in ("message", "channel_post", "my_chat_member", "edited_message"):
            if chat := (u.get(part) or {}).get("chat"):
                name = chat.get("title") or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x) or chat.get("username") or str(chat["id"])
                found[str(chat["id"])] = {"id": str(chat["id"]), "name": name[:120], "type": chat.get("type", "")}
    return list(found.values())


# ----------------------------------------------------------------------- sending
def send(db: Session, ch: Channel, subject: str, lines: list[dict[str, str]], foot: str, files: list[tuple[str, bytes]] = ()) -> None:
    """One message. A line has severity, title, body and an optional link."""
    lang = ch.language
    if sum(len(d) for _n, d in files) > MAX_FILES:
        raise DeliveryError("The report files are larger than 20 MB")
    if ch.kind == "telegram":
        token, chat = decrypt(ch.secret_enc) or "", ch.config["chat_id"]
        out = f"<b>{html.escape(subject)}</b>"
        for x in lines:
            part = f"\n\n{MARK.get(x['severity'], '')} <b>{html.escape(x['title'][:300])}</b>" + (f"\n{html.escape(x['body'][:500])}" if x["body"] else "") + (f"\n{html.escape(x['link'])}" if x.get("link") else "")
            if len(out) + len(part) > 3800:
                break
            out += part
        telegram(token, "sendMessage", {"chat_id": chat, "text": f"{out}\n\n<i>{html.escape(foot)}</i>", "parse_mode": "HTML", "disable_web_page_preview": "true"})
        for name, data in files:
            telegram(token, "sendDocument", {"chat_id": chat}, (name, data))
        return
    label = SEVERITY_ID if lang == "id" else {k: k.upper() for k in SEVERITY_ID}
    text, inner = [subject, ""], ""
    for x in lines:
        tag = label.get(x["severity"], "INFO")
        text += [f"[{tag}] {x['title']}", *([x["body"]] if x["body"] else []), *([x["link"]] if x.get("link") else []), ""]
        inner += (f'<div style="border-left:4px solid {COLOR.get(x["severity"], "#00838f")};padding:2px 0 2px 12px;margin:0 0 16px"><div style="font-size:11px;font-weight:600;color:{COLOR.get(x["severity"], "#00838f")}">{tag}</div>'
                  f'<div style="font-weight:600">{html.escape(x["title"])}</div>' + (f'<div style="color:#43566a">{html.escape(x["body"])}</div>' if x["body"] else "")
                  + (f'<div><a href="{html.escape(x["link"])}" style="color:#0072bc">{"Buka di CIT RADAR" if lang == "id" else "Open in CIT RADAR"}</a></div>' if x.get("link") else "") + "</div>")  # fmt: skip
    send_email(smtp_settings(db), ch.config["recipients"], subject, "\n".join([*text, foot]), _page(subject, inner, foot), files)


def _foot(lang: str) -> str:
    return "Pesan otomatis dari CIT RADAR. Jangan balas pesan ini." if lang == "id" else "Automatic message from CIT RADAR. Do not reply."


def record(db: Session, ch: Channel, what: str, items: int, error: str = "") -> None:
    db.add(ChannelLog(channel_id=ch.id, subject=what[:300], items=items, error=error[:500]))
    if error:
        ch.status, ch.last_error, ch.failures = "error", error[:500], ch.failures + 1
        ch.retry_at = now() + timedelta(minutes=min(5 * 2 ** (ch.failures - 1), 240))
    else:
        ch.status, ch.last_error, ch.failures, ch.retry_at, ch.last_sent_at = "connected", "", 0, None, now()


def test(db: Session, ch: Channel) -> None:
    text = {"severity": "info", "link": ""} | ({"title": "Channel ini sudah terhubung", "body": "Alert dan laporan akan dikirim ke sini."} if ch.language == "id"
                                               else {"title": "This channel is connected", "body": "Alerts and reports will arrive here."})  # fmt: skip
    subject = "CIT RADAR: tes notifikasi" if ch.language == "id" else "CIT RADAR: test notification"
    try:
        send(db, ch, subject, [text], _foot(ch.language))
    except DeliveryError as exc:
        record(db, ch, subject, 1, str(exc))
        db.commit()
        raise
    record(db, ch, subject, 1)
    db.commit()


# ----------------------------------------------------------------------- notifications
def pending(db: Session, ch: Channel) -> list[Notification]:
    sent = exists().where(NotificationDelivery.channel_id == ch.id, NotificationDelivery.notification_id == Notification.id)
    where = [Notification.created_at >= max(ch.since, now() - WINDOW), Notification.category.in_(ch.categories), ~sent,
             Notification.severity.in_([s for s, r in RANK.items() if r >= RANK[ch.min_severity]])]  # fmt: skip
    if ch.customer_id:
        where += [Notification.customer_id == ch.customer_id, Notification.category.in_(["asset", "domain"])]
    return list(db.scalars(select(Notification).where(*where).order_by(Notification.id)))


def _ready(db: Session) -> list[Channel]:
    return list(db.scalars(select(Channel).where(Channel.enabled, or_(Channel.retry_at.is_(None), Channel.retry_at <= now())).order_by(Channel.id)))


def waiting(db: Session) -> bool:
    return any(pending(db, ch) for ch in _ready(db))


def dispatch(db: Session) -> dict[str, int]:
    """Send what is new, one message per channel. What fails is tried again later with a growing pause."""
    out = {"sent": 0, "failed": 0}
    for ch in _ready(db):
        rows = pending(db, ch)
        if not rows:
            continue
        ident = ch.language == "id"
        top = sorted(rows, key=lambda n: (-RANK.get(n.severity, 0), -n.id))[:LIMIT]
        lines = [{"severity": n.severity, "title": title_in(n.title, ch.language), "body": n.body.replace("fixed: ", "perbaikan: ") if ident else n.body, "link": "" if ch.customer_id or not n.link else get_settings().public_url.rstrip("/") + n.link} for n in top]
        subject = f"CIT RADAR: {lines[0]['title']}" if len(rows) == 1 else f"CIT RADAR: {len(rows)} {'alert baru' if ident else 'new alerts'}"
        foot = _foot(ch.language)
        if len(rows) > LIMIT:
            foot = (f"{len(rows) - LIMIT} alert lainnya tidak ditampilkan. " if ident else f"{len(rows) - LIMIT} more alerts are not shown. ") + foot
        try:
            send(db, ch, subject, lines, foot)
        except DeliveryError as exc:
            record(db, ch, subject, len(rows), str(exc))
            # Its own category could be sent through the channel that just failed, so it is only shown in the platform.
            notify(db, "system", "high", f"Cannot send to {ch.name}", str(exc), "/integration/notifications", f"channel:{ch.id}:{now():%Y%m%d}", "integration.manage")
            out["failed"] += 1
        else:
            db.execute(insert(NotificationDelivery).values([{"channel_id": ch.id, "notification_id": n.id} for n in rows]).on_conflict_do_nothing())
            record(db, ch, subject, len(rows))
            out["sent"] += 1
        db.commit()
    return out


# ----------------------------------------------------------------------- reports
def allowed(ch: Channel, category: str, config: dict[str, Any]) -> bool:
    """A report about one customer never goes to the channel of another."""
    return category != "customer" or ch.customer_id is None or ch.customer_id == config.get("customer_id")


def deliver_report(db: Session, report_id: int, channel_id: int) -> dict[str, Any]:
    report, ch = db.get(Report, report_id), db.get(Channel, channel_id)
    if report is None or ch is None or not ch.enabled:
        return {"skipped": "the report or channel no longer exists or is off"}
    if not allowed(ch, report.category, report.config):
        raise DeliveryError("This channel belongs to another customer")
    files = [(f.filename, f.data) for f in report.files if f.format in ("pdf", "docx")]
    body = re.sub(r"\*\*|\s*\n\s*", lambda m: "" if m[0] == "**" else " ", report.summary)[:1500]
    line = {"severity": report.severity or "info", "title": report.title, "body": body, "link": "" if ch.customer_id else f"{get_settings().public_url.rstrip('/')}/reports/{report.id}"}
    subject = f"{'Laporan' if ch.language == 'id' else 'Report'}: {report.title}"
    try:
        send(db, ch, subject, [line], _foot(ch.language), files)
    except DeliveryError as exc:
        record(db, ch, subject, 1, str(exc))
        db.commit()
        raise
    record(db, ch, subject, 1)
    db.commit()
    return {"sent": subject, "files": len(files)}


def customer_name(db: Session, ch: Channel) -> str | None:
    return db.scalar(select(Customer.name).where(Customer.id == ch.customer_id)) if ch.customer_id else None
