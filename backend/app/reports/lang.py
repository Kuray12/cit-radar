"""Indonesian wording for reports. English is the source language; text without an entry stays as it is.

Names, titles, product names, MITRE ATT&CK technique names and quotations are never translated here.
"""

import gettext
import re
from datetime import datetime, tzinfo
from functools import cache
from typing import Any

import pycountry

from app.ingest.base import country_name, parse_dt

MONTHS = ["", "Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]

WORDS = {
    # ratings and states
    "critical": "kritis", "high": "tinggi", "medium": "sedang", "low": "rendah", "info": "info", "unrated": "belum dinilai", "unknown": "tidak diketahui",
    "validated": "tervalidasi", "single source": "satu sumber", "unverified": "belum terverifikasi", "unconfirmed claim": "klaim belum terkonfirmasi",
    "reported claim": "klaim yang diberitakan", "pending": "menunggu", "verified": "terverifikasi", "reported": "dilaporkan", "unconfirmed": "belum terkonfirmasi",
    "confirmed": "terkonfirmasi", "active": "aktif", "inactive": "tidak aktif", "malicious": "berbahaya", "suspicious": "mencurigakan", "clean": "bersih",
    "found": "ditemukan", "not found": "tidak ditemukan", "error": "gagal", "skipped": "tidak ditanya", "passed": "lolos", "failed": "gagal", "yes": "ya",
    # record types
    "vulnerability": "kerentanan", "advisory": "advisory", "actor": "threat actor", "ransomware group": "grup ransomware", "malware": "malware/tool",
    "campaign": "campaign", "ioc": "indikator", "victim": "klaim korban", "phishing": "phishing", "incident": "insiden", "news": "berita",
    "data breach": "kebocoran data", "cyberattack": "serangan siber", "exploitation": "eksploitasi", "botnet": "botnet", "ddos": "DDoS", "defacement": "defacement",
    "tool": "tool", "intrusion set": "kelompok intrusi", "name": "nama", "cve": "CVE",
    # relationships
    "uses": "memakai", "exploits": "mengeksploitasi", "indicates": "menandai", "claimed by": "diklaim oleh", "describes": "menjelaskan", "same as": "sama dengan",
    "attributed to": "diatribusikan ke", "related to": "terkait dengan", "mentions": "menyebut", "targets": "menargetkan",
    # evidence bases
    "both records carry the same cve identifier": "Kedua catatan memuat nomor CVE yang sama",
    "relationship published in the mitre att&ck stix data": "Relasi diterbitkan dalam data STIX MITRE ATT&CK",
    "the source itself attributes the indicator to this malware family": "Sumbernya sendiri mengaitkan indikator dengan keluarga malware ini",
    "both objects are recorded in the same misp event": "Kedua objek tercatat dalam satu event MISP",
    "relationship object published by the stix/taxii source": "Relasi diterbitkan oleh sumber STIX/TAXII",
    "claim published on the group's leak site; an allegation, not a verified fact": "Klaim di leak site grup; tuduhan, bukan fakta terverifikasi",
    "the article names the cve identifier": "Artikel menyebut nomor CVE-nya",
    "the article names the entity by a distinctive name or alias": "Artikel menyebut nama atau alias khas entitasnya",
    "the same victim domain was reported independently within 45 days": "Domain korban yang sama dilaporkan terpisah dalam 45 hari",
    "both indicators use the same host": "Kedua indikator memakai host yang sama",
    "both catalogs use the same name or alias for the entity": "Kedua katalog memakai nama atau alias yang sama",
    "the source lists the tool as used by the group": "Sumber mencantumkan tool ini sebagai milik grup",
    "the source lists the indicator for this ransomware group": "Sumber mencantumkan indikator ini untuk grup ransomware tersebut",
    "the source lists the cve as exploited by the group": "Sumber mencantumkan CVE ini sebagai celah yang dieksploitasi grup",
    "cisa kev flags the cve as used in ransomware campaigns": "CISA KEV menandai CVE ini dipakai dalam serangan ransomware",
    # timeline
    "published": "Dipublikasikan", "advisory published": "Advisory terbit", "article published": "Artikel terbit", "leak-site claim": "Klaim leak site",
    "campaign first seen": "Campaign pertama terlihat", "indicator first seen": "Indikator pertama terlihat", "phishing first seen": "Phishing pertama terlihat",
    "added to cisa kev": "Masuk CISA KEV", "cisa kev due date": "Tenggat CISA KEV",
    # checks
    "references": "referensi", "correlation": "korelasi", "timestamps": "tanggal", "citations": "kutipan", "evidence": "bukti", "calculations": "perhitungan",
    "every linked finding has a relationship with a recorded evidence basis": "Setiap temuan terkait punya relasi dengan dasar bukti tercatat",
    "no finding is dated in the future": "Tidak ada temuan bertanggal di masa depan", "statistics match a recount": "Statistik cocok dengan hitung ulang",
    # score components
    "claims": "klaim", "campaigns": "campaign", "indicators": "indikator", "recency": "kebaruan", "techniques": "teknik",
    # connector answers
    "no record": "Tidak ada catatan", "no score": "Belum ada skor", "no advisory": "Tidak ada advisory", "not listed as exploited": "Tidak tercatat dieksploitasi",
    "not listed": "Tidak terdaftar", "no sample": "Tidak ada sampel", "no pulse": "Tidak ada pulse", "no event": "Tidak ada event", "no claim": "Tidak ada klaim",
    "record without a cvss score": "Ada catatan, tetapi belum ada skor CVSS", "record without packages": "Ada catatan, tanpa daftar paket",
    "no attack reports": "Tidak ada laporan serangan", "the source is turned off": "Sumber dimatikan", "an api key is required": "Butuh API key",
    "the source answered in an unexpected format": "Format jawaban sumber tidak dikenali",
    "the answer arrived, but another synchronization was writing the same records": "Jawaban diterima, tetapi sinkronisasi lain sedang menulis catatan yang sama",
    # AI
    "no findings": "tidak ada temuan", "no ai model is configured": "belum ada model AI yang dipasang", "public exploit": "exploit publik",
    # sectors
    "government": "Pemerintahan", "government & defense": "Pemerintahan & Pertahanan", "government agencies and services": "Lembaga pemerintah", "government institutions": "Lembaga pemerintah",
    "military": "Militer", "private sector": "Sektor swasta", "defense": "Pertahanan", "defense contractor": "Kontraktor pertahanan", "defense industrial base": "Industri pertahanan",
    "aerospace": "Kedirgantaraan", "aviation": "Penerbangan", "automotive": "Otomotif", "business": "Bisnis", "construction": "Konstruksi", "education": "Pendidikan", "universities": "Universitas",
    "energy": "Energi", "energy company": "Perusahaan energi", "energy & utilities": "Energi & Utilitas", "finance": "Keuangan", "financial": "Keuangan", "financial services": "Jasa Keuangan",
    "food and agriculture": "Pangan dan pertanian", "agriculture and food production": "Pertanian & Pangan", "gaming": "Gim", "health": "Kesehatan", "healthcare": "Kesehatan", "medical": "Medis",
    "high-tech": "Teknologi tinggi", "technology": "Teknologi", "information technology": "Teknologi informasi", "hospitality": "Perhotelan", "individuals": "Perorangan", "journalists": "Jurnalis",
    "legal": "Hukum", "logistics": "Logistik", "manufacturing": "Manufaktur", "critical manufacturing": "Manufaktur kritis", "media": "Media", "media and entertainment": "Media dan hiburan", "ngos": "LSM",
    "petroleum": "Perminyakan", "pharmaceuticals": "Farmasi", "retail": "Ritel", "retail & e-commerce": "Ritel & E-Commerce", "services": "Jasa", "professional services": "Jasa Profesional",
    "telecommunications": "Telekomunikasi", "telecomms": "Telekomunikasi", "telecoms": "Telekomunikasi", "transportation": "Transportasi", "transportation systems": "Sistem transportasi",
    "travel": "Perjalanan", "civil society": "Masyarakat sipil", "cryptocurrency": "Mata uang kripto", "scientific research": "Riset ilmiah", "religious organizations": "Organisasi keagamaan",
    "religious organization": "Organisasi keagamaan", "intergovernmental": "Antarpemerintah", "dissident": "Oposisi/aktivis", "rail": "Perkeretaapian", "other": "Lainnya",
}  # fmt: skip

PATTERNS = [(re.compile(p, re.I), r) for p, r in (
    (r"([\d.]+%) probability of exploitation in 30 days \((.+)\)$", r"Peluang dieksploitasi dalam 30 hari \1 (\2)"),
    (r"CVSS ([\d.]+), (critical|high|medium|low|info)$", lambda m: f"CVSS {m[1]}, {WORDS[m[2].lower()]}"),
    (r"Status (.+)$", r"Status \1"),
    (r"Affected packages: ", "Paket terdampak: "),
    (r"Listed as exploited since (\S+), (\d+) reports$", r"Tercatat dieksploitasi sejak \1, \2 laporan"),
    (r"([\d,]+) attack reports", r"\1 laporan serangan"), (r"No attack reports", "Tidak ada laporan serangan"), (r"\bin feeds ", "ada di feed "),
    (r"Abuse confidence (\d+%), ([\d,]+) reports in 90 days$", r"Skor penyalahgunaan \1, \2 laporan dalam 90 hari"),
    (r"(\d+) of (\d+) engines flag it", r"\1 dari \2 mesin antivirus menandainya"), (r"Malicious, confidence", "Berbahaya, confidence"),
    (r"(\d+) malware URLs", r"\1 URL malware"), (r"Unnamed sample", "Sampel tanpa nama"), (r"^(.+) sample, (.+)$", r"Sampel \1, \2"),
    (r"(\d+) pulses, newest: ", r"\1 pulse, terbaru: "), (r"(\d+) events, first: ", r"\1 event, pertama: "),
    (r"([\d,]+) leak-site claims, newest ", r"\1 klaim leak site, terbaru "), (r"([\d,]+) leak-site claims$", r"\1 klaim leak site"),
    (r"^(.+) did not return JSON$", r"\1 tidak mengembalikan JSON"), (r"timed out after (\d+)s", r"tidak menjawab dalam \1 detik"), (r"returned HTTP (\d+)", r"menjawab HTTP \1"),
    (r"^Cannot resolve (\S+)$", r"Nama \1 tidak dapat ditemukan (DNS)"),
    (r"^(\d+) of (\d+) findings have a source URL$", r"\1 dari \2 temuan punya URL sumber"),
    (r"^No evidence basis: ", "Tanpa dasar bukti: "), (r"^Recount differs for ", "Hitung ulang berbeda untuk "), (r"^Future dates: ", "Tanggal di masa depan: "),
    (r"^(\d+) cited findings exist in the report$", r"\1 temuan yang dikutip ada di laporan"),
    (r"^(\d+) of (\d+) findings could not be verified$", r"\1 dari \2 temuan tidak dapat diverifikasi"),
    (r"the model's text was discarded because it cited no evidence", "teks model dibuang karena tidak mengutip bukti"),
    (r"the model's text was discarded because it named identifiers that are not in the evidence", "teks model dibuang karena menyebut identifier yang tidak ada di bukti"),
    (r"the model's text was discarded because it was not written in the report language", "teks model dibuang karena tidak ditulis dalam bahasa laporan"),
)]  # fmt: skip


def tr(value: Any, lang: str, cap: bool = False) -> str:
    """Translate a fixed term or a known message. Unknown text is returned unchanged."""
    text = str(value if value is not None else "")
    if lang == "id" and text:
        hit = WORDS.get(text.lower().replace("_", " ")) or WORDS.get(text.lower().replace("_", " ").replace("-", " "))
        if hit:
            text = hit[0].upper() + hit[1:] if text[0].isupper() else hit
        else:
            for pattern, repl in PATTERNS:
                text = pattern.sub(repl, text)
            text = re.sub(r"(?<=\d )(May|Aug|Oct|Dec)(?= \d{4})", lambda m: {"May": "Mei", "Aug": "Agu", "Oct": "Okt", "Dec": "Des"}[m[1]], text)
    else:
        text = text.replace("_", " ") if re.fullmatch(r"[a-z_]+", text) else text
    return text[:1].upper() + text[1:] if cap else text


_SHORT = {"RU": "Rusia", "TW": "Taiwan", "CN": "Tiongkok", "GB": "Inggris Raya", "IR": "Iran", "KP": "Korea Utara", "SY": "Suriah", "LA": "Laos", "MD": "Moldova",
          "VE": "Venezuela", "BO": "Bolivia", "TZ": "Tanzania", "PS": "Palestina", "FM": "Mikronesia", "HK": "Hong Kong", "MO": "Makau"}  # fmt: skip


@cache
def _countries():
    return gettext.translation("iso3166-1", pycountry.LOCALES_DIR, languages=["id"], fallback=True)


def country(code: str | None, lang: str) -> str:
    if lang == "id" and code in _SHORT:
        return _SHORT[code]
    if lang == "id" and (c := pycountry.countries.get(alpha_2=code or "")):
        for name in (getattr(c, "common_name", ""), c.name):
            if name and (hit := _countries().gettext(name)) != name:
                return hit
    return country_name(code)


def country_by_name(name: str, lang: str) -> str:
    """Some statistics carry English names instead of codes."""
    if lang != "id":
        return name
    return next((country(c.alpha_2, lang) for c in pycountry.countries if country_name(c.alpha_2) == name), name)


def day(value: Any, lang: str, zone: tzinfo | None = None) -> str:
    d: datetime | None = parse_dt(value)
    if not d:
        return "—"
    if zone:
        d = d.astimezone(zone)
    month = MONTHS[d.month] if lang == "id" else d.strftime("%b")
    return f"{d.day:02d} {month} {d.year}"


def num(value: float, lang: str) -> str:
    text = f"{value:,}"
    return text.translate(str.maketrans(",.", ".,")) if lang == "id" else text


def joined(values, lang: str, limit: int = 0) -> str:
    items = list(dict.fromkeys(str(v) for v in values if v))
    more = len(items) - limit if limit else 0
    if more > 0:
        return ", ".join(items[:limit]) + (f" dan {more} lainnya" if lang == "id" else f" and {more} more")
    word = (", dan " if len(items) > 2 else " dan ") if lang == "id" else " and "
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + word + items[-1] if items else ""


CATEGORY_ID = {
    "daily": "Laporan Intelijen Ancaman Harian", "weekly": "Laporan Intelijen Ancaman Mingguan", "monthly": "Laporan Intelijen Ancaman Bulanan",
    "critical_vulnerability": "Laporan Kerentanan Kritis", "kev": "Laporan Pemantauan CISA KEV", "ransomware": "Laporan Ancaman Ransomware", "phishing": "Laporan Intelijen Phishing",
    "cyber_attack": "Laporan Situasi Serangan Siber", "threat_actor": "Laporan Intelijen Threat Actor", "ioc": "Laporan Investigasi IOC", "threat_landscape": "Laporan Lanskap Ancaman",
    "executive": "Laporan Ancaman Siber untuk Eksekutif", "custom": "Laporan Intelijen Kustom", "investigation": "Laporan Investigasi Ancaman", "customer": "Laporan Paparan Ancaman Customer",
}  # fmt: skip

# What each ATT&CK tactic achieves, and the defence that answers it: English, Indonesian, defence English, defence Indonesian.
TACTICS = {
    "reconnaissance": ("gathers information about the target", "mengumpulkan informasi tentang target", "Review what your organization exposes publicly, including staff data and forgotten systems.", "Tinjau apa saja yang terekspos ke publik, termasuk data karyawan dan sistem yang terlupakan."),
    "resource development": ("prepares infrastructure, accounts and tools", "menyiapkan infrastruktur, akun, dan tool", "Watch for look-alike domains and certificates of your organization.", "Pantau domain dan sertifikat yang menyerupai organisasi Anda."),
    "initial access": ("gets the first foothold", "mendapatkan akses pertama", "Require MFA for remote access and mail, patch internet-facing systems, and open mail attachments in a sandbox.", "Wajibkan MFA untuk akses jarak jauh dan email, tambal sistem yang menghadap internet, dan periksa lampiran email di sandbox."),
    "execution": ("runs code on the system", "menjalankan kode di sistem", "Log PowerShell script blocks and command lines, block Office macros from the internet, and allow only approved scripts.", "Aktifkan log script block PowerShell dan command line, blokir makro Office dari internet, dan izinkan hanya skrip yang disetujui."),
    "persistence": ("keeps access after a restart or password change", "mempertahankan akses setelah restart atau ganti kata sandi", "Alert on new services, scheduled tasks, startup entries and accounts.", "Buat peringatan untuk service, scheduled task, entri startup, dan akun baru."),
    "privilege escalation": ("gains higher rights", "menaikkan hak akses", "Remove unneeded administrator rights and patch operating systems.", "Cabut hak administrator yang tidak perlu dan tambal sistem operasi."),
    "stealth": ("hides its activity", "menyembunyikan aktivitasnya", "Send logs to a separate system, and detect DLL side-loading and obfuscated scripts by behaviour.", "Kirim log ke sistem terpisah, dan deteksi DLL side-loading serta skrip tersamar lewat perilakunya."),
    "defense evasion": ("avoids detection", "menghindari deteksi", "Send logs to a separate system, and detect DLL side-loading and obfuscated scripts by behaviour.", "Kirim log ke sistem terpisah, dan deteksi DLL side-loading serta skrip tersamar lewat perilakunya."),
    "defense impairment": ("disables security tools", "melumpuhkan alat keamanan", "Turn on tamper protection and alert when security tools or logging stop.", "Aktifkan tamper protection dan beri peringatan saat alat keamanan atau pencatatan log berhenti."),
    "credential access": ("steals passwords and tokens", "mencuri kata sandi dan token", "Protect LSASS and domain controllers, and rotate privileged credentials.", "Lindungi LSASS dan domain controller, dan ganti kredensial istimewa secara berkala."),
    "discovery": ("maps the network, systems and accounts", "memetakan jaringan, sistem, dan akun", "Alert on scans and mass directory queries that come from workstations.", "Buat peringatan untuk pemindaian dan kueri direktori massal dari workstation."),
    "lateral movement": ("moves to other systems", "berpindah ke sistem lain", "Segment the network and allow RDP, SMB and remote administration only from jump hosts.", "Segmentasi jaringan dan izinkan RDP, SMB, serta administrasi jarak jauh hanya dari jump host."),
    "collection": ("gathers files, mail and screen content", "mengumpulkan berkas, email, dan isi layar", "Alert on large archives and unusual access to file shares and mailboxes.", "Buat peringatan untuk arsip besar dan akses tidak wajar ke file share serta mailbox."),
    "command and control": ("controls infected systems remotely", "mengendalikan sistem yang terinfeksi dari jauh", "Filter outgoing traffic, inspect DNS, and block unapproved remote access tools.", "Saring trafik keluar, periksa DNS, dan blokir tool akses jarak jauh yang tidak disetujui."),
    "exfiltration": ("sends data out", "mengirim data keluar", "Limit uploads to unapproved cloud services and alert on large outgoing transfers.", "Batasi unggahan ke layanan cloud yang tidak disetujui dan beri peringatan untuk transfer keluar yang besar."),
    "impact": ("encrypts, deletes or disrupts", "mengenkripsi, menghapus, atau mengganggu", "Keep offline or immutable backups and test the recovery.", "Simpan backup offline atau immutable dan uji pemulihannya."),
}  # fmt: skip

# What a technique does, by parent ID: English, Indonesian. Written for CIT RADAR; the names come from MITRE ATT&CK.
TECHNIQUES = {
    "T1059": ("Runs commands through a shell or script interpreter", "Menjalankan perintah lewat shell atau interpreter skrip"), "T1027": ("Hides code by encoding, packing or encrypting it", "Menyamarkan kode dengan encoding, packing, atau enkripsi"),
    "T1566": ("Sends deceptive mail with a malicious attachment or link", "Mengirim email tipuan berisi lampiran atau tautan berbahaya"), "T1204": ("Makes the victim open a file or link", "Membuat korban membuka berkas atau tautan"),
    "T1036": ("Makes files or processes look legitimate", "Membuat berkas atau proses tampak sah"), "T1588": ("Buys or downloads tools, malware or certificates", "Membeli atau mengunduh tool, malware, atau sertifikat"),
    "T1583": ("Registers or rents domains and servers", "Mendaftarkan atau menyewa domain dan server"), "T1003": ("Dumps passwords and hashes from memory or system files", "Mengambil kata sandi dan hash dari memori atau berkas sistem"),
    "T1078": ("Signs in with stolen or default accounts", "Masuk memakai akun curian atau akun bawaan"), "T1021": ("Signs in to other systems over RDP, SMB or SSH", "Masuk ke sistem lain lewat RDP, SMB, atau SSH"),
    "T1105": ("Downloads further tools to the victim", "Mengunduh tool tambahan ke sistem korban"), "T1071": ("Hides control traffic in ordinary web, mail or DNS traffic", "Menyembunyikan trafik kendali di trafik web, email, atau DNS biasa"),
    "T1070": ("Deletes logs, files and other traces", "Menghapus log, berkas, dan jejak lain"), "T1218": ("Runs code through trusted Windows programs", "Menjalankan kode lewat program bawaan Windows yang tepercaya"),
    "T1547": ("Starts automatically at boot or sign-in", "Berjalan otomatis saat boot atau login"), "T1560": ("Compresses or encrypts data before stealing it", "Memampatkan atau mengenkripsi data sebelum dicuri"),
    "T1053": ("Runs code on a schedule", "Menjalankan kode lewat tugas terjadwal"), "T1082": ("Reads the system version and hardware", "Membaca versi sistem dan perangkat keras"), "T1087": ("Lists user accounts", "Mendaftar akun pengguna"),
    "T1016": ("Reads network settings", "Membaca pengaturan jaringan"), "T1685": ("Stops or alters security tools", "Mematikan atau mengubah alat keamanan"), "T1562": ("Stops or alters security tools", "Mematikan atau mengubah alat keamanan"),
    "T1555": ("Takes passwords from browsers and password stores", "Mengambil kata sandi dari browser dan penyimpan kata sandi"), "T1090": ("Relays traffic through intermediate systems", "Meneruskan trafik lewat sistem perantara"),
    "T1083": ("Searches files and folders", "Mencari berkas dan folder"), "T1585": ("Creates fake accounts", "Membuat akun palsu"), "T1608": ("Places malware or pages on prepared servers", "Menaruh malware atau halaman di server yang disiapkan"),
    "T1190": ("Exploits a flaw in an internet-facing system", "Mengeksploitasi celah pada sistem yang menghadap internet"), "T1005": ("Takes files from the infected system", "Mengambil berkas dari sistem yang terinfeksi"),
    "T1074": ("Collects data in one place before sending it out", "Mengumpulkan data di satu tempat sebelum dikirim keluar"), "T1564": ("Hides files, windows or accounts", "Menyembunyikan berkas, jendela, atau akun"),
    "T1574": ("Makes a legitimate program load malicious code, such as DLL side-loading", "Membuat program sah memuat kode berbahaya, misalnya DLL side-loading"), "T1047": ("Runs commands through Windows Management Instrumentation", "Menjalankan perintah lewat WMI"),
    "T1057": ("Lists running processes", "Mendaftar proses yang berjalan"), "T1587": ("Develops its own malware or tools", "Mengembangkan malware atau tool sendiri"), "T1018": ("Looks for other systems on the network", "Mencari sistem lain di jaringan"),
    "T1203": ("Exploits a flaw in a user program, such as Office or a browser", "Mengeksploitasi celah pada aplikasi pengguna, misalnya Office atau browser"), "T1518": ("Checks installed software, including security tools", "Memeriksa perangkat lunak yang terpasang, termasuk alat keamanan"),
    "T1033": ("Finds out who is signed in", "Mencari tahu siapa yang sedang login"), "T1102": ("Uses public web services for control", "Memakai layanan web publik sebagai kendali"), "T1110": ("Guesses passwords", "Menebak kata sandi"),
    "T1140": ("Decodes hidden code on the victim", "Membuka kode tersamar di sistem korban"), "T1552": ("Looks for passwords stored in files or settings", "Mencari kata sandi yang tersimpan di berkas atau pengaturan"),
    "T1055": ("Injects code into another process", "Menyuntikkan kode ke proses lain"), "T1056": ("Records keystrokes or input", "Merekam ketikan atau masukan"), "T1553": ("Bypasses signature and trust checks", "Mengakali pemeriksaan tanda tangan dan kepercayaan"),
    "T1584": ("Takes over servers or domains of others", "Mengambil alih server atau domain pihak lain"), "T1543": ("Creates or changes a system service", "Membuat atau mengubah service sistem"), "T1589": ("Collects names, addresses and credentials of victims", "Mengumpulkan nama, alamat, dan kredensial korban"),
    "T1046": ("Scans for open services", "Memindai layanan yang terbuka"), "T1505": ("Installs a component on a server, such as a web shell", "Memasang komponen di server, misalnya web shell"), "T1049": ("Lists network connections", "Mendaftar koneksi jaringan"),
    "T1114": ("Reads mailboxes", "Membaca kotak surat"), "T1189": ("Infects visitors of a website", "Menginfeksi pengunjung situs web"), "T1567": ("Sends data to a web or cloud service", "Mengirim data ke layanan web atau cloud"),
    "T1598": ("Asks victims for information or credentials", "Memancing informasi atau kredensial dari korban"), "T1573": ("Encrypts the control traffic", "Mengenkripsi trafik kendali"), "T1112": ("Changes the Windows registry", "Mengubah registry Windows"),
    "T1133": ("Enters through VPN or another remote service", "Masuk lewat VPN atau layanan jarak jauh lain"), "T1041": ("Sends data out over the control channel", "Mengirim data keluar lewat jalur kendali"), "T1069": ("Lists groups and their rights", "Mendaftar grup dan haknya"),
    "T1219": ("Uses remote access software", "Memakai perangkat lunak akses jarak jauh"), "T1213": ("Takes data from wikis, databases and similar stores", "Mengambil data dari wiki, basis data, dan sejenisnya"), "T1136": ("Creates an account", "Membuat akun baru"),
    "T1098": ("Changes accounts to keep access", "Mengubah akun untuk mempertahankan akses"), "T1546": ("Starts when a certain event happens", "Berjalan saat peristiwa tertentu terjadi"), "T1068": ("Exploits a flaw to gain higher rights", "Mengeksploitasi celah untuk menaikkan hak akses"),
    "T1106": ("Calls operating system functions directly", "Memanggil fungsi sistem operasi secara langsung"), "T1119": ("Collects data automatically", "Mengumpulkan data secara otomatis"), "T1686": ("Changes or disables the firewall", "Mengubah atau mematikan firewall"),
    "T1550": ("Signs in with stolen hashes, tickets or tokens", "Masuk memakai hash, tiket, atau token curian"), "T1486": ("Encrypts data", "Mengenkripsi data"), "T1012": ("Reads the Windows registry", "Membaca registry Windows"),
    "T1595": ("Scans systems of the target", "Memindai sistem milik target"), "T1586": ("Takes over existing accounts", "Mengambil alih akun yang sudah ada"), "T1113": ("Takes screenshots", "Mengambil tangkapan layar"), "T1571": ("Uses unusual ports", "Memakai port yang tidak lazim"),
    "T1570": ("Copies tools between internal systems", "Menyalin tool antar sistem internal"), "T1657": ("Steals or extorts money", "Mencuri atau memeras uang"), "T1048": ("Sends data out over another protocol", "Mengirim data keluar lewat protokol lain"),
    "T1569": ("Runs code through a system service", "Menjalankan kode lewat service sistem"), "T1572": ("Tunnels traffic inside another protocol", "Membungkus trafik di dalam protokol lain"), "T1007": ("Lists system services", "Mendaftar service sistem"),
    "T1591": ("Collects information about the organization", "Mengumpulkan informasi tentang organisasi"), "T1135": ("Looks for network shares", "Mencari folder bersama di jaringan"), "T1124": ("Reads the system time", "Membaca waktu sistem"), "T1132": ("Encodes the control traffic", "Meng-encode trafik kendali"),
    "T1195": ("Enters through a supplier or a software update", "Masuk lewat pemasok atau pembaruan perangkat lunak"), "T1548": ("Bypasses controls that limit rights", "Mengakali kontrol pembatas hak akses"), "T1559": ("Runs code through DDE or COM", "Menjalankan kode lewat DDE atau COM"),
    "T1593": ("Searches websites and social media", "Menelusuri situs web dan media sosial"), "T1568": ("Changes control addresses automatically", "Mengganti alamat kendali secara otomatis"), "T1199": ("Abuses the access of a partner", "Menyalahgunakan akses milik mitra"),
    "T1095": ("Uses a protocol below the application layer", "Memakai protokol di bawah lapisan aplikasi"), "T1210": ("Exploits a flaw in an internal service", "Mengeksploitasi celah pada layanan internal"), "T1497": ("Detects sandboxes and virtual machines", "Mendeteksi sandbox dan mesin virtual"),
    "T1590": ("Collects information about the network", "Mengumpulkan informasi tentang jaringan"), "T1072": ("Abuses software deployment tools", "Menyalahgunakan tool distribusi perangkat lunak"), "T1556": ("Alters the sign-in process", "Mengubah proses autentikasi"),
    "T1482": ("Maps trust between domains", "Memetakan kepercayaan antar domain"), "T1037": ("Runs scripts at sign-in", "Menjalankan skrip saat login"), "T1134": ("Abuses access tokens", "Menyalahgunakan access token"), "T1120": ("Lists connected devices", "Mendaftar perangkat yang terhubung"),
    "T1039": ("Takes files from network shares", "Mengambil berkas dari folder bersama"), "T1561": ("Wipes disks", "Menghapus isi disk"), "T1480": ("Runs only on the intended target", "Hanya berjalan di target yang dituju"), "T1040": ("Listens to network traffic", "Menyadap trafik jaringan"),
    "T1221": ("Loads malicious content through a document template", "Memuat konten berbahaya lewat templat dokumen"), "T1020": ("Sends collected data out automatically", "Mengirim data yang terkumpul keluar secara otomatis"), "T1489": ("Stops services", "Menghentikan service"),
    "T1490": ("Deletes backups and recovery options", "Menghapus backup dan opsi pemulihan"), "T1485": ("Destroys data", "Menghancurkan data"), "T1498": ("Floods a network", "Membanjiri jaringan"), "T1129": ("Loads shared modules", "Memuat modul bersama"),
    "T1010": ("Lists open windows", "Mendaftar jendela yang terbuka"), "T1025": ("Takes files from removable media", "Mengambil berkas dari media lepas-pasang"), "T1091": ("Spreads over USB media", "Menyebar lewat media USB"),
    "T1123": ("Records audio", "Merekam suara"), "T1125": ("Records video", "Merekam video"), "T1115": ("Reads the clipboard", "Membaca clipboard"), "T1614": ("Checks the location or language of the system", "Memeriksa lokasi atau bahasa sistem"),
    "T1201": ("Reads the password policy", "Membaca kebijakan kata sandi"), "T1029": ("Sends data out at set times", "Mengirim data keluar pada waktu tertentu"), "T1030": ("Splits data into small transfers", "Memecah data menjadi kiriman kecil"),
    "T1001": ("Disguises the control traffic", "Menyamarkan trafik kendali"), "T1104": ("Uses control servers in several stages", "Memakai server kendali bertahap"), "T1008": ("Has backup control channels", "Punya jalur kendali cadangan"),
    "T1539": ("Steals browser session cookies", "Mencuri cookie sesi browser"), "T1557": ("Intercepts traffic between two parties", "Menyadap komunikasi dua pihak"), "T1558": ("Steals or forges Kerberos tickets", "Mencuri atau memalsukan tiket Kerberos"),
    "T1530": ("Takes data from cloud storage", "Mengambil data dari penyimpanan cloud"), "T1528": ("Steals application tokens", "Mencuri token aplikasi"), "T1187": ("Forces a system to send its credentials", "Memaksa sistem mengirim kredensialnya"),
    "T1534": ("Phishes colleagues from an internal account", "Mengirim phishing dari akun internal"), "T1491": ("Changes visible pages", "Mengubah tampilan halaman"), "T1529": ("Shuts down or restarts systems", "Mematikan atau me-restart sistem"),
}  # fmt: skip

# Weaknesses in one sentence: English comes from MITRE's list, Indonesian is written here.
CWE_ID = {
    "CWE-79": "Masukan pengguna ditampilkan di halaman web tanpa disaring, sehingga skrip penyerang berjalan di browser korban", "CWE-89": "Masukan pengguna ikut menjadi perintah basis data, sehingga penyerang bisa membaca atau mengubah isinya",
    "CWE-78": "Masukan pengguna ikut menjadi perintah sistem operasi, sehingga penyerang bisa menjalankan perintah di server", "CWE-77": "Masukan pengguna ikut menjadi perintah, sehingga penyerang bisa menjalankan perintahnya sendiri",
    "CWE-94": "Masukan pengguna dijalankan sebagai kode program", "CWE-95": "Masukan pengguna dijalankan sebagai kode program", "CWE-74": "Masukan pengguna mengubah arti perintah yang diteruskan ke komponen lain", "CWE-80": "Tag HTML dari pengguna tidak disaring, sehingga skrip penyerang bisa berjalan di browser korban",
    "CWE-88": "Masukan pengguna bisa menambah argumen pada perintah", "CWE-22": "Nama berkas dari pengguna tidak dibatasi, sehingga berkas di luar folder yang diizinkan bisa dibaca atau ditulis", "CWE-73": "Penyerang bisa menentukan nama atau lokasi berkas yang dipakai aplikasi",
    "CWE-20": "Masukan tidak diperiksa dengan benar sebelum diproses", "CWE-787": "Program menulis di luar batas memori yang disediakan; dapat berujung pada crash atau eksekusi kode", "CWE-125": "Program membaca di luar batas memori; dapat membocorkan data atau menyebabkan crash",
    "CWE-416": "Program memakai memori yang sudah dilepas; dapat berujung pada crash atau eksekusi kode", "CWE-119": "Operasi memori tidak dibatasi pada area yang benar", "CWE-120": "Data disalin ke buffer tanpa memeriksa ukurannya", "CWE-121": "Data meluap dari buffer di stack; dapat berujung pada eksekusi kode",
    "CWE-122": "Data meluap dari buffer di heap; dapat berujung pada eksekusi kode", "CWE-190": "Hasil hitungan melebihi batas tipe angka, sehingga ukuran memori menjadi salah", "CWE-191": "Hasil hitungan turun di bawah batas tipe angka", "CWE-476": "Program memakai penunjuk kosong dan berhenti mendadak",
    "CWE-415": "Memori yang sama dilepas dua kali", "CWE-843": "Program memperlakukan data sebagai tipe yang salah; dapat berujung pada eksekusi kode", "CWE-908": "Program memakai memori yang belum diisi; dapat membocorkan data", "CWE-822": "Program memakai penunjuk yang tidak tepercaya",
    "CWE-862": "Aplikasi tidak memeriksa apakah pengguna berhak melakukan tindakan tersebut", "CWE-863": "Pemeriksaan hak akses ada, tetapi hasilnya keliru", "CWE-639": "Dengan mengganti ID pada permintaan, pengguna bisa mengakses data milik orang lain",
    "CWE-284": "Akses ke sumber daya tidak dibatasi dengan benar", "CWE-285": "Hak akses tidak diperiksa dengan benar", "CWE-287": "Identitas pengguna tidak dibuktikan dengan benar", "CWE-306": "Fungsi penting bisa dipakai tanpa login", "CWE-288": "Ada jalur lain yang melewati proses login",
    "CWE-290": "Pemeriksaan identitas bisa dikelabui dengan pemalsuan", "CWE-269": "Hak istimewa tidak dikelola dengan benar", "CWE-266": "Hak istimewa diberikan ke pihak yang salah", "CWE-732": "Izin pada sumber daya penting terlalu longgar", "CWE-798": "Kata sandi atau kunci tertanam di dalam program",
    "CWE-321": "Kunci enkripsi tertanam di dalam program", "CWE-522": "Kredensial tidak dilindungi dengan memadai", "CWE-307": "Percobaan login tidak dibatasi, sehingga kata sandi bisa ditebak terus-menerus", "CWE-295": "Sertifikat tidak diperiksa dengan benar, sehingga koneksi bisa disadap",
    "CWE-347": "Tanda tangan digital tidak diperiksa dengan benar", "CWE-345": "Keaslian data tidak diperiksa", "CWE-346": "Asal permintaan tidak diperiksa dengan benar", "CWE-352": "Situs lain bisa membuat browser korban mengirim permintaan tanpa disadari", "CWE-918": "Server bisa disuruh mengirim permintaan ke alamat pilihan penyerang, termasuk jaringan internal",
    "CWE-502": "Data dari luar diubah menjadi objek program tanpa pemeriksaan; dapat berujung pada eksekusi kode", "CWE-434": "Berkas berbahaya bisa diunggah, misalnya web shell", "CWE-611": "Berkas XML bisa memuat rujukan luar yang membocorkan data", "CWE-601": "Pengguna bisa diarahkan ke situs penyerang",
    "CWE-200": "Informasi sensitif terlihat oleh pihak yang tidak berhak", "CWE-201": "Informasi sensitif ikut terkirim dalam data", "CWE-532": "Informasi sensitif tertulis di log", "CWE-400": "Sumber daya bisa dihabiskan sehingga layanan berhenti", "CWE-770": "Pemakaian sumber daya tidak dibatasi, sehingga layanan bisa dibuat berhenti",
    "CWE-789": "Alokasi memori tidak dibatasi", "CWE-674": "Rekursi tidak dibatasi, sehingga program bisa berhenti", "CWE-835": "Program bisa terjebak dalam perulangan tanpa akhir", "CWE-1333": "Pola pencarian teks bisa dibuat sangat lambat", "CWE-407": "Algoritme bisa dibuat sangat lambat oleh masukan tertentu",
    "CWE-362": "Dua proses yang berjalan bersamaan saling mengganggu", "CWE-367": "Kondisi bisa berubah antara saat diperiksa dan saat dipakai", "CWE-59": "Tautan berkas bisa mengarahkan program ke berkas lain", "CWE-693": "Mekanisme perlindungan tidak ada atau tidak efektif", "CWE-116": "Keluaran tidak di-encode dengan benar",
    "CWE-1321": "Penyerang bisa mengubah sifat dasar objek JavaScript di aplikasi", "CWE-441": "Sistem bisa dijadikan perantara tanpa sengaja", "CWE-436": "Dua komponen menafsirkan data yang sama secara berbeda", "CWE-184": "Daftar larangan masukan tidak lengkap", "CWE-248": "Kesalahan program tidak ditangani sehingga aplikasi berhenti",
}  # fmt: skip

# Function of a malware family, recognized in the description its source gives: pattern, English, Indonesian.
FUNCTIONS = [(re.compile(p, re.I), en, idn) for p, en, idn in (
    # Only when the text says that it is ransomware, not that ransomware groups use it.
    (r"\b(?:is|are|was)\b(?:(?!\b(?:used|by|with|to|for|deliver\w*|deploy\w*|that|which|associated|linked)\b)[^.]){0,80}\bransomware\b(?! (?:group|operat|actor|gang|attack|campaign|affiliate|incident))|^ransomware\b", "Ransomware: encrypts data for extortion", "Ransomware: mengenkripsi data untuk pemerasan"), (r"\bwip(er|es)\b", "Wiper: destroys data", "Wiper: menghancurkan data"),
    (r"web ?shell", "Web shell: remote control of a web server", "Web shell: kendali jarak jauh atas server web"), (r"bank(ing|er) trojan", "Banking trojan: steals bank access", "Trojan perbankan: mencuri akses bank"),
    (r"rootkit|bootkit", "Rootkit: hides deep in the system", "Rootkit: bersembunyi jauh di dalam sistem"), (r"key ?logg", "Keylogger: records keystrokes", "Keylogger: merekam ketikan"),
    (r"credential (dump|steal|harvest|access)|password (dump|steal)|steal\w* credential|obtain\w* .{0,30}(password|credential)", "Credential theft", "Pencurian kredensial"), (r"(info|information)[- ]?steal|stealer", "Information stealer: takes passwords and files", "Pencuri informasi: mengambil kata sandi dan berkas"),
    (r"remote access (tool|trojan)|\bRAT\b", "Remote access trojan: full remote control", "Remote access trojan: kendali jarak jauh penuh"), (r"back ?door", "Backdoor: keeps hidden access", "Backdoor: akses tersembunyi yang bertahan"),
    (r"download(er|s)?\b|dropper|\bloader|stager", "Downloader or loader: installs further malware", "Downloader/loader: memasang malware lanjutan"), (r"botnet|\bbot\b", "Botnet malware: joins devices to a botnet", "Malware botnet: menjadikan perangkat bagian botnet"),
    (r"post-exploitation|penetration test(?:ing)? (?:tool|framework|suite)|adversary (simulation|emulation)|command and control framework|\bC2 framework", "Post-exploitation framework", "Kerangka kerja pasca-eksploitasi"), (r"tunnel|prox(?:y|ies)\b", "Tunnel or proxy for hidden traffic", "Tunnel atau proxy untuk trafik tersembunyi"),
    (r"surveillance|spyware", "Spyware: watches the victim", "Spyware: mengintai korban"), (r"worm\b", "Worm: spreads by itself", "Worm: menyebar sendiri"), (r"scan|discover|enumerat|reconnaissance|query|lists? ", "Discovery of systems and accounts", "Penelusuran sistem dan akun"),
    (r"execut|remote (command|admin)|run commands|transfer", "Remote execution or file transfer", "Eksekusi jarak jauh atau transfer berkas"),
)]  # fmt: skip

REGIONS = {
    ("South Asia", "Asia Selatan"): "AF BD BT IN LK MV NP PK", ("Southeast Asia", "Asia Tenggara"): "BN ID KH LA MM MY PH SG TH TL VN", ("East Asia", "Asia Timur"): "CN HK JP KP KR MN MO TW",
    ("Central Asia", "Asia Tengah"): "KG KZ TJ TM UZ", ("Middle East", "Timur Tengah"): "AE BH CY EG IL IQ IR JO KW LB OM PS QA SA SY TR YE",
    ("Europe", "Eropa"): "AD AL AT AX BA BE BG BY CH CZ DE DK EE ES FI FO FR GB GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SK SM UA VA XK AM AZ GE",
    ("North America", "Amerika Utara"): "CA GL MX US BM", ("Latin America and Caribbean", "Amerika Latin dan Karibia"): "AR AW BB BO BR BS BZ CL CO CR CU DM DO EC GD GP GT GY HN HT JM KN KY LC MQ NI PA PE PR PY SR SV TT UY VC VE VG VI",
    ("Oceania", "Oseania"): "AU FJ GU KI NC NZ PF PG SB TO VU WS",
}  # fmt: skip


def region(code: str, i: int) -> str:
    return next((names[i] for names, codes in REGIONS.items() if code in codes.split()), ("Africa", "Afrika")[i])
