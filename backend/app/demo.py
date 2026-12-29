"""Fictional customers for a presentation. Only the customers and assets are invented: every alert comes from the stored intelligence."""

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.api.assets import AssetIn, _store_asset
from app.models import AppSetting, Asset, Customer, Notification

SETTING = "demo_customers"
# Every name carries "(Demo)": nobody mistakes it for a customer, and it cannot match a reported ransomware victim.
CUSTOMERS: dict[str, tuple[str, list[tuple[str, str, str]]]] = {
    "Bank Arunika (Demo)": ("Demo data. Banking, 120 branches", [
        ("Firewall Data Center", "FortiGate 200F", "7.2.5"),
        ("Core Switch HQ", "Cisco IOS XE", "17.9.4"),
        ("Internet Banking Portal", "Apache Tomcat", "9.0.80"),
        ("Load Balancer DMZ", "Citrix NetScaler ADC", "14.1-8.50"),
    ]),
    "RS Medika Lestari (Demo)": ("Demo data. Hospital group", [
        ("VPN Gateway", "Ivanti Connect Secure", "22.7R2.3"),
        ("Domain Controller", "Windows Server 2022", "10.0.20348.6016"),
        ("Virtualization Cluster", "VMware vCenter Server", "8.0"),
    ]),
    "Logistik Samudra Jaya (Demo)": ("Demo data. Shipping and warehousing", [
        ("Perimeter Firewall", "Palo Alto PA-3220 PAN-OS", "10.2.7"),
        ("Internal Wiki", "Atlassian Confluence Data Center", "8.5.3"),
        ("Branch Router", "MikroTik RouterOS", "6.49.6"),
    ]),
    "Energi Khatulistiwa (Demo)": ("Demo data. Power generation", [
        ("Source Code Server", "GitLab", "16.7.1"),
        ("Mail Server", "Zimbra Collaboration", "10.0.6"),
        ("Backup Server", "Veeam Backup & Replication", "12.1.1.56"),
    ]),
}  # fmt: skip


def add(db: Session) -> list[Customer]:
    """Adds what is missing, so running it twice changes nothing."""
    setting = db.get(AppSetting, SETTING) or AppSetting(key=SETTING, value={"ids": []})
    created = []
    for name, (note, assets) in CUSTOMERS.items():
        if db.scalar(select(Customer.id).where(func.lower(Customer.name) == name.lower())):
            continue
        customer = Customer(name=name, note=note)
        db.add(customer)
        db.flush()
        for asset, model, version in assets:
            _store_asset(db, Asset(), AssetIn(customer_id=customer.id, name=asset, model=model, version=version))
        created.append(customer)
    setting.value = {"ids": [*setting.value["ids"], *(c.id for c in created)]}
    db.add(setting)
    db.commit()
    return created


def remove(db: Session) -> int:
    """Deletes only the customers that `add` created, with their assets, alerts and notifications."""
    setting = db.get(AppSetting, SETTING)
    ids = setting.value["ids"] if setting else []
    if not ids:
        return 0
    links = [f"/assets/alerts?customer={i}" for i in ids]
    db.execute(delete(Notification).where(Notification.category == "asset", or_(Notification.link.in_(links), *(Notification.link.startswith(f"{x}&", autoescape=True) for x in links))))
    gone = db.execute(delete(Customer).where(Customer.id.in_(ids))).rowcount
    db.delete(setting)
    db.commit()
    return gone
