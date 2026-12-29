"""SQLAlchemy models. All timestamps are timezone-aware UTC."""

from datetime import date, datetime
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, declared_attr, mapped_column, relationship


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_N_name)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {
        datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB,
        list[Any]: JSONB,
        list[str]: ARRAY(Text),
        str: Text,
    }


def pk() -> Mapped[int]:
    return mapped_column(BigInteger, primary_key=True, autoincrement=True)


def created() -> Mapped[datetime]:
    return mapped_column(server_default=func.now())


def jlist() -> Mapped[list[Any]]:
    return mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))


def jdict() -> Mapped[dict[str, Any]]:
    return mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))


def tlist() -> Mapped[list[str]]:
    return mapped_column(ARRAY(Text), default=list, server_default=text("'{}'::text[]"))


# --------------------------------------------------------------------------- identity
class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = pk()
    name: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str]
    description: Mapped[str] = mapped_column(default="")
    is_system: Mapped[bool] = mapped_column(default=False)
    permissions: Mapped[list["Permission"]] = relationship(secondary="role_permissions", lazy="selectin")


class Permission(Base):
    __tablename__ = "permissions"
    code: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str]


class RolePermission(Base):
    __tablename__ = "role_permissions"
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_code: Mapped[str] = mapped_column(
        ForeignKey("permissions.code", ondelete="CASCADE"), primary_key=True
    )


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = pk()
    username: Mapped[str] = mapped_column(String(64), unique=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    full_name: Mapped[str] = mapped_column(default="")
    password_hash: Mapped[str]
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"))
    is_active: Mapped[bool] = mapped_column(default=True)
    must_change_password: Mapped[bool] = mapped_column(default=False)
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    totp_secret_enc: Mapped[str | None]
    totp_enabled: Mapped[bool] = mapped_column(default=False)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    password_changed_at: Mapped[datetime | None]
    last_login_at: Mapped[datetime | None]
    notification_prefs: Mapped[dict[str, Any]] = jdict()
    created_at: Mapped[datetime] = created()
    role: Mapped[Role] = relationship(lazy="joined")


class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = pk()
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str]
    persistent: Mapped[bool] = mapped_column(default=False)
    ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str] = mapped_column(default="")
    created_at: Mapped[datetime] = created()
    last_seen_at: Mapped[datetime] = created()
    expires_at: Mapped[datetime]
    user: Mapped[User] = relationship(lazy="joined")


class LoginHistory(Base):
    __tablename__ = "login_history"
    id: Mapped[int] = pk()
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    identifier: Mapped[str]
    outcome: Mapped[str] = mapped_column(String(32))
    ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str] = mapped_column(default="")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = pk()
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    username: Mapped[str] = mapped_column(default="system")
    action: Mapped[str] = mapped_column(String(80), index=True)
    target: Mapped[str] = mapped_column(default="")
    outcome: Mapped[str] = mapped_column(String(16), default="success")
    detail: Mapped[dict[str, Any]] = jdict()
    ip: Mapped[str | None] = mapped_column(INET)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)


class AppSetting(Base):
    __tablename__ = "app_settings"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict[str, Any]] = jdict()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


# --------------------------------------------------------------------------- sources and jobs
class IntelligenceSource(Base):
    __tablename__ = "intelligence_sources"
    id: Mapped[int] = pk()
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str]
    category: Mapped[str] = mapped_column(String(48))
    kind: Mapped[str] = mapped_column(String(32))  # connector implementation key
    description: Mapped[str] = mapped_column(default="")
    homepage: Mapped[str] = mapped_column(default="")
    license_note: Mapped[str] = mapped_column(default="")
    endpoint: Mapped[str] = mapped_column(default="")
    auth_required: Mapped[str] = mapped_column(String(16), default="none")  # none | optional | required
    api_key_enc: Mapped[str | None]
    config: Mapped[dict[str, Any]] = jdict()
    enabled: Mapped[bool] = mapped_column(default=True)
    is_custom: Mapped[bool] = mapped_column(default=False)
    poll_minutes: Mapped[int] = mapped_column(default=60)
    cursor: Mapped[dict[str, Any]] = jdict()
    status: Mapped[str] = mapped_column(String(24), default="never_synced")
    record_count: Mapped[int] = mapped_column(default=0)
    last_attempt_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_failure_at: Mapped[datetime | None]
    last_error: Mapped[str | None]
    consecutive_failures: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[datetime] = created()


class SourceSyncLog(Base):
    __tablename__ = "source_sync_logs"
    id: Mapped[int] = pk()
    source_id: Mapped[int] = mapped_column(ForeignKey("intelligence_sources.id", ondelete="CASCADE"), index=True)
    trigger: Mapped[str] = mapped_column(String(16), default="schedule")
    status: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[datetime] = mapped_column(index=True)
    finished_at: Mapped[datetime | None]
    fetched: Mapped[int] = mapped_column(default=0)
    created_count: Mapped[int] = mapped_column(default=0)
    updated_count: Mapped[int] = mapped_column(default=0)
    unchanged_count: Mapped[int] = mapped_column(default=0)
    rejected_count: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None]


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[int] = pk()
    kind: Mapped[str] = mapped_column(String(48))
    payload: Mapped[dict[str, Any]] = jdict()
    status: Mapped[str] = mapped_column(String(16), default="queued")
    priority: Mapped[int] = mapped_column(default=5)
    attempts: Mapped[int] = mapped_column(default=0)
    max_attempts: Mapped[int] = mapped_column(default=3)
    run_after: Mapped[datetime] = created()
    locked_by: Mapped[str | None]
    heartbeat_at: Mapped[datetime | None]
    dedupe_key: Mapped[str | None]
    error: Mapped[str | None]
    result: Mapped[dict[str, Any]] = jdict()
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)
    finished_at: Mapped[datetime | None]
    __table_args__ = (
        Index("ix_jobs_pick", "status", "priority", "run_after"),
        Index(
            "uq_jobs_active_dedupe",
            "dedupe_key",
            unique=True,
            postgresql_where=text("status IN ('queued','running') AND dedupe_key IS NOT NULL"),
        ),
    )


class SourceRecord(Base):
    """Raw record as received, so every normalized row can be traced to what the source said."""

    __tablename__ = "source_records"
    id: Mapped[int] = pk()
    source_key: Mapped[str] = mapped_column(String(64))
    external_id: Mapped[str] = mapped_column(String(300))
    entity_type: Mapped[str] = mapped_column(String(32))
    entity_id: Mapped[int] = mapped_column(BigInteger)
    url: Mapped[str] = mapped_column(default="")
    content_hash: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = jdict()
    first_seen: Mapped[datetime] = created()
    last_seen: Mapped[datetime] = created()
    __table_args__ = (
        UniqueConstraint("source_key", "entity_type", "external_id"),
        Index("ix_source_records_entity", "entity_type", "entity_id"),
    )


# --------------------------------------------------------------------------- intelligence
def search_indexes(table: str) -> tuple:
    """Trigram index for substring search and an expression index for ranked full-text search."""
    return (
        Index(f"ix_{table}_trgm", "search_text", postgresql_using="gin",
              postgresql_ops={"search_text": "gin_trgm_ops"}),
        Index(f"ix_{table}_fts", text("to_tsvector('english', search_text)"), postgresql_using="gin"),
    )  # fmt: skip


class IntelMixin:
    id: Mapped[int] = pk()
    severity: Mapped[str] = mapped_column(String(16), default="info", index=True)
    confidence: Mapped[str] = mapped_column(String(8), default="medium")
    observed_at: Mapped[datetime] = mapped_column(index=True)  # event time used by every aggregate
    source_key: Mapped[str] = mapped_column(String(64), index=True)
    source_url: Mapped[str] = mapped_column(default="")
    search_text: Mapped[str] = mapped_column(default="")
    created_at: Mapped[datetime] = created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())

    @declared_attr.directive
    def __table_args__(cls):
        return search_indexes(cls.__tablename__)


class Vulnerability(IntelMixin, Base):
    __tablename__ = "vulnerabilities"
    cve_id: Mapped[str] = mapped_column(String(24), unique=True)
    description: Mapped[str] = mapped_column(default="")
    status: Mapped[str] = mapped_column(String(40), default="")
    cvss_v3_score: Mapped[float | None] = mapped_column(Float, index=True)
    cvss_v3_vector: Mapped[str | None]
    cvss_v4_score: Mapped[float | None]
    cvss_v4_vector: Mapped[str | None]
    epss_score: Mapped[float | None] = mapped_column(Float, index=True)
    epss_percentile: Mapped[float | None]
    is_kev: Mapped[bool] = mapped_column(default=False, index=True)
    has_exploit: Mapped[bool] = mapped_column(default=False)
    cwes: Mapped[list[str]] = tlist()
    products: Mapped[list[Any]] = jlist()  # [{vendor, product, affected, fixed}]
    references: Mapped[list[Any]] = jlist()
    published_at: Mapped[datetime | None]
    modified_at: Mapped[datetime | None]


class KevEntry(Base):
    __tablename__ = "kev_entries"
    id: Mapped[int] = pk()
    cve_id: Mapped[str] = mapped_column(String(24), unique=True)
    vendor: Mapped[str]
    product: Mapped[str]
    name: Mapped[str]
    description: Mapped[str] = mapped_column(default="")
    required_action: Mapped[str] = mapped_column(default="")
    date_added: Mapped[date] = mapped_column(Date, index=True)
    due_date: Mapped[date | None]
    known_ransomware: Mapped[bool] = mapped_column(default=False)
    notes: Mapped[str] = mapped_column(default="")
    created_at: Mapped[datetime] = created()


class EpssScore(Base):
    __tablename__ = "epss_scores"
    cve_id: Mapped[str] = mapped_column(String(24), primary_key=True)
    score_date: Mapped[date] = mapped_column(Date, primary_key=True)
    score: Mapped[float]
    percentile: Mapped[float]


class ExploitReference(Base):
    __tablename__ = "exploit_references"
    id: Mapped[int] = pk()
    edb_id: Mapped[str] = mapped_column(String(16))
    cve_id: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str]
    exploit_type: Mapped[str] = mapped_column(default="")
    platform: Mapped[str] = mapped_column(default="")
    verified: Mapped[bool] = mapped_column(default=False)
    published: Mapped[date | None]
    url: Mapped[str]
    __table_args__ = (UniqueConstraint("edb_id", "cve_id"),)


class SecurityAdvisory(IntelMixin, Base):
    __tablename__ = "security_advisories"
    ghsa_id: Mapped[str] = mapped_column(String(64), unique=True)
    cve_id: Mapped[str | None] = mapped_column(String(24), index=True)
    summary: Mapped[str]
    description: Mapped[str] = mapped_column(default="")
    ecosystems: Mapped[list[str]] = tlist()
    packages: Mapped[list[Any]] = jlist()  # [{ecosystem, name, vulnerable, patched}]
    cvss_score: Mapped[float | None]
    cwes: Mapped[list[str]] = tlist()
    references: Mapped[list[Any]] = jlist()
    published_at: Mapped[datetime | None]
    modified_at: Mapped[datetime | None]


class RansomwareGroup(IntelMixin, Base):
    __tablename__ = "ransomware_groups"
    name: Mapped[str] = mapped_column(unique=True)
    slug: Mapped[str] = mapped_column(unique=True)
    description: Mapped[str] = mapped_column(default="")
    tools: Mapped[list[str]] = tlist()
    ttps: Mapped[list[Any]] = jlist()
    victim_count: Mapped[int] = mapped_column(default=0)
    first_seen: Mapped[datetime | None]
    last_seen: Mapped[datetime | None]


class RansomwareVictim(IntelMixin, Base):
    __tablename__ = "ransomware_victims"
    external_id: Mapped[str] = mapped_column(unique=True)
    victim: Mapped[str]
    group_id: Mapped[int] = mapped_column(ForeignKey("ransomware_groups.id"), index=True)
    domain: Mapped[str] = mapped_column(default="", index=True)
    country: Mapped[str | None] = mapped_column(String(2), index=True)
    sector: Mapped[str] = mapped_column(default="")
    description: Mapped[str] = mapped_column(default="")
    attack_at: Mapped[datetime | None]
    press: Mapped[list[Any]] = jlist()
    screenshot: Mapped[str] = mapped_column(default="", server_default="")  # address of the picture at the source
    verification: Mapped[str] = mapped_column(String(16), default="unconfirmed")
    group: Mapped[RansomwareGroup] = relationship(lazy="joined")


class PhishingIndicator(IntelMixin, Base):
    __tablename__ = "phishing_indicators"
    value: Mapped[str] = mapped_column(unique=True)
    indicator_type: Mapped[str] = mapped_column(String(8))  # url | domain
    domain: Mapped[str] = mapped_column(index=True)
    brand: Mapped[str] = mapped_column(default="", index=True)
    brand_basis: Mapped[str] = mapped_column(default="")
    hosting_ip: Mapped[str | None] = mapped_column(INET)
    hosting_country: Mapped[str | None] = mapped_column(String(2))
    status: Mapped[str] = mapped_column(String(16), default="active")
    verification: Mapped[str] = mapped_column(String(16), default="reported")
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    sources: Mapped[list[str]] = tlist()


class CyberIncident(IntelMixin, Base):
    __tablename__ = "cyber_incidents"
    external_id: Mapped[str] = mapped_column(unique=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str]
    summary: Mapped[str] = mapped_column(default="")
    victim: Mapped[str] = mapped_column(default="")
    domain: Mapped[str] = mapped_column(default="", index=True)
    country: Mapped[str | None] = mapped_column(String(2), index=True)
    sector: Mapped[str] = mapped_column(default="")
    verification: Mapped[str] = mapped_column(String(16), default="reported")
    occurred_at: Mapped[datetime | None]
    records_affected: Mapped[int | None] = mapped_column(BigInteger)
    data_classes: Mapped[list[str]] = tlist()


class NewsArticle(IntelMixin, Base):
    __tablename__ = "cybersecurity_news"
    url: Mapped[str] = mapped_column(unique=True)
    title: Mapped[str]
    title_key: Mapped[str] = mapped_column(index=True)
    summary: Mapped[str] = mapped_column(default="")
    ai_summary: Mapped[str | None]
    author: Mapped[str] = mapped_column(default="")
    category: Mapped[str] = mapped_column(String(32), default="general", index=True)
    cves: Mapped[list[str]] = tlist()
    duplicate_of: Mapped[int | None] = mapped_column(ForeignKey("cybersecurity_news.id", ondelete="SET NULL"))
    published_at: Mapped[datetime | None]


class Ioc(IntelMixin, Base):
    __tablename__ = "iocs"
    ioc_type: Mapped[str] = mapped_column(String(16), index=True)
    value: Mapped[str]
    reputation: Mapped[str] = mapped_column(String(16), default="malicious")
    malware: Mapped[str] = mapped_column(default="", index=True)
    threat_label: Mapped[str] = mapped_column(default="")
    country: Mapped[str | None] = mapped_column(String(2))
    location_kind: Mapped[str | None] = mapped_column(String(24))  # hosting | source_ip
    asn: Mapped[str] = mapped_column(default="")
    tags: Mapped[list[str]] = tlist()
    sources: Mapped[list[str]] = tlist()
    enrichment: Mapped[list[Any]] = jlist()
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]

    @declared_attr.directive
    def __table_args__(cls):
        return (UniqueConstraint("ioc_type", "value"), *search_indexes("iocs"))


class ThreatActor(IntelMixin, Base):
    __tablename__ = "threat_actors"
    name: Mapped[str] = mapped_column(unique=True)
    slug: Mapped[str] = mapped_column(unique=True)
    mitre_id: Mapped[str | None] = mapped_column(String(16), index=True)
    kind: Mapped[str] = mapped_column(String(24), default="intrusion_set")
    aliases: Mapped[list[str]] = tlist()
    description: Mapped[str] = mapped_column(default="")
    attribution: Mapped[str] = mapped_column(default="")
    attribution_confidence: Mapped[str] = mapped_column(String(16), default="unknown")
    target_sectors: Mapped[list[str]] = tlist()
    target_countries: Mapped[list[str]] = tlist()
    techniques: Mapped[list[Any]] = jlist()
    references: Mapped[list[Any]] = jlist()
    activity_score: Mapped[float] = mapped_column(default=0, index=True)
    score_components: Mapped[dict[str, Any]] = jdict()
    first_seen: Mapped[datetime | None]
    last_seen: Mapped[datetime | None]


class Malware(IntelMixin, Base):
    __tablename__ = "malware"
    name: Mapped[str] = mapped_column(unique=True)
    slug: Mapped[str] = mapped_column(unique=True)
    mitre_id: Mapped[str | None] = mapped_column(String(16))
    kind: Mapped[str] = mapped_column(String(16), default="malware")
    aliases: Mapped[list[str]] = tlist()
    description: Mapped[str] = mapped_column(default="")
    platforms: Mapped[list[str]] = tlist()


class Campaign(IntelMixin, Base):
    __tablename__ = "campaigns"
    external_id: Mapped[str] = mapped_column(unique=True)
    name: Mapped[str]
    aliases: Mapped[list[str]] = tlist()
    description: Mapped[str] = mapped_column(default="")
    target_sectors: Mapped[list[str]] = tlist()
    target_countries: Mapped[list[str]] = tlist()
    techniques: Mapped[list[Any]] = jlist()
    references: Mapped[list[Any]] = jlist()
    first_seen: Mapped[datetime | None]
    last_seen: Mapped[datetime | None] = mapped_column(index=True)


class IntelRelationship(Base):
    __tablename__ = "intelligence_relationships"
    id: Mapped[int] = pk()
    src_type: Mapped[str] = mapped_column(String(24))
    src_id: Mapped[int] = mapped_column(BigInteger)
    dst_type: Mapped[str] = mapped_column(String(24))
    dst_id: Mapped[int] = mapped_column(BigInteger)
    rel_type: Mapped[str] = mapped_column(String(32))
    basis: Mapped[str] = mapped_column(String(48))
    confidence: Mapped[str] = mapped_column(String(8))
    first_seen: Mapped[datetime] = created()
    last_seen: Mapped[datetime] = created()
    evidence: Mapped[list["EvidenceRecord"]] = relationship(lazy="selectin", cascade="all, delete-orphan")
    __table_args__ = (
        UniqueConstraint("src_type", "src_id", "dst_type", "dst_id", "rel_type", "basis"),
        Index("ix_rel_src", "src_type", "src_id"),
        Index("ix_rel_dst", "dst_type", "dst_id"),
    )


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"
    id: Mapped[int] = pk()
    relationship_id: Mapped[int] = mapped_column(
        ForeignKey("intelligence_relationships.id", ondelete="CASCADE"), index=True
    )
    source_key: Mapped[str] = mapped_column(String(64))
    url: Mapped[str] = mapped_column(default="")
    excerpt: Mapped[str] = mapped_column(default="")
    published_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()
    __table_args__ = (UniqueConstraint("relationship_id", "source_key", "url"),)


class IpCountryRange(Base):
    __tablename__ = "ip_country_ranges"
    start_ip: Mapped[str] = mapped_column(INET, primary_key=True)
    end_ip: Mapped[str] = mapped_column(INET)
    country: Mapped[str] = mapped_column(String(2))


class IntelEmbedding(Base):
    __tablename__ = "intel_embeddings"
    entity_type: Mapped[str] = mapped_column(String(24), primary_key=True)
    entity_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    model: Mapped[str] = mapped_column(String(120), primary_key=True)
    content_hash: Mapped[str] = mapped_column(String(64))
    embedding: Mapped[Any] = mapped_column(Vector())
    updated_at: Mapped[datetime] = created()


# --------------------------------------------------------------------------- AI
class AiProvider(Base):
    __tablename__ = "ai_providers"
    id: Mapped[int] = pk()
    name: Mapped[str] = mapped_column(String(80), unique=True)
    kind: Mapped[str] = mapped_column(String(24))  # ollama | openai | openai_compatible
    endpoint: Mapped[str]
    api_key_enc: Mapped[str | None]
    billing: Mapped[str] = mapped_column(String(12), default="external")  # local | external
    enabled: Mapped[bool] = mapped_column(default=True)
    status: Mapped[str] = mapped_column(String(16), default="unknown")
    last_check_at: Mapped[datetime | None]
    last_error: Mapped[str | None]
    created_at: Mapped[datetime] = created()


class AiModel(Base):
    __tablename__ = "ai_models"
    id: Mapped[int] = pk()
    provider_id: Mapped[int] = mapped_column(ForeignKey("ai_providers.id", ondelete="CASCADE"))
    name: Mapped[str]
    version: Mapped[str] = mapped_column(default="")
    context_window: Mapped[int | None]
    capabilities: Mapped[list[str]] = tlist()  # chat, tools, embedding
    available: Mapped[bool] = mapped_column(default=False)
    enabled: Mapped[bool] = mapped_column(default=True)
    last_seen_at: Mapped[datetime | None]
    provider: Mapped[AiProvider] = relationship(lazy="joined")
    __table_args__ = (UniqueConstraint("provider_id", "name"),)


class AiPricing(Base):
    __tablename__ = "ai_pricing"
    id: Mapped[int] = pk()
    model_id: Mapped[int] = mapped_column(ForeignKey("ai_models.id", ondelete="CASCADE"), index=True)
    input_per_million: Mapped[float] = mapped_column(Numeric(12, 6))
    output_per_million: Mapped[float] = mapped_column(Numeric(12, 6))
    currency: Mapped[str] = mapped_column(String(3), default="USD")
    effective_from: Mapped[datetime]
    created_at: Mapped[datetime] = created()


class AiUsageLog(Base):
    __tablename__ = "ai_usage_logs"
    id: Mapped[int] = pk()
    request_id: Mapped[str] = mapped_column(String(36), unique=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    username: Mapped[str] = mapped_column(default="system")
    provider: Mapped[str]
    model: Mapped[str]
    feature: Mapped[str] = mapped_column(String(32), index=True)
    input_tokens: Mapped[int] = mapped_column(default=0)
    output_tokens: Mapped[int] = mapped_column(default=0)
    total_tokens: Mapped[int] = mapped_column(default=0)
    usage_source: Mapped[str] = mapped_column(String(12), default="reported")  # reported | estimated | none
    billing: Mapped[str] = mapped_column(String(12), default="external")
    pricing_id: Mapped[int | None] = mapped_column(ForeignKey("ai_pricing.id", ondelete="SET NULL"))
    input_cost: Mapped[float | None] = mapped_column(Numeric(14, 8))
    output_cost: Mapped[float | None] = mapped_column(Numeric(14, 8))
    status: Mapped[str] = mapped_column(String(12))  # success | failed | timeout | blocked
    latency_ms: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)


class AiUsageLimit(Base):
    __tablename__ = "ai_usage_limits"
    id: Mapped[int] = pk()
    scope: Mapped[str] = mapped_column(String(8))  # global | user | model
    scope_value: Mapped[str] = mapped_column(default="")  # empty = applies to each user/model
    period: Mapped[str] = mapped_column(String(8))  # day | month | request
    max_tokens: Mapped[int] = mapped_column(BigInteger)
    action: Mapped[str] = mapped_column(String(8), default="warn")  # warn | throttle | block
    thresholds: Mapped[list[Any]] = mapped_column(JSONB, default=lambda: [50, 75, 90, 100])
    enabled: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = created()


class AiConversation(Base):
    __tablename__ = "ai_conversations"
    id: Mapped[int] = pk()
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str]
    created_at: Mapped[datetime] = created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class AiMessage(Base):
    __tablename__ = "ai_messages"
    id: Mapped[int] = pk()
    conversation_id: Mapped[int] = mapped_column(ForeignKey("ai_conversations.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(12))
    content: Mapped[str]
    meta: Mapped[dict[str, Any]] = jdict()  # evidence, steps, confidence, validation, report_id
    created_at: Mapped[datetime] = created()


class CorrelationAssessment(Base):
    __tablename__ = "correlation_assessments"
    id: Mapped[int] = pk()
    entity_type: Mapped[str] = mapped_column(String(24))
    entity_id: Mapped[int] = mapped_column(BigInteger)
    content: Mapped[str]
    evidence: Mapped[list[Any]] = jlist()
    validation: Mapped[dict[str, Any]] = jdict()
    model: Mapped[str]
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created()
    __table_args__ = (Index("ix_assessment_entity", "entity_type", "entity_id"),)


# --------------------------------------------------------------------------- reports
class ReportTemplate(Base):
    __tablename__ = "report_templates"
    id: Mapped[int] = pk()
    key: Mapped[str] = mapped_column(String(48), unique=True)
    name: Mapped[str]
    description: Mapped[str] = mapped_column(default="")
    sections: Mapped[list[str]] = tlist()
    defaults: Mapped[dict[str, Any]] = jdict()
    is_system: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = created()


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = pk()
    title: Mapped[str]
    category: Mapped[str] = mapped_column(String(48), index=True)
    config: Mapped[dict[str, Any]] = jdict()
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued running completed failed
    stage: Mapped[str] = mapped_column(default="")
    stages: Mapped[list[Any]] = jlist()
    summary: Mapped[str] = mapped_column(default="")
    severity: Mapped[str] = mapped_column(String(16), default="info")
    content: Mapped[dict[str, Any]] = jdict()
    validation: Mapped[dict[str, Any]] = jdict()
    verification_status: Mapped[str] = mapped_column(String(16), default="pending")
    correlation_status: Mapped[str] = mapped_column(String(16), default="pending")
    error: Mapped[str | None]
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("scheduled_reports.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)
    completed_at: Mapped[datetime | None]
    files: Mapped[list["ReportFile"]] = relationship(lazy="selectin", cascade="all, delete-orphan")


class ReportFile(Base):
    __tablename__ = "report_files"
    id: Mapped[int] = pk()
    report_id: Mapped[int] = mapped_column(ForeignKey("reports.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(8))
    filename: Mapped[str]
    size: Mapped[int]
    sha256: Mapped[str] = mapped_column(String(64))
    data: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    __table_args__ = (UniqueConstraint("report_id", "format"),)


class ScheduledReport(Base):
    __tablename__ = "scheduled_reports"
    id: Mapped[int] = pk()
    name: Mapped[str]
    category: Mapped[str] = mapped_column(String(48))
    cron: Mapped[str] = mapped_column(String(64))
    timezone: Mapped[str] = mapped_column(String(48), default="Asia/Jakarta")
    window_days: Mapped[int] = mapped_column(default=7)
    config: Mapped[dict[str, Any]] = jdict()
    enabled: Mapped[bool] = mapped_column(default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(index=True)
    last_run_at: Mapped[datetime | None]
    last_status: Mapped[str | None]
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created()


# --------------------------------------------------------------------------- notifications
class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = pk()
    category: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    title: Mapped[str]
    body: Mapped[str] = mapped_column(default="")
    link: Mapped[str] = mapped_column(default="")
    permission: Mapped[str] = mapped_column(String(64), default="intel.read")
    customer_id: Mapped[int | None] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    dedupe_key: Mapped[str] = mapped_column(String(200), unique=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)


class NotificationRead(Base):
    __tablename__ = "notification_reads"
    notification_id: Mapped[int] = mapped_column(
        ForeignKey("notifications.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    read_at: Mapped[datetime] = created()


# --------------------------------------------------------------------------- customer assets
class Customer(Base):
    __tablename__ = "customers"
    id: Mapped[int] = pk()
    name: Mapped[str]
    note: Mapped[str] = mapped_column(default="", server_default="")
    created_at: Mapped[datetime] = created()
    __table_args__ = (Index("uq_customers_name", text("lower(name)"), unique=True),)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = pk()
    customer_id: Mapped[int] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    name: Mapped[str]
    model: Mapped[str] = mapped_column(default="", server_default="")
    version: Mapped[str]
    products: Mapped[list[Any]] = jlist()  # [{key, vendor, product}] whose CVE records are compared with the version
    auto: Mapped[bool] = mapped_column(default=True, server_default=text("true"))  # products follow from the name
    version_note: Mapped[str] = mapped_column(String(16), default="", server_default="")  # general | scheme
    scanned_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class CustomerDomain(Base):
    """A domain of a customer. Names that resemble it are searched every day."""

    __tablename__ = "customer_domains"
    id: Mapped[int] = pk()
    customer_id: Mapped[int] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    name: Mapped[str]
    status: Mapped[str] = mapped_column(String(12), default="pending", server_default="pending")  # pending | scanning | ok | error
    error: Mapped[str] = mapped_column(default="", server_default="")
    candidates: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    profile: Mapped[dict[str, Any]] = jdict()  # the same facts as DomainLookalike.data, about the domain itself
    attempted_at: Mapped[datetime | None]
    checked_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()
    __table_args__ = (UniqueConstraint("customer_id", "name"),)


class DomainLookalike(Base):
    """A registered name that can be mistaken for a customer's domain."""

    __tablename__ = "domain_lookalikes"
    id: Mapped[int] = pk()
    domain_id: Mapped[int] = mapped_column(ForeignKey("customer_domains.id", ondelete="CASCADE"), index=True)
    name: Mapped[str]
    technique: Mapped[str] = mapped_column(String(16))
    risk: Mapped[str] = mapped_column(String(16), default="", server_default="")  # empty until it was examined
    reasons: Mapped[list[str]] = tlist()
    status: Mapped[str] = mapped_column(String(16), default="open", server_default="open")  # open | acknowledged | takedown | safe
    note: Mapped[str] = mapped_column(default="", server_default="")
    registered_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    registrar: Mapped[str] = mapped_column(default="", server_default="")
    country: Mapped[str | None] = mapped_column(String(2))
    ip: Mapped[str | None]
    http_status: Mapped[int | None]
    data: Mapped[dict[str, Any]] = jdict()  # whois, dns, hosting, web
    whois_at: Mapped[datetime | None]
    first_seen: Mapped[datetime] = created()
    checked_at: Mapped[datetime | None]
    gone_at: Mapped[datetime | None]
    handled_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    handled_at: Mapped[datetime | None]
    __table_args__ = (UniqueConstraint("domain_id", "name"),)


class AssetAlert(Base):
    """One intelligence record that matters to one asset, or to a customer as a whole when asset_id is empty."""

    __tablename__ = "asset_alerts"
    id: Mapped[int] = pk()
    customer_id: Mapped[int] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    item_type: Mapped[str] = mapped_column(String(24))
    item_id: Mapped[int] = mapped_column(BigInteger)
    title: Mapped[str]
    state: Mapped[str] = mapped_column(String(12))  # affected | check | mention | claim
    severity: Mapped[str] = mapped_column(String(16), default="unrated")
    is_kev: Mapped[bool] = mapped_column(default=False)
    detail: Mapped[dict[str, Any]] = jdict()  # why, product, range, fixed versions, CVEs that connect the record
    status: Mapped[str] = mapped_column(String(16), default="open", server_default="open")  # open | acknowledged | resolved
    auto_closed: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    resolution: Mapped[str] = mapped_column(String(16), default="", server_default="")  # fixed | mitigated | accepted | not_applicable
    assigned_to: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    due_at: Mapped[datetime | None] = mapped_column(index=True)
    handled_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    handled_at: Mapped[datetime | None]
    observed_at: Mapped[datetime]
    created_at: Mapped[datetime] = created()
    __table_args__ = (
        UniqueConstraint("customer_id", "asset_id", "item_type", "item_id", postgresql_nulls_not_distinct=True),
        Index("ix_asset_alerts_item", "item_type", "item_id"),
        Index("ix_asset_alerts_status", "status", "state"),
    )


INTEL_MODELS: dict[str, type] = {
    "vulnerability": Vulnerability,
    "advisory": SecurityAdvisory,
    "ransomware_group": RansomwareGroup,
    "victim": RansomwareVictim,
    "phishing": PhishingIndicator,
    "incident": CyberIncident,
    "news": NewsArticle,
    "ioc": Ioc,
    "actor": ThreatActor,
    "malware": Malware,
    "campaign": Campaign,
}

__all__ = ["Base", "INTEL_MODELS", "Boolean", "Integer"]


class AssetAlertEvent(Base):
    """The history of an alert: changes, notes and proof of a fix."""

    __tablename__ = "asset_alert_events"
    id: Mapped[int] = pk()
    alert_id: Mapped[int] = mapped_column(ForeignKey("asset_alerts.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(12))  # change | note | file
    body: Mapped[str] = mapped_column(default="")
    detail: Mapped[dict[str, Any]] = jdict()
    username: Mapped[str] = mapped_column(String(80), default="system")
    filename: Mapped[str | None]
    mime: Mapped[str | None] = mapped_column(String(80))
    data: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    created_at: Mapped[datetime] = created()


class CustomerScore(Base):
    __tablename__ = "customer_scores"
    customer_id: Mapped[int] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    score: Mapped[int]
    assets: Mapped[dict[str, Any]] = jdict()


# --------------------------------------------------------------------------- connections to other systems
class Channel(Base):
    """Where notifications and reports are sent. With a customer it only gets what concerns that customer."""

    __tablename__ = "notification_channels"
    id: Mapped[int] = pk()
    name: Mapped[str]
    kind: Mapped[str] = mapped_column(String(12))  # email | telegram
    config: Mapped[dict[str, Any]] = jdict()
    secret_enc: Mapped[str | None]
    customer_id: Mapped[int | None] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    categories: Mapped[list[str]] = tlist()
    min_severity: Mapped[str] = mapped_column(String(16), default="high")
    language: Mapped[str] = mapped_column(String(4), default="id")
    enabled: Mapped[bool] = mapped_column(default=True)
    since: Mapped[datetime] = mapped_column(server_default=func.now())  # older notifications are not sent
    status: Mapped[str] = mapped_column(String(16), default="new")  # new | connected | error
    last_error: Mapped[str] = mapped_column(default="")
    failures: Mapped[int] = mapped_column(default=0)
    retry_at: Mapped[datetime | None]
    last_sent_at: Mapped[datetime | None]
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created()


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    channel_id: Mapped[int] = mapped_column(ForeignKey("notification_channels.id", ondelete="CASCADE"), primary_key=True)
    notification_id: Mapped[int] = mapped_column(ForeignKey("notifications.id", ondelete="CASCADE"), primary_key=True)


class ChannelLog(Base):
    __tablename__ = "notification_channel_logs"
    id: Mapped[int] = pk()
    channel_id: Mapped[int] = mapped_column(ForeignKey("notification_channels.id", ondelete="CASCADE"), index=True)
    subject: Mapped[str]
    items: Mapped[int] = mapped_column(default=0)
    error: Mapped[str] = mapped_column(default="")
    created_at: Mapped[datetime] = created()


class ApiKey(Base):
    """Access for other tools. Only a hash of the key is stored."""

    __tablename__ = "api_keys"
    id: Mapped[int] = pk()
    name: Mapped[str]
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    hint: Mapped[str] = mapped_column(String(8))
    permissions: Mapped[list[str]] = tlist()
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = created()
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]
    last_used_ip: Mapped[Any | None] = mapped_column(INET)
