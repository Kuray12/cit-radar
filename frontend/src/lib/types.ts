export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unrated";

export interface User {
  id: number; username: string; email: string; full_name: string; role: string; role_label: string; role_id: number;
  is_active: boolean; mfa_enabled: boolean; must_change_password: boolean; locked_until: string | null;
  last_login_at: string | null; created_at: string;
}
export interface Me {
  user: User; permissions: string[]; csrf_token: string; mfa_setup_required: boolean; notification_prefs: Record<string, boolean>;
}
export interface Page<T> { total: number; page: number; size: number; items: T[] }

export interface Metric { value: number; previous: number | null; change_pct: number | null; sparkline: number[]; period: string; compare?: string; available: boolean }
export interface Summary extends Metric { secondary: { label: string; value: number }[] }
export interface Freshness { last_update: string | null; live: boolean; sources_enabled: number; sources_failing: number }
export interface ActorRow { id: number; name: string; kind: string; path: string; severity: Severity; activity_score: number; score_components: Record<string, number>; campaign_count: number; malware_count: number; mitre_id: string | null }
export interface LatestReport { id: number; title: string; category: string; summary: string; severity: Severity; completed_at: string; verification_status: string; correlation_status: string }
export interface Dashboard {
  kpis: Record<"total_threats" | "critical_alerts" | "active_campaigns" | "new_cves" | "ransomware_groups", Metric>;
  summaries: Record<"cve" | "ransomware" | "phishing" | "cyber_attack", Summary>;
  distribution: { period: string; total: number; items: { key: string; label: string; count: number; pct: number }[] };
  top_actors: ActorRow[]; latest_reports: LatestReport[]; freshness: Freshness; generated_at: string;
}
export interface TrendPoint { t: string; cve: number; ransomware: number; phishing: number; cyber_attack: number }
export interface MapEvent { type: string; title: string; path: string; severity: Severity; observed_at: string; source: string; location_kind: string; verification: string | null }
export interface MapCountry { country: string; name: string; count: number; top_severity: Severity; severities: Record<string, number>; location_kinds: Record<string, number>; categories: Record<string, number>; events: MapEvent[] }
export interface MapData { start: string; end: string; located: number; without_location: number; location_kinds: Record<string, string>; countries: MapCountry[]; flows: MapFlows }
interface FlowItem { title: string; path: string; note: string; at?: string }
export interface MapFlows {
  claims: { group: string; path: string; group_total: number; to: string; to_name: string; count: number; last: string; items: FlowItem[] }[];
  targeting: { from: string; from_name: string; to: string; to_name: string; count: number; items: FlowItem[] }[];
}

export interface EvidenceLink { source: string; url: string; excerpt: string; published_at: string | null }
export interface Relationship { id: number; direction: "in" | "out"; rel_type: string; basis: string; basis_label: string; confidence: string; type: string; entity_id: number; title: string; path: string; severity: Severity; observed_at: string; evidence: EvidenceLink[] }
export interface IntelItem { id: number; type: string; title: string; path: string; severity: Severity; confidence: string; observed_at: string; source_key: string; source_url: string; [key: string]: unknown }
export interface Assessment { id: number; content: string; evidence: Evidence[]; validation: Validation; model: string; created_at: string }
export interface Guide {
  parts?: string[]; summary: string; related_note: string;
  sections: { title: string; note: string; items: { label: string; text: string }[] }[];
  actions: { priority: Severity; action: string; why: string }[];
  references: { label: string; url: string; note: string }[];
  related: { type: string; title: string; path: string; severity: Severity; note: string }[];
}
export interface IntelDetail extends IntelItem {
  guide: Guide;
  source_records: { source: string; source_name: string; external_id: string; url: string; first_seen: string; last_seen: string; payload: unknown }[];
  relationships: Relationship[]; assessments: Assessment[];
}

export interface Evidence { ref: string; type: string; id: number | null; title: string; source: string; url: string; path: string; published_at: string | null; severity: Severity; confidence: string; claim: string; facts: Record<string, unknown> }
export interface Validation { cited: string[]; invalid_citations: string[]; unsupported_identifiers: string[]; confidence: string }
export interface Step { tool: string; label: string; found: number }
export interface AnswerMeta {
  mode?: "ai" | "evidence_only"; language?: "en" | "id"; evidence?: Evidence[]; validation?: Validation; confidence?: string; limitations?: string[];
  related?: { title: string; path: string; type: string; severity: Severity }[]; model?: string | null; steps?: Step[];
  report?: { id: number; title: string; status: string };
}
export interface ChatMessage { id: number; role: "user" | "assistant"; content: string; meta: AnswerMeta; created_at?: string }

export interface ReportFile { format: string; filename: string; size: number; sha256: string }
export interface Report {
  id: number; title: string; category: string; category_label: string; status: "queued" | "running" | "completed" | "failed"; stage: string;
  stages: { name: string; detail: string; at: string }[]; summary: string; severity: Severity; verification_status: string; correlation_status: string;
  error: string | null; created_at: string; completed_at: string | null; created_by: string | null; files: ReportFile[];
}
export interface Finding { link?: { hops: number; path: LinkStep[] }; id: string; section: string; type: string; title: string; path: string; source: string; url: string; first_seen: string; last_updated: string; severity: Severity; confidence: string; claim: string; sentence?: string; description: string; validation_status: string; evidence: { source: string; url: string; retrieved_at: string }[]; relationships: { rel_type: string; title: string; basis: string; confidence: string }[] }
export interface LinkStep { from: string; from_type: string; rel: string; direction: "in" | "out"; to: string; to_type: string; basis: string; confidence: string; source: string; evidence_url: string }
export interface Investigation {
  subjects: { value: string; type: string; match: string; records: { type: string; title: string }[] }[];
  lookups: { source: string; subject: string; status: "found" | "not_found" | "error" | "skipped"; detail: string; url: string; at: string }[];
  linked: Record<string, { linked: number; shown: number }>;
  timeline: { date: string; event: string; title: string; finding: string }[];
}
/** One part of a dossier: the kind first, then its data. */
export type Block = ["h2" | "p" | "note", string] | ["ul" | "chips", string[]] | ["quote", string, string] | ["table", string[], string[][], number[]] | ["bars" | "donut", [string, number][], string] | ["flow", [string, string][], string];
export interface Dossier { name: string; kind: string; aliases: string[]; assessment: [string, string][]; kpis: [string, string][]; chapters: { title: string; blocks: Block[] }[]; references: { url: string; title: string }[] }
export interface ReportFull extends Report {
  config?: { customer_id?: number };
  content: {
    executive_summary: string; findings: Finding[]; recommendations: { priority: Severity; text: string; findings: string[] }[];
    risk: { finding: string; title: string; likelihood: string; basis: string; impact: string; risk: Severity }[];
    ai: { used: boolean; model?: string; text?: string; reason?: string }; sources: string[]; meta: { start: string; end: string };
    investigation?: Investigation; customer?: Pick<Investigation, "linked" | "timeline">; dossiers?: Dossier[];
  };
  validation: { status: string; checks: { name: string; passed: boolean; detail: string }[] };
}
export interface ReportMeta { categories: { key: string; label: string; label_id: string; sections: string[] }[]; investigation: { key: string; label: string }; customer: { key: string; label: string }; sections: string[]; stages: string[]; sources: { key: string; name: string }[] }

export interface Source {
  id: number; key: string; name: string; category: string; kind: string; description: string; homepage: string; license_note: string; endpoint: string;
  enabled: boolean; is_custom: boolean; auth_required: string; auth_status: string; api_key_hint: string | null; config: Record<string, string | boolean>;
  poll_minutes: number; status: string; setup_problem: string | null; record_count: number; last_attempt_at: string | null; last_success_at: string | null;
  last_failure_at: string | null; last_error: string | null; consecutive_failures: number; next_sync_at: string | null;
}
export interface Provider { id: number; name: string; kind: string; kind_label: string; endpoint: string; billing: string; enabled: boolean; api_key_hint: string | null; auth_status: string; status: string; last_check_at: string | null; last_error: string | null }
export interface AiModel { id: number; name: string; provider_id: number; provider: string; billing: string; version: string; context_window: number | null; capabilities: string[]; available: boolean; enabled: boolean; is_default: boolean; is_embedding: boolean; last_seen_at: string | null; pricing: { input_per_million: number; output_per_million: number; currency: string; effective_from: string } | null }
export interface AiSettings { enabled: boolean; default_model_id: number | null; temperature: number; max_output_tokens: number; context_window: number; timeout_seconds: number; system_instructions: string; routing: Record<string, number | null>; rag_enabled: boolean; rag_top_k: number; embedding_model_id: number | null }
export interface UsageGroup { name: string; billing: string; input: number; output: number; total: number; requests: number; cost: number }
export interface UsageSummary {
  requests: number; total_tokens: number; input_tokens: number; output_tokens: number; avg_tokens: number | null; input_cost: number | null; output_cost: number | null;
  total_cost: number | null; currency: string; estimated_requests: number; reported_requests: number; unpriced_requests: number; local_tokens: number; bucket: string;
  over_time: { t: string; input: number; output: number; requests: number; cost: number }[]; daily: UsagePeriod[]; weekly: UsagePeriod[]; monthly: UsagePeriod[];
  by_provider: UsageGroup[]; by_model: UsageGroup[]; by_user: UsageGroup[]; by_feature: UsageGroup[];
}
export interface UsagePeriod { t: string; tokens: number; cost: number }
export interface UsageRow { id: number; created_at: string; username: string; provider: string; model: string; feature: string; feature_label: string; request_id: string; input_tokens: number; output_tokens: number; total_tokens: number; usage_source: string; billing: string; cost: number | null; status: string; latency_ms: number; error?: string | null }
export interface Limit { id: number; scope: string; scope_value: string; period: string; max_tokens: number; action: string; thresholds: number[]; enabled: boolean; used: number | null; used_pct: number | null }
export interface PerfShape { requests: number; success: number; failed: number; timeout: number; blocked: number; success_rate: number | null; avg_ms: number | null; p50_ms: number | null; p95_ms: number | null }
export interface Performance extends PerfShape { models: (PerfShape & { provider: string; model: string })[]; errors: { error: string; count: number }[]; providers: Provider[]; model_availability: { model: string; provider: string; available: boolean; last_seen_at: string | null }[] }

export interface Health { status: string; problems: string[]; components: { name: string; status: string; detail: string; checked_at: string }[]; resources: { cpu_pct: number; memory_pct: number; storage_pct: number }; queue: { queued: number; running: number; failed_24h: number }; checked_at: string }
export interface Note { id: number; category: string; severity: Severity; title: string; body: string; link: string; created_at: string; read: boolean }
export interface GraphData { nodes: { id: string; type: string; entity_id: number; title: string; path: string; severity: Severity; level: number }[]; edges: { id: number; source: string; target: string; rel_type: string; confidence: string; basis: string; evidence: EvidenceLink[] }[]; truncated: boolean }

export interface AlertCounts { affected: number; check: number; critical: number; high: number; kev: number }
export interface Customer { id: number; name: string; note: string; assets: number; domains: number; lookalikes: number; alerts: AlertCounts; risk: { score: number; level: Severity; change: number | null; since: string | null } | null }
export interface AssetProduct { key: string; vendor: string; product: string; cves?: number }
export interface Asset {
  id: number; customer_id: number; name: string; model: string; version: string; products: AssetProduct[]; auto: boolean; version_note: string;
  scanned_at: string | null; alerts: AlertCounts; history_pending: boolean;
}
export interface ImportResult {
  saved: boolean; counts: { new: number; update: number; same: number; error: number };
  rows: { row: number; name: string; model: string; version: string; action: "new" | "update" | "same" | "error"; problem: string; warning: string; old_version: string | null; products: string[] }[];
}
export interface DomainFacts {
  ip?: string | null; country?: string | null;
  whois?: { error?: string; registrar?: string; registrar_country?: string; registrar_id?: string; abuse_email?: string; abuse_phone?: string; created?: string | null; updated?: string | null; expires?: string | null;
    status?: string[]; nameservers?: string[]; dnssec?: boolean | null; source?: string; server?: string; registrant?: { name?: string; organization?: string; email?: string; phone?: string; country?: string; region?: string } };
  dns?: { a: string[]; aaaa: string[]; ns: string[]; mx: string[]; spf: string; dmarc: string };
  hosting?: { asn?: string; network?: string; country?: string; owner?: string };
  web?: { status: number | null; final_status?: number; final_url?: string; hops?: { url: string; status: number }[]; server?: string; title?: string; error?: string; login?: boolean; parked?: boolean; official?: boolean; brand?: string[];
    certificate?: { issuer?: string; subject?: string; names?: string[]; from?: string; until?: string } };
}
export interface CustomerDomain {
  id: number; name: string; display: string; status: "pending" | "scanning" | "ok" | "error"; error: string; candidates: number; checked_at: string | null; profile: DomainFacts;
  counts: { registered: number; critical: number; high: number; medium: number; low: number; waiting: number };
}
export type LookalikeStatus = "open" | "acknowledged" | "takedown" | "safe";
export interface Lookalike {
  id: number; domain_id: number; domain: string; name: string; display: string; technique: string; risk: Severity | ""; reasons: string[]; status: LookalikeStatus; note: string; registered_at: string | null; expires_at: string | null;
  registrar: string; country: string | null; ip: string | null; http_status: number | null; final_status: number | null; title: string; mail: boolean; owner: string; first_seen: string; checked_at: string | null; gone_at: string | null;
  data?: DomainFacts; handled_by?: string | null; handled_at?: string | null;
}
export interface AssetAlert {
  id: number; customer_id: number; customer: string; asset_id: number | null; asset: string | null; model: string | null; version: string | null; type: string; title: string; path: string;
  state: "affected" | "check" | "mention" | "claim"; severity: Severity; is_kev: boolean; status: "open" | "acknowledged" | "resolved"; auto_closed: boolean;
  resolution: string; assigned_to: number | null; assignee: string | null; due_at: string | null; overdue: boolean;
  handled_by: string | null; handled_at: string | null; observed_at: string; created_at: string;
  detail: { why: string; product?: string; range?: string; fixed?: string[]; cvss?: number | null; epss?: number | null; exploit?: boolean; cves?: string[]; relation?: string; text?: string; victim?: string; verification?: string };
}
export interface AlertSummary { open: number; active: number; critical: number; kev: number; check: number; assets: number; overdue: number; mine: number }
export interface AlertEvent { id: number; kind: "change" | "note" | "file"; body: string; detail: { status?: string; resolution?: string; assignee?: string; due_at?: string }; username: string; filename: string | null; created_at: string }
export interface CustomerRisk {
  score: number | null; level: Severity | null; claimed: boolean; assets: { id: number; name: string; score: number; level: Severity }[]; history: { day: string; score: number }[];
  work: { active: number; overdue: number; assigned: number; resolved_90d: number; median_days: number | null };
}
export interface ChannelName { id: number; name: string; kind: "email" | "telegram"; customer_id: number | null }
