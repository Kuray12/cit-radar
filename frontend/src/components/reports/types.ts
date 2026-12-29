import type { ReportConfig } from "./report-form";

export interface Template { id: number; key: string; name: string; description: string; sections: string[]; defaults: Partial<ReportConfig> & { category?: string; window_days?: number }; is_system: boolean }
export interface Schedule { id: number; name: string; category: string; category_label: string; cron: string; timezone: string; window_days: number; enabled: boolean; config: ReportConfig; next_run_at: string | null; last_run_at: string | null; last_status: string | null; customer_id: number | null; channels: number[] }
