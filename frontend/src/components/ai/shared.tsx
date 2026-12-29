"use client";

import { t } from "@/lib/i18n";
import { useQuery } from "@tanstack/react-query";
import { get } from "@/lib/api";
import type { AiModel, AiSettings, Provider } from "@/lib/types";

export interface Kind { key: string; label: string; endpoint: string; billing: string }
export const useProviders = () => useQuery({ queryKey: ["ai-providers"], queryFn: () => get<{ items: Provider[]; kinds: Kind[] }>("/ai/providers") });
export const useModels = () => useQuery({ queryKey: ["ai-models"], queryFn: () => get<AiModel[]>("/ai/models") });
export const useAiSettings = () => useQuery({ queryKey: ["ai-settings"], queryFn: () => get<AiSettings>("/ai/settings") });
export const AI_KEYS = ["ai-providers", "ai-models", "ai-settings", "ai-status", "ai-rag", "ai-perf"];
export const isChat = (m: AiModel) => m.capabilities.includes("chat") || !m.capabilities.includes("embedding");
export const isEmbedding = (m: AiModel) => m.capabilities.includes("embedding");
export const billingLabel = (v: string) => (v === "local" ? t("Local") : t("External API"));
