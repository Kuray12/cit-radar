"use client";

import { ts } from "./i18n";

let csrf = "";
export const setCsrf = (token: string) => { csrf = token; };

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export type Query = Record<string, string | number | boolean | string[] | null | undefined>;

export function qs(query: Query = {}): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (Array.isArray(v)) v.forEach((x) => p.append(k, x));
    else if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const url = (path: string, query?: Query) => `/api/v1${path}${qs(query)}`;

async function failure(res: Response): Promise<ApiError> {
  let message = ts(`The request failed (HTTP ${res.status})`);
  try {
    const body = (await res.json()) as { detail?: unknown };
    if (typeof body.detail === "string") message = ts(body.detail);
  } catch { /* the body is not JSON */ }
  if (res.status === 401 && !location.pathname.startsWith("/login")) {
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- a full load drops all cached data
    location.assign(`/login?next=${encodeURIComponent(location.pathname + location.search)}`);
  }
  return new ApiError(res.status, message);
}

export async function send(method: string, path: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  let res: Response;
  try {
    res = await fetch(url(path), { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, ts("Cannot reach the server. Check your connection."));
  }
  if (!res.ok) throw await failure(res);
  return res;
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await send(method, path, body);
  return (res.status === 204 ? undefined : await res.json()) as T;
}
export const get = <T,>(path: string, query?: Query) => api<T>("GET", path + qs(query));

/** Send a file and read the JSON answer. */
export async function sendFile<T>(path: string, file: File, query: Query = {}): Promise<T> {
  const res = await fetch(url(path, { ...query, name: file.name }), { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-CSRF-Token": csrf }, credentials: "same-origin", body: file });
  if (!res.ok) throw await failure(res);
  return (await res.json()) as T;
}

/** Send a file as it is. */
export async function upload(path: string, file: File): Promise<void> {
  const res = await fetch(url(path, { name: file.name }), { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-CSRF-Token": csrf }, credentials: "same-origin", body: file });
  if (!res.ok) throw await failure(res);
}

/** Read server-sent events from a POST request. */
export async function stream(path: string, body: unknown, onEvent: (event: string, data: unknown) => void): Promise<void> {
  const res = await send("POST", path, body);
  const reader = res.body?.pipeThrough(new TextDecoderStream()).getReader();
  if (!reader) return;
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += value;
    let end: number;
    while ((end = buffer.indexOf("\n\n")) >= 0) {
      const block = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      const event = /^event: (.*)$/m.exec(block)?.[1] ?? "message";
      const data = /^data: (.*)$/m.exec(block)?.[1];
      if (data) onEvent(event, JSON.parse(data));
    }
  }
}
