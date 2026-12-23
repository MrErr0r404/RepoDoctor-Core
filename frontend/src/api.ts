export type Severity = "critical" | "high" | "unrated" | "medium" | "low" | "info";
export type State = "waiting" | "running" | "completed" | "failed" | "cancelled";
export type Status = "pending" | "running" | "passed" | "findings" | "partial" | "not_needed" | "unavailable" | "failed" | "timed_out";
export type Counts = Partial<Record<Severity, number>>;

export interface Finding {
  id: string; check: string; rule: string; title: string; severity: Severity; message: string; fix: string;
  path: string | null; line: number | null; github: string | null; help: string | null;
  excerpt: { line: number; marked: boolean; text: string }[] | null;
  details: { fixed?: string | null; ids?: string[] };
}
export interface Check {
  key: string; label: string; tool: string; version: string | null; status: Status; reason: string | null;
  eligible: number; analysed: number; found: number; notes: string[];
}
export interface Area {
  key: string; name: string; weight: number; points: number | null; partial: boolean; needed: boolean;
  items: { text: string; ok: boolean }[];
}
export interface Report {
  branch: string; commit: string; verdict: string; seconds: number; files: number; total: number; excerpts: boolean;
  score: { total: number | null; reason: string | null; areas: Area[] };
  safety: { status: string; controls: { key: string; label: string; status: string; gap: string | null }[] };
  checks: Check[]; findings: Finding[]; counts: Counts;
  languages: [string, number][]; skipped: [string, number][];
}
export interface ScanRow {
  id: number; owner: string; repo: string; state: State; created: string; finished: string | null; score: number | null;
}
export interface Scan extends ScanRow {
  asked_branch: string | null; error: string | null; report: Report | null;
  progress?: { stage: string; checks: { key: string; label: string; status: Status; found: number }[] };
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  let reply: Response;
  try {
    reply = await fetch(path, {
      method,
      headers: { "X-RepoDoctor": "1", ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError("RepoDoctor does not answer. Check that its window is still open.", 0);
  }
  if (reply.status === 204) return undefined as T;
  const data = await reply.json().catch(() => null);
  if (!reply.ok) throw new ApiError(data?.error ?? "Something went wrong. Try again.", reply.status);
  return data as T;
}

export const active = (state: State) => state === "waiting" || state === "running";
