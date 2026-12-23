import type { Severity, Status } from "./api";

export const SEVERITIES: Severity[] = ["critical", "high", "unrated", "medium", "low", "info"];
export const SEVERITY: Record<Severity, string> = {
  critical: "Critical", high: "High", unrated: "Not rated", medium: "Medium", low: "Low", info: "Limit",
};
export const STATUS: Record<Status, string> = {
  pending: "Waiting", running: "Running", passed: "No problems", findings: "Problems", partial: "Partly checked",
  not_needed: "Not needed here", unavailable: "Not checked", failed: "Failed", timed_out: "Took too long",
};
export const CONTROL: Record<string, string> = {
  threat: "Threat found", suspicious: "Suspicious", limit: "Limit reached", not_checked: "Not checked",
  passed: "Nothing found", not_needed: "Not needed here",
};
export const SKIPPED: Record<string, string> = {
  vendored: "in node_modules", binary: "images and other binary files", symlink: "symbolic links", submodule: "submodules",
  scanner_settings: "settings for a scanner", unsafe_path: "with an unsafe path", not_valid_on_windows: "with a name Windows cannot store",
  path_too_long: "with a path that is too long", name_clash: "with the same name as another file", not_plain_text: "text files that are not plain text",
  lfs_pointer: "stored in Git LFS", too_large: "too large", not_written: "blocked on this computer",
};
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
/** The colour of a number of points */
export const level = (points: number | null) => points === null ? "none" : points >= 80 ? "good" : points >= 60 ? "fair" : "bad";
