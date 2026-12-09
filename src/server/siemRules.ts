/** Detection rules. Threshold checks are pure so tests can run them without the Durable Object. */

export type SiemRule = {
  id: string;
  title: string;
  severity: "medium" | "high" | "critical";
  technique: string;
  windowMin: number;
  threshold: number;
  summary: string;
};

export const SIEM_RULES: readonly SiemRule[] = [
  {
    id: "brute_force",
    title: "Auth brute force",
    severity: "high",
    technique: "T1110",
    windowMin: 10,
    threshold: 8,
    summary: "Eight or more failed sign-ins from one network hash in 10 minutes.",
  },
  {
    id: "credential_stuffing",
    title: "Credential stuffing",
    severity: "high",
    technique: "T1110.004",
    windowMin: 15,
    threshold: 5,
    summary: "Failed sign-ins for five or more accounts from one network hash in 15 minutes.",
  },
  {
    id: "distributed_account",
    title: "Distributed account failures",
    severity: "medium",
    technique: "T1110",
    windowMin: 15,
    threshold: 4,
    summary: "One account fails sign-in from four or more network hashes in 15 minutes.",
  },
  {
    id: "scanner_burst",
    title: "Scanner probe burst",
    severity: "medium",
    technique: "T1595.002",
    windowMin: 5,
    threshold: 6,
    summary: "Six or more probe paths from one network hash in 5 minutes.",
  },
  {
    id: "elevate_abuse",
    title: "Elevation abuse",
    severity: "high",
    technique: "T1078.004",
    windowMin: 15,
    threshold: 4,
    summary: "Four or more failed privilege elevations from one network hash in 15 minutes.",
  },
  {
    id: "admin_new_country",
    title: "Admin action from a new country",
    severity: "high",
    technique: "T1078",
    windowMin: 30 * 24 * 60,
    threshold: 1,
    summary: "An admin action arrives from a country that account has not used before.",
  },
  {
    id: "rate_limit_storm",
    title: "Rate-limit storm",
    severity: "medium",
    technique: "T1498",
    windowMin: 5,
    threshold: 30,
    summary: "Thirty or more rate-limit denials in 5 minutes.",
  },
  {
    id: "stripe_signature",
    title: "Stripe webhook signature failure",
    severity: "high",
    technique: "T1190",
    windowMin: 60,
    threshold: 1,
    summary: "A Stripe webhook failed signature verification.",
  },
  {
    id: "error_spike",
    title: "Server error spike",
    severity: "high",
    technique: "T1499",
    windowMin: 5,
    threshold: 20,
    summary: "Twenty or more HTTP 5xx responses in 5 minutes.",
  },
];

export function siemRule(id: string): SiemRule | null {
  return SIEM_RULES.find((rule) => rule.id === id) ?? null;
}

export type RuleStats = {
  count: number;
  distinctAccounts: number;
  distinctNetworks: number;
  priorCountries: string[];
  country: string;
};

export function ruleHits(id: string, stats: RuleStats): boolean {
  const rule = siemRule(id);
  if (!rule) return false;
  if (id === "credential_stuffing") return stats.distinctAccounts >= rule.threshold;
  if (id === "distributed_account") return stats.distinctNetworks >= rule.threshold;
  if (id === "admin_new_country") {
    return stats.priorCountries.length > 0 && !stats.priorCountries.includes(stats.country) && Boolean(stats.country);
  }
  return stats.count >= rule.threshold;
}

export function rulesForEvent(event: { category: string; outcome: string; action: string; status: number }): string[] {
  const ids: string[] = [];
  if (event.category === "auth" && event.outcome === "fail") {
    ids.push("brute_force", "credential_stuffing");
    if (event.action) ids.push("distributed_account");
  }
  if (event.category === "probe") ids.push("scanner_burst");
  if (event.category === "admin" && event.action === "elevate_failed") ids.push("elevate_abuse");
  if (event.category === "admin" && event.outcome === "ok") ids.push("admin_new_country");
  if (event.category === "rate_limit") ids.push("rate_limit_storm");
  if (event.category === "billing" && event.outcome === "fail") ids.push("stripe_signature");
  if (event.status >= 500) ids.push("error_spike");
  return ids;
}
