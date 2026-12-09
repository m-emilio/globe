import { sessionCookie } from "./auth";
import {
  bindingReport,
  compatibilityPosture,
  DEFENSE_RETENTION_MS,
  eventsFromAudits,
  eventsFromLogins,
  groupDefenseEvents,
  holdMinutes,
  hostExposure,
  inventoryFindings,
  isPrivilegedAudit,
  liveHeaderFlags,
  networkHashOk,
  secretReport,
  versionHeaderFinding,
  type DefenseEvent,
  type LiveHeaderFlags,
} from "./blueTeamModel";
import { blueTeamPage, type BlueAuditRow, type BlueReconRow, type BlueTeamView } from "./blueTeamPage";
import { holdSignIn, listSignInHolds, readDefenseSignals, releaseSignIn } from "./blueTeamSignals";
import { globeHeaderFindings } from "./globeHeaderFindings";
import { purpleTeamDirectory, purpleTeamHost, type PurpleTeamBindings } from "./purpleTeamDirectory";
import type { PublicLoginAttempt } from "./loginLog";
import type { PublicAudit } from "./admin";
import { assessRed } from "./redTeamRecon";
import type { ToolFinding } from "./purpleTeamTools";

export type BlueDispatch = (request: Request) => Promise<Response>;

type BlueEnv = {
  BILLING_KV?: KVNamespace;
  LOG_HASH_PEPPER?: string;
} & Partial<PurpleTeamBindings>;

function pepperState(env: object): BlueTeamView["pepper"] {
  return secretReport(env).find((row) => row.name === "LOG_HASH_PEPPER")?.state ?? "unset";
}

async function headerPosture(
  request: Request,
  dispatch: BlueDispatch,
): Promise<{ findings: ToolFinding[]; live: LiveHeaderFlags | null }> {
  try {
    const response = await dispatch(new Request(new URL("/", request.url), { method: "HEAD" }));
    const live = liveHeaderFlags(response.headers);
    const findings = [
      ...globeHeaderFindings(response.headers, sessionCookie("blue-team-check", request)),
      versionHeaderFinding(live),
    ];
    await response.body?.cancel();
    return { findings, live };
  } catch {
    return {
      findings: [{
        check: "Globe security headers",
        status: "unknown",
        evidence: "HEAD / did not return a response inside the Worker.",
      }],
      live: null,
    };
  }
}

async function savedRecon(env: BlueEnv): Promise<BlueReconRow[] | null> {
  if (!env.PURPLE_TEAM_DIRECTORY || !env.PURPLE_TEAM_HOSTS) return null;
  try {
    const hosts = await purpleTeamDirectory(env as PurpleTeamBindings).recentReconHosts();
    const rows: BlueReconRow[] = [];
    for (const host of hosts.slice(0, 4)) {
      try {
        const history = await purpleTeamHost(env as PurpleTeamBindings, "recon:" + host).reconHistory();
        const selected = history.selected;
        if (!selected) continue;
        const extras = selected.results.red ?? {};
        const assessment = assessRed(host, selected.results, extras, selected.at);
        rows.push({
          host,
          at: selected.at,
          grade: assessment.summary.grade,
          score: assessment.summary.score,
          findings: assessment.findings
            .filter((finding) => finding.severity !== "info")
            .slice(0, 8)
            .map((finding) => ({
              id: finding.id,
              severity: finding.severity,
              title: finding.title,
              action: finding.action,
              evidence: finding.evidence.slice(0, 500),
            })),
        });
      } catch {
        // One saved host can fail without hiding the others.
      }
    }
    return rows;
  } catch {
    return null;
  }
}

export async function loadBlueTeam(input: {
  request: Request;
  env: BlueEnv;
  dispatch: BlueDispatch;
  logins: PublicLoginAttempt[] | null;
  audits: PublicAudit[] | null;
  includePosture: boolean;
  includeRecon: boolean;
}): Promise<BlueTeamView> {
  const now = Date.now();
  const signals = await readDefenseSignals(input.env, now - DEFENSE_RETENTION_MS);
  const holds = await listSignInHolds(input.env);
  const events: DefenseEvent[] = [
    ...(input.logins ? eventsFromLogins(input.logins) : []),
    ...(input.audits ? eventsFromAudits(input.audits) : []),
    ...(signals ?? []),
  ];
  const postureLive = input.includePosture
    ? await headerPosture(input.request, input.dispatch)
    : { findings: [], live: null };
  const host = hostExposure(new URL(input.request.url).host);
  const posture = input.includePosture
    ? [
      ...postureLive.findings,
      host,
      compatibilityPosture(now),
      ...inventoryFindings(bindingReport(input.env), secretReport(input.env)),
    ]
    : [];
  const audits: BlueAuditRow[] | null = input.audits
    ? input.audits.filter((row) => isPrivilegedAudit(row.action)).map((row) => ({
      at: row.at,
      action: row.action,
      ok: row.ok,
      detail: row.detail,
      network: row.networkHash,
    }))
    : null;
  return {
    checkedAt: new Date(now).toISOString(),
    pepper: pepperState(input.env),
    posture,
    live: postureLive.live,
    groups: signals === null && input.logins === null && input.audits === null
      ? null
      : groupDefenseEvents(events, now),
    audits,
    recon: input.includeRecon ? await savedRecon(input.env) : [],
    holds,
    notice: signals === null
      ? "Probe and limiter storage is unavailable. Auth failures and elevate attempts still come from the sealed logs."
      : undefined,
  };
}

export type BlueActionResult =
  | { ok: true; action: "hold" | "release"; minutes: number | null; auditAction: string; detail: string }
  | { ok: false; status: number; error: string; message: string };

export async function applyBlueTeamAction(env: BlueEnv, body: unknown): Promise<BlueActionResult> {
  const record = body && typeof body === "object" ? body as { action?: unknown; network?: unknown; minutes?: unknown } : {};
  if (!networkHashOk(record.network)) {
    return { ok: false, status: 400, error: "invalid_network", message: "A 64-character network hash is required." };
  }
  if (record.action === "release") {
    const removed = await releaseSignIn(env, record.network);
    if (!removed) return { ok: false, status: 503, error: "hold_unavailable", message: "The sign-in pause could not be cleared." };
    return {
      ok: true,
      action: "release",
      minutes: null,
      auditAction: "blue_release",
      detail: "lift " + record.network.slice(0, 12),
    };
  }
  const minutes = holdMinutes(record.minutes);
  if (record.action !== "hold" || !minutes) {
    return { ok: false, status: 400, error: "invalid_action", message: "Use hold for 15, 30, or 60 minutes, or release." };
  }
  const saved = await holdSignIn(env, record.network, minutes);
  if (!saved) return { ok: false, status: 503, error: "hold_unavailable", message: "The sign-in pause could not be stored." };
  return {
    ok: true,
    action: "hold",
    minutes,
    auditAction: "blue_hold",
    detail: minutes + "m " + record.network.slice(0, 12),
  };
}

export function renderBlueTeam(view: BlueTeamView, applySecurityHeaders: (headers: Headers) => void): Response {
  return blueTeamPage(view, applySecurityHeaders);
}
