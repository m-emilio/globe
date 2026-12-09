import {
  BLUE_TEAM_API,
  DEFENSE_RETENTION_MS,
  DEFENSE_WINDOW_MS,
  HOLD_MINUTES,
  ownWorkerHeaderNote,
  shortHash,
  type DefenseGroup,
  type LiveHeaderFlags,
} from "./blueTeamModel";
import { purpleTeamPage } from "./purpleTeamPage";
import { escapeHtml, showChecks, type ToolFinding } from "./purpleTeamTools";
import { RECON_PATH } from "./purpleTeamRecon";
import { OPERATIONS_PATH, PURPLE_TEAM_ROOT } from "./securityOperationsModel";

export type BlueAuditRow = {
  at: string;
  action: string;
  ok: boolean;
  detail: string;
  network: string;
};

export type BlueReconRow = {
  host: string;
  at: string;
  grade: string;
  score: number;
  findings: { id: string; severity: string; title: string; action: string; evidence: string }[];
};

export type BlueHoldRow = {
  network: string;
  until: number | null;
  source: "blue" | "automatic";
};

export type BlueTeamView = {
  checkedAt: string;
  pepper: "unset" | "set" | "malformed";
  posture: ToolFinding[];
  live: LiveHeaderFlags | null;
  groups: DefenseGroup[] | null;
  audits: BlueAuditRow[] | null;
  recon: BlueReconRow[] | null;
  holds: BlueHoldRow[] | null;
  notice?: string;
};

const KIND_LABEL: Record<string, string> = {
  auth_failure: "Auth failure",
  rate_limit: "Rate limit",
  limiter: "Limiter",
  elevate: "Elevate",
  probe: "Probe",
};

function stamp(iso: string): string {
  const safe = escapeHtml(iso);
  return `<time datetime="${safe}">${escapeHtml(iso.replace("T", " ").slice(0, 19))} UTC</time>`;
}

function actionButtons(network: string, release: boolean): string {
  if (!/^[a-f0-9]{64}$/.test(network)) return "";
  const hold = HOLD_MINUTES.map((minutes) =>
    `<button type="button" data-blue-action="hold" data-network="${network}" data-minutes="${minutes}">Pause sign-in ${minutes} min</button>`,
  ).join("");
  const clear = release
    ? `<button type="button" class="secondary" data-blue-action="release" data-network="${network}">Lift pause</button>`
    : "";
  return `<div class="controls">${hold}${clear}</div>`;
}

function renderGroups(groups: DefenseGroup[] | null): string {
  if (groups === null) return "<p>Detection storage is unavailable.</p>";
  if (!groups.length) return "<p>No auth failures, limiter denials, or probe requests are retained.</p>";
  const rows = groups.map((group) => `<tr>
    <td>${stamp(new Date(group.lastAt).toISOString())}</td>
    <td>${escapeHtml(KIND_LABEL[group.kind] ?? group.kind)}</td>
    <td><code>${escapeHtml(group.path)}</code></td>
    <td><code>${escapeHtml(shortHash(group.network))}</code></td>
    <td>${group.count}</td>
    <td>${group.status}</td>
    <td>${actionButtons(group.network, false)}</td>
  </tr>`).join("");
  return `<div class="table-wrap"><table>
    <thead><tr><th>Latest</th><th>Kind</th><th>Path</th><th>Network</th><th>Count</th><th>Status</th><th>Sign-in pause</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>
  <p class="small">Counts are real events in a ${DEFENSE_WINDOW_MS / 60_000}-minute window. Probe and limiter rows are kept ${DEFENSE_RETENTION_MS / 86_400_000} days. Auth failures and elevate attempts come from the sealed login and audit logs.</p>`;
}

function renderAudits(audits: BlueAuditRow[] | null): string {
  if (audits === null) return "<p>The audit log could not be read.</p>";
  if (!audits.length) return "<p>No elevate, delete-user, membership, or recon events in the latest sealed audit sample.</p>";
  return `<ul class="rows">${audits.map((row) => `<li>
    <div class="controls"><strong>${escapeHtml(row.action)}</strong>
      <span class="status ${row.ok ? "pass" : "review"}">${row.ok ? "Recorded" : "Denied"}</span></div>
    <p>${escapeHtml(row.detail || "No detail stored.")}</p>
    <p class="small">${stamp(row.at)} · network <code>${escapeHtml(shortHash(row.network))}</code></p>
  </li>`).join("")}</ul>`;
}

function renderRecon(recon: BlueReconRow[] | null, live: LiveHeaderFlags | null): string {
  if (recon === null) return "<p>Saved Red Team snapshots could not be read.</p>";
  if (!recon.length) {
    return `<p>No saved Red Team snapshots. Run Red Team Recon and choose Save domain snapshot to map findings to remediation here.</p>
      <p><a href="${RECON_PATH}">Open Red Team Recon</a></p>`;
  }
  return recon.map((row) => {
    const findings = row.findings.length
      ? `<ul class="rows">${row.findings.map((finding) => {
        const note = ownWorkerHeaderNote(finding.id, live);
        return `<li>
          <div class="controls"><strong>${escapeHtml(finding.title)}</strong>
            <span class="status review">${escapeHtml(finding.severity)}</span></div>
          <p>${escapeHtml(finding.evidence)}</p>
          <p><strong>Remediation.</strong> ${escapeHtml(finding.action)}</p>
          ${note ? `<p class="small">${escapeHtml(note)}</p>` : ""}
        </li>`;
      }).join("")}</ul>`
      : "<p>The saved snapshot has no non-info findings.</p>";
    return `<section class="panel">
      <div class="heading"><h3>${escapeHtml(row.host)}</h3>
        <span class="status">Grade ${escapeHtml(row.grade)} · ${row.score}/100</span></div>
      <p class="small">Saved ${stamp(row.at)} · <a href="${RECON_PATH}?t=${encodeURIComponent(row.host)}">Open this snapshot</a></p>
      ${findings}
    </section>`;
  }).join("");
}

function renderHolds(holds: BlueHoldRow[] | null): string {
  if (holds === null) return "<p>Sign-in pauses could not be read.</p>";
  if (!holds.length) return "<p>No sign-in pauses are stored.</p>";
  return `<ul class="rows">${holds.map((hold) => {
    const until = hold.until ? " · until " + stamp(new Date(hold.until).toISOString()) : " · expiry is the KV record TTL";
    const source = hold.source === "blue" ? "Operator pause" : "Repeated sign-in failures";
    return `<li>
      <div class="controls"><strong>${escapeHtml(source)}</strong> <code>${escapeHtml(shortHash(hold.network))}</code></div>
      <p class="small">Applies to sign-in routes only${until}.</p>
      ${actionButtons(hold.network, true)}
    </li>`;
  }).join("")}</ul>`;
}

export function blueTeamJson(view: BlueTeamView): {
  pepper: BlueTeamView["pepper"];
  groups: DefenseGroup[] | null;
  holds: BlueHoldRow[] | null;
} {
  return {
    pepper: view.pepper,
    groups: view.groups,
    holds: view.holds,
  };
}

export function blueTeamPage(view: BlueTeamView, applySecurityHeaders: (headers: Headers) => void): Response {
  const pepperNote = view.pepper === "set" ? ""
    : `<p class="notice">LOG_HASH_PEPPER is ${view.pepper === "malformed" ? "set but is not 64 hex characters" : "not set"}. New events are stored without a network hash, so they cannot be paused from here.</p>`;
  const content = `
    ${view.notice ? `<p class="notice" role="status">${escapeHtml(view.notice)}</p>` : ""}
    <p>Defensive view of this Worker. Checked ${stamp(view.checkedAt)}. Network addresses are not shown. A sign-in pause uses the existing auth-ban record and applies only to sign-in routes.</p>
    <p id="blue-action-status" class="notice" role="status">Pause controls use the elevation token from Admin on this tab. Open this page from Admin after unlocking. A separate tab does not receive it.</p>
    <section class="panel" aria-labelledby="posture-title">
      <h2 id="posture-title">Security posture</h2>
      <p class="small">HEAD / inside this Worker, plus binding and secret names. Secret values are not read into the page.</p>
      ${showChecks(view.posture)}
    </section>
    <section class="panel" id="detection" aria-labelledby="detection-title">
      <h2 id="detection-title">Detection</h2>
      ${pepperNote}
      ${renderGroups(view.groups)}
    </section>
    <section class="panel" aria-labelledby="audit-title">
      <h2 id="audit-title">Privileged audit</h2>
      <p class="small">Elevate, delete-user, admin membership, and recon runs from the latest sealed audit sample.</p>
      ${renderAudits(view.audits)}
    </section>
    <section class="panel" aria-labelledby="map-title">
      <h2 id="map-title">Red to blue</h2>
      <p class="small">Findings already stored by Red Team Recon. Remediation text is the finding's recorded action.</p>
      ${renderRecon(view.recon, view.live)}
    </section>
    <section class="panel" id="response" aria-labelledby="response-title">
      <h2 id="response-title">Sign-in pauses</h2>
      <p class="small">Same KV record as an automatic pause after repeated sign-in failures. Other routes are unchanged.</p>
      ${renderHolds(view.holds)}
    </section>`;
  return purpleTeamPage({
    title: "Blue Team",
    theme: "blue",
    scriptSrc: "/blue-team.js?v=1",
    navigation: `<a href="${PURPLE_TEAM_ROOT}">Purple Team</a><a href="${RECON_PATH}">Red Team</a><a href="${OPERATIONS_PATH}">Globe operations</a><a href="${BLUE_TEAM_API}">Signals JSON</a>`,
    content,
  }, applySecurityHeaders);
}
