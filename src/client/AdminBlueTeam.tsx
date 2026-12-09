import React, { useEffect, useState } from "react";
import { adminElevationHeader } from "./adminElevation";
import { authFetch } from "./pgpAuth";

type Group = {
  network: string;
  kind: string;
  path: string;
  count: number;
  lastAt: number;
  status: number;
};
type Hold = { network: string; until: number | null; source: "blue" | "automatic" };
type Snapshot = { pepper: string; groups: Group[] | null; holds: Hold[] | null };

function shortHash(hash: string): string {
  return /^[a-f0-9]{64}$/.test(hash) ? hash.slice(0, 12) : "unavailable";
}

async function blueTeam<T>(method: "GET" | "POST", body?: Record<string, unknown>): Promise<T> {
  const response = await authFetch("/api/admin/blue-team", {
    method,
    headers: {
      ...(method === "POST" ? adminElevationHeader() : {}),
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.message || "Blue Team request returned HTTP " + response.status + ".");
  return data as T;
}

export function AdminBlueTeam({ elevated }: { elevated: boolean }) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    void blueTeam<Snapshot>("GET")
      .then((data) => { if (!cancelled) { setSnapshot(data); setError(""); } })
      .catch((failure) => {
        if (!cancelled) setError(failure instanceof Error ? failure.message : "Blue Team signals could not be loaded.");
      });
    return () => { cancelled = true; };
  }, [elevated, notice]);

  async function pause(network: string, minutes: number) {
    if (!elevated || busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const data = await blueTeam<{ auditRecorded: boolean }>("POST", { action: "hold", network, minutes });
      setNotice("Sign-in pause stored for " + minutes + " minutes." + (data.auditRecorded ? "" : " Audit receipt unavailable."));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "The sign-in pause was not stored.");
    } finally {
      setBusy(false);
    }
  }

  const groups = (snapshot?.groups ?? []).filter((group) => /^[a-f0-9]{64}$/.test(group.network)).slice(0, 8);

  return (
    <section id="admin-blue-team" aria-label="Blue Team">
      <div className="auth-section-title">Blue Team</div>
      <p className="auth-modal-copy">
        <a href="/admin/blue-team">Open the Blue Team console</a> on this tab after unlocking so the
        pause controls there can use this elevation token. Pauses apply to sign-in only.
      </p>
      {error ? <p className="auth-error">{error}</p> : null}
      {notice ? <p className="auth-inline-ok">{notice}</p> : null}
      {snapshot?.pepper !== "set" ? (
        <p className="auth-modal-copy">Network hashes are unavailable until LOG_HASH_PEPPER is a 64-character hex secret.</p>
      ) : null}
      {groups.length === 0 ? <p className="auth-modal-copy">No hashed networks in the current detection window.</p> : (
        <div className="admin-audit-list">
          {groups.map((group) => (
            <div key={group.kind + group.path + group.network + group.lastAt} className="admin-audit-row">
              <strong>{group.kind}</strong>
              <code>{group.path}</code>
              <code>{shortHash(group.network)}</code>
              <em>{group.count} in this window</em>
              <button type="button" disabled={!elevated || busy} onClick={() => void pause(group.network, 15)}>
                Pause sign-in 15 min
              </button>
            </div>
          ))}
        </div>
      )}
      {!elevated ? <p className="auth-modal-copy">Unlock privileges to pause a network hash.</p> : null}
    </section>
  );
}
