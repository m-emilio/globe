import React, { useEffect, useState } from "react";
import { authFetch } from "./pgpAuth";

export function AdminBlueTeam({ elevated }: { elevated: boolean }) {
  const [open, setOpen] = useState<number | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    const now = Date.now();
    void authFetch("/api/admin/blue-team/overview?from=" + (now - 86_400_000) + "&to=" + now, { cache: "no-store" })
      .then(async (response) => {
        const data = await response.json() as { openAlerts?: { count: number }[]; message?: string };
        if (!response.ok) throw new Error(data.message || "Blue Team could not be loaded.");
        const count = (data.openAlerts ?? []).reduce((sum, row) => sum + row.count, 0);
        if (!cancelled) setOpen(count);
      })
      .catch((failure) => {
        if (!cancelled) setError(failure instanceof Error ? failure.message : "Blue Team could not be loaded.");
      });
    return () => { cancelled = true; };
  }, [elevated]);

  return (
    <section id="admin-blue-team" aria-label="Blue Team">
      <div className="auth-section-title">Blue Team</div>
      <p className="auth-modal-copy">
        <a href="/admin/blue-team">Open the SIEM</a>
        {open === null ? "" : open === 0 ? ". No open alerts in the last day." : ". " + open + " open alert" + (open === 1 ? "" : "s") + " in the last day."}
      </p>
      {error ? <p className="auth-error">{error}</p> : null}
      {!elevated ? <p className="auth-modal-copy">Unlock on this tab before using pause, case, or rule controls in the SIEM.</p> : null}
    </section>
  );
}
