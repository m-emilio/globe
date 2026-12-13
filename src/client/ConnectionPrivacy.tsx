import React, { useEffect, useRef, useState } from "react";
import type PartySocket from "partysocket";
import { ACCURACY, DISPLAY, MEMORY, SHARE_MS, SPEED, type DeviceSnapshot, type SharedArea } from "../connectionAudit";

function snapshot(): DeviceSnapshot {
  const browser = navigator as Navigator & {
    deviceMemory?: number;
    connection?: { effectiveType?: string; saveData?: boolean };
  };
  const width = window.innerWidth;
  return {
    threads: browser.hardwareConcurrency || null,
    memory: MEMORY.find(m => m === browser.deviceMemory) ?? null,
    touch: typeof browser.maxTouchPoints === "number" ? browser.maxTouchPoints > 0 : null,
    viewport: width > 0 ? DISPLAY[width < 600 ? 0 : width < 1024 ? 1 : width < 1440 ? 2 : 3] : null,
    speed: SPEED.find(s => s === browser.connection?.effectiveType) ?? null,
    saveData: browser.connection?.saveData ?? null,
    secure: window.isSecureContext, crypto: !!window.crypto?.subtle,
    rtc: typeof RTCPeerConnection !== "undefined", wasm: typeof WebAssembly !== "undefined",
  };
}

// A separate user gesture is required even when map location was previously granted.
// Never send the original position, a saved address, or an unrounded accuracy value.
function getArea(): Promise<SharedArea> {
  return new Promise((resolve, reject) => {
    if (!navigator.geolocation) return reject();
    navigator.geolocation.getCurrentPosition(({ coords }) => {
      const { latitude, longitude, accuracy } = coords;
      if (![latitude, longitude, accuracy].every(Number.isFinite) || accuracy < 0) return reject();
      resolve({
        lat: Math.round(latitude * 10) / 10,
        lng: Math.round(longitude * 10) / 10,
        accuracy: ACCURACY[accuracy <= 100 ? 0 : accuracy <= 1000 ? 1 : accuracy <= 10000 ? 2 : 3],
      });
    }, reject, { enableHighAccuracy: true, maximumAge: 0, timeout: 15_000 });
  });
}

export function useConnectionPrivacy(socket: PartySocket, visible: boolean) {
  const [device, setDevice] = useState(false);
  const [area, setArea] = useState(false);
  const [shared, setShared] = useState("");
  const [status, setStatus] = useState("");
  const [pending, setPending] = useState(false);
  const [unconfirmed, setUnconfirmed] = useState(false);
  const generation = useRef(0);
  const timeout = useRef<number>();
  const expiry = useRef<number>();

  useEffect(() => {
    if (visible) return;
    generation.current++;
    setDevice(false);
    setArea(false);
    setPending(false);
    setStatus("");
  }, [visible]);

  useEffect(() => {
    const reset = () => {
      generation.current++;
      window.clearTimeout(timeout.current);
      window.clearTimeout(expiry.current);
      setPending(false);
      setUnconfirmed(false);
      setDevice(false);
      setArea(false);
      setShared("");
      setStatus("");
    };
    const receive = (event: MessageEvent) => {
      if (typeof event.data !== "string" || !event.data.includes('"audit-receipt"') || event.data.length > 256) return;
      let message;
      try { message = JSON.parse(event.data); } catch { return; }
      if (message?.type !== "audit-receipt") return;
      window.clearTimeout(timeout.current);
      window.clearTimeout(expiry.current);
      setPending(false);
      setUnconfirmed(false);
      setArea(false);
      setDevice(false);
      setShared([message.device && "device details", message.area && "approximate area"].filter(Boolean).join(" and "));
      setStatus(message.shared ? "" : "Shared details cleared.");
      if (message.shared) {
        expiry.current = window.setTimeout(() => {
          setShared("");
          setStatus("Snapshot expired.");
        }, SHARE_MS);
      }
    };
    socket.addEventListener("message", receive);
    socket.addEventListener("close", reset);
    return () => {
      generation.current++;
      window.clearTimeout(timeout.current);
      window.clearTimeout(expiry.current);
      socket.removeEventListener("message", receive);
      socket.removeEventListener("close", reset);
    };
  }, [socket]);

  const send = (message: object) => {
    if (socket.readyState !== WebSocket.OPEN) {
      setPending(false);
      setStatus("Wait for Globe to reconnect, then try again.");
      return;
    }
    try {
      socket.send(JSON.stringify(message));
      setUnconfirmed(true);
      setPending(true);
      setStatus("Waiting for confirmation…");
      window.clearTimeout(timeout.current);
      timeout.current = window.setTimeout(() => {
        setPending(false);
        setStatus("No confirmation received. Clear the snapshot or close this tab to end sharing.");
      }, 8_000);
    } catch {
      setPending(false);
      setStatus("Globe could not send this request.");
    }
  };

  const share = async () => {
    const current = ++generation.current;
    setPending(true);
    setStatus(area ? "Waiting for device location…" : "");
    try {
      const location = area ? await getArea() : null;
      if (generation.current !== current) return;
      send({ type: "audit-share", device: device ? snapshot() : null, area: location });
    } catch {
      if (generation.current !== current) return;
      setPending(false);
      setStatus("Device data unavailable or permission denied. Nothing was sent.");
    }
  };

  if (!visible) return null;
  const online = socket.readyState === WebSocket.OPEN && window.isSecureContext;
  return <details className="menu-section connection-privacy" open={!!shared || unconfirmed || !!status || undefined}>
    <summary>Connection privacy{shared && " · Shared"}</summary>
    <p>Globe keeps recent connection events for up to 24 hours, including client hints, network area,
      transport and hashed network or account references. Authorized admins can view these events.</p>
    <p>Optional snapshots are visible only to admins for up to 10 minutes or until disconnect.
      You can clear them early. They stay out of history. An open admin view may take up to 30 seconds to clear.</p>
    {shared && <p>Shared once · {shared}</p>}
    {shared || unconfirmed ? <button type="button" disabled={pending}
      onClick={() => send({ type: "audit-clear" })}>Clear shared details</button> :
      <>
        <label><input type="checkbox" checked={device} disabled={pending}
          onChange={e => setDevice(e.target.checked)} /> Device details</label>
        <p>Logical processors, approximate memory, viewport width range, touch, speed class, data saver and browser capabilities.</p>
        <label><input type="checkbox" checked={area} disabled={pending}
          onChange={e => setArea(e.target.checked)} /> Approximate area</label>
        <p>One location fix rounded to 0.1° with an accuracy range. Supported phones may combine GPS,
          Wi-Fi, LTE and Bluetooth through OS location services. The browser cannot identify the sources.</p>
        <button type="button" disabled={pending || (!device && !area) || !online}
          onClick={() => void share()}>Share once with admins</button>
        {!online && <p>Sharing needs a secure, live Globe connection.</p>}
      </>}
    {status && <p role="status">{status}</p>}
  </details>;
}
