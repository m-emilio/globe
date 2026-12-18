import React, { useEffect, useRef, useState } from "react";
import {
  appleTouchPicker, KEY_MATERIAL_MAX_CHARS, LOGIN_FILE_ACCEPT, pickerAccept,
  validateLoginKeyFile,
} from "./keyMaterial";
import {
  downloadPrivateKeyFile, downloadTextFile, formatFingerprint, publicFromPrivateKey,
  readKeyFile, shortFingerprint, type DeviceKeyRecord, type PublicIdentity,
} from "./pgpAuth";

export function PublicKeyActions({ identity }: { identity: PublicIdentity }) {
  const [message, setMessage] = useState("");
  const { fingerprint, publicKeyArmored } = identity;
  async function copy() {
    try {
      await navigator.clipboard.writeText(publicKeyArmored);
      setMessage("Public key copied.");
    } catch {
      setMessage("Select the public key text and copy it manually.");
    }
  }
  return (
    <>
      <div className="public-key-actions">
        <button type="button" onClick={() => downloadTextFile(
          `globe-public-${fingerprint.slice(0, 8)}.asc`, publicKeyArmored,
        )}>Download public .asc</button>
        <button type="button" onClick={() => void copy()}>Copy public key</button>
      </div>
      {message && <p className="auth-field-hint" role="status">{message}</p>}
    </>
  );
}

type RecoveryProps = {
  device: DeviceKeyRecord | null;
  onUse: (publicKey: string) => void;
  disabled: boolean;
};

// Unmount the form on close. Private text lives only in the input until read,
// never in React state, the registration field or the device vault.
export function PublicKeyRecovery(props: RecoveryProps) {
  const [open, setOpen] = useState(false);
  return (
    <details className="auth-key-tool" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Generate public key from private key</summary>
      {open && <RecoveryForm {...props} />}
    </details>
  );
}

function RecoveryForm({ device, onUse, disabled }: RecoveryProps) {
  const paste = useRef<HTMLTextAreaElement>(null);
  const output = useRef<HTMLDivElement>(null);
  const [identity, setIdentity] = useState<PublicIdentity | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (identity) output.current?.scrollIntoView({ block: "nearest" });
  }, [identity]);

  function resetResult() {
    setIdentity(null);
    setError("");
  }

  async function derive(source: File | "paste" | "device") {
    if (busy || disabled) return;
    resetResult();
    setBusy(true);
    let text = source === "paste" ? paste.current?.value ?? "" : "";
    if (paste.current) paste.current.value = "";
    try {
      if (source === "device") {
        text = device?.privateKeyArmored ?? "";
      } else if (source !== "paste") {
        const reason = validateLoginKeyFile(source);
        if (reason) throw new Error(reason);
        if (source.size > KEY_MATERIAL_MAX_CHARS) throw new Error("Key exceeds 512 KB.");
        text = await readKeyFile(source);
      }
      const result = await publicFromPrivateKey(text);
      if (source === "device" && result.public.fingerprint !== device?.fingerprint) {
        throw new Error("The stored key does not match the selected fingerprint.");
      }
      setIdentity(result.public);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read that key.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div aria-busy={busy}>
      <p className="auth-field-hint">
        Works with encrypted OpenPGP backups without a passphrase. Globe reads the
        key locally and discards the input. This does not import the key or sign you in.
      </p>
      {device && (
        <button className="auth-switch" type="button" disabled={busy || disabled}
          onClick={() => void derive("device")}>
          Use selected device key · {shortFingerprint(device.fingerprint)}
        </button>
      )}
      <label className="auth-field">
        <span>Choose an armored private key (.asc, .pgp, .gpg)</span>
        <input type="file" accept={pickerAccept(LOGIN_FILE_ACCEPT, appleTouchPicker())}
          disabled={busy || disabled} onChange={(e) => {
            const file = e.currentTarget.files?.[0];
            e.currentTarget.value = "";
            if (file) void derive(file);
          }} />
      </label>
      <label className="auth-field">
        <span>Or paste one OpenPGP private key</span>
        <textarea ref={paste} rows={3} autoComplete="off" autoCorrect="off"
          autoCapitalize="none" spellCheck={false} disabled={busy || disabled}
          maxLength={KEY_MATERIAL_MAX_CHARS + 1} onInput={resetResult}
          placeholder="-----BEGIN PGP PRIVATE KEY BLOCK-----" />
      </label>
      <div className="auth-modal-actions auth-row">
        <button type="button" disabled={busy || disabled} onClick={() => void derive("paste")}>
          {busy ? "Reading key…" : "Generate public key from paste"}
        </button>
      </div>
      {error && <div className="auth-inline-error" role="alert">{error}</div>}
      {identity && (
        <div className="auth-fp-block" ref={output}>
          <div role="status">Public key ready<br /><code>{formatFingerprint(identity.fingerprint)}</code></div>
          <label className="auth-field">
            <span>Public key</span>
            <textarea aria-label="Public key" rows={4} readOnly spellCheck={false} value={identity.publicKeyArmored} />
          </label>
          <p className="auth-field-hint">
            Check the fingerprint before sharing. Public keys may contain names and email addresses.
          </p>
          <PublicKeyActions identity={identity} />
          <button type="button" className="auth-switch" disabled={disabled}
            onClick={() => onUse(identity.publicKeyArmored)}>
            Fill registration with this public key
          </button>
        </div>
      )}
    </div>
  );
}

/** Export the selected device's original backup, preserving any passphrase. */
export function StoredKeyBackup({ device }: { device: DeviceKeyRecord }) {
  return (
    <details className="auth-key-tool" id="globe-device-export">
      <summary>Export stored private key</summary>
      <p className="auth-field-hint">
        {device.encrypted ? "This backup keeps its existing passphrase." :
          "This file is unencrypted. Anyone with it can sign in as you."} Keep it private.
      </p>
      <div className="auth-modal-actions">
        <button type="button" id="globe-device-export-key" onClick={() =>
          downloadPrivateKeyFile(device.privateKeyArmored,
            `globe-private-${device.fingerprint.slice(0, 8)}-${device.encrypted ? "encrypted" : "unencrypted"}.asc`)}>
          Download private .asc · {shortFingerprint(device.fingerprint)}
        </button>
      </div>
    </details>
  );
}
