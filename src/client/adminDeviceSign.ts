/**
 * Admin elevation and unlimited-key statements are signed by the key on this device.
 * A 64-hex fingerprint is not enough to choose post-quantum signing: OpenPGP v6
 * keys, including NIST P-521, also use a 64-hex fingerprint.
 */

function normalizeAccountFingerprint(value: string): string {
  const hex = value.replace(/[\s:]/g, "").toLowerCase();
  return /^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(hex) ? hex : "";
}

export async function signAdminStatement(
  fingerprint: string,
  message: string,
  passphrase?: string,
): Promise<{ pqcSignature: string } | { signatureArmored: string }> {
  const fp = normalizeAccountFingerprint(fingerprint);
  if (!fp) throw new Error("This account fingerprint cannot sign an admin challenge.");

  const { listMlDsaDeviceKeys, signStoredPqcMessage } = await import("./mlDsa");
  const pqc = (await listMlDsaDeviceKeys()).some((row) => row.fingerprint === fp);
  if (pqc) return { pqcSignature: await signStoredPqcMessage(fp, message) };

  const { getDeviceKey, getPreferredDeviceKey, signChallenge } = await import("./pgpAuth");
  const device = (await getDeviceKey(fp)) || (await getPreferredDeviceKey());
  if (!device) {
    throw new Error("No device private key on this browser for your admin fingerprint. Import the key onto this device first.");
  }
  if (device.fingerprint.replace(/[\s:]/g, "").toLowerCase() !== fp) {
    throw new Error("Device key fingerprint does not match the signed-in admin account.");
  }
  if (device.encrypted && !passphrase) {
    throw new Error("This OpenPGP key is encrypted. Enter its passphrase, then try again.");
  }
  return {
    signatureArmored: await signChallenge(
      message,
      device.privateKeyArmored,
      device.encrypted ? passphrase : undefined,
    ),
  };
}
