/** In-memory elevation token so the login-log overlay can send it. */
let elevationToken = "";
const ELEVATION_STORAGE_KEY = "globe-admin-elevation";

export function rememberAdminElevation(token: string | null): void {
  elevationToken = token && /^[a-f0-9]{64}$/.test(token) ? token : "";
  try {
    if (elevationToken) sessionStorage.setItem(ELEVATION_STORAGE_KEY, JSON.stringify({ token: elevationToken }));
    else sessionStorage.removeItem(ELEVATION_STORAGE_KEY);
  } catch {
    // Private mode can block sessionStorage. This page still keeps the token in memory.
  }
}

export function adminElevationHeader(): Record<string, string> {
  return elevationToken ? { "x-admin-elevation": elevationToken } : {};
}
