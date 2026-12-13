import type { ConnectionDetails } from "./connectionSignals";

export const CLIENT_TYPES = [
  "Phone", "Tablet", "Computer", "TV / console", "IoT / embedded",
  "Crawler / scraper", "Headless browser", "HTTP client", "Unknown",
] as const;
export type ClientType = typeof CLIENT_TYPES[number];

export type ConnectionObservation = Omit<ConnectionDetails, "sessionCookie"> & {
  id: string;
  at: number;
  auth: "Guest" | "Signed in" | "Unknown";
  networkRef: string;
  accountRef: string;
  city: string;
  region: string;
  addressFamily: string;
  hosting: boolean;
  verifiedBot: boolean;
  client: ClientType;
  hardware: string;
  software: string;
  system: string;
  architecture: string;
};

export type ConnectionEvent = ConnectionObservation & (
  | { event: "HTTP"; method: string; surface: string; status: number }
  | { event: "Joined" }
  | { event: "Left"; duration: number }
);

// Optional, one-time snapshots. Only live socket records may carry these fields.
export const SHARE_MS = 10 * 60_000;
export const MEMORY = [0.25, 0.5, 1, 2, 4, 8, 16, 32] as const;
export const DISPLAY = ["< 600", "600–1023", "1024–1439", "1440+"] as const;
export const SPEED = ["slow-2g", "2g", "3g", "4g"] as const;
export const ACCURACY = ["≤ 100 m", "≤ 1 km", "≤ 10 km", "> 10 km"] as const;

export type DeviceSnapshot = {
  threads: number | null;
  memory: typeof MEMORY[number] | null;
  touch: boolean | null;
  viewport: typeof DISPLAY[number] | null;
  speed: typeof SPEED[number] | null;
  saveData: boolean | null;
  secure: boolean;
  crypto: boolean;
  rtc: boolean;
  wasm: boolean;
};
export type SharedArea = { lat: number; lng: number; accuracy: typeof ACCURACY[number] };
export type SharedDetails = { device: DeviceSnapshot | null; area: SharedArea | null; at: number };
export type LiveConnection = ConnectionObservation & { event: "Live"; shared: SharedDetails | null };
export type AuditSnapshot = {
  live: LiveConnection[] | null;
  recent: ConnectionEvent[];
  incomplete: boolean;
  asOf: number;
};
