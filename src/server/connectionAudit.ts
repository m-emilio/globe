import {
  ACCURACY, DISPLAY, MEMORY, SPEED, type ClientType, type ConnectionObservation,
  type DeviceSnapshot, type SharedArea, type SharedDetails,
} from "../connectionAudit";
import { getCloudflareClientIp, limitApiText, readConnectionMetadata } from "./connectionMetadata";
import { accountHash, networkHash, readLogPepper } from "./pqcLogHash";

// Only return known product names and major versions. Raw user agents can contain
// emails, URLs, serial numbers and secrets. A User-Agent is never proof of identity.
const products: [RegExp, string, ClientType?][] = [
  [/\bgooglebot(?:-image)?(?:\/(\d{1,3}))?/i, "Googlebot", "Crawler / scraper"],
  [/\bbingbot(?:\/(\d{1,3}))?/i, "Bingbot", "Crawler / scraper"],
  [/\bGPTBot(?:\/(\d{1,3}))?/i, "GPTBot", "Crawler / scraper"],
  [/\bScrapy(?:\/(\d{1,3}))?/i, "Scrapy", "Crawler / scraper"],
  [/\bHeadlessChrome\/(\d{1,3})/i, "Headless Chrome", "Headless browser"],
  [/(?:bot\b|spider|crawler|scraper|facebookexternalhit|slurp)/i, "Crawler", "Crawler / scraper"],
  [/\besp32\b|espressif|ESP-IDF/i, "Espressif", "IoT / embedded"],
  [/\besp8266\b/i, "ESP8266", "IoT / embedded"],
  [/arduino/i, "Arduino", "IoT / embedded"],
  [/\bmicropython\b/i, "MicroPython", "IoT / embedded"],
  [/\bTasmota\b/i, "Tasmota", "IoT / embedded"],
  [/\b(?:iot|mqtt|zigbee|esphttpclient)\b/i, "Embedded client", "IoT / embedded"],
  [/\bcurl\/(\d{1,3})/i, "curl", "HTTP client"],
  [/\bwget\/(\d{1,3})/i, "Wget", "HTTP client"],
  [/python-requests\/(\d{1,3})/i, "Python Requests", "HTTP client"],
  [/python-httpx\/(\d{1,3})/i, "Python HTTPX", "HTTP client"],
  [/aiohttp\/(\d{1,3})/i, "aiohttp", "HTTP client"],
  [/Go-http-client\/(\d{1,3})/i, "Go HTTP", "HTTP client"],
  [/\b(?:node|undici|axios)\b/i, "JavaScript HTTP client", "HTTP client"],
  [/\bokhttp\/(\d{1,3})/i, "OkHttp", "HTTP client"],
  [/\bJava\/(\d{1,3})/i, "Java", "HTTP client"],
  [/\b(?:edg|edgios|edga)\/(\d{1,3})/i, "Edge"],
  [/SamsungBrowser\/(\d{1,3})/i, "Samsung Internet"],
  [/OPR\/(\d{1,3})/i, "Opera"],
  [/(?:firefox|fxios)\/(\d{1,3})/i, "Firefox"],
  [/;\s*wv\).*Chrome\/(\d{1,3})/i, "Android WebView"],
  [/(?:chrome|crios)\/(\d{1,3})/i, "Chrome"],
  [/version\/(\d{1,3}).*safari/i, "Safari"],
  [/AppleWebKit\/(\d{1,3})/i, "WebKit"],
];
const systems: [RegExp, string][] = [
  [/(?:iPhone OS|CPU OS) (\d{1,2})/i, "iOS / iPadOS"], [/iPhone|iPad|iPod/i, "iOS / iPadOS"],
  [/Android(?: (\d{1,2}))?/i, "Android"], [/Windows/i, "Windows"],
  [/\bCrOS\b/i, "ChromeOS"], [/macintosh|mac os x|macos/i, "macOS"],
  [/Tizen/i, "Tizen"], [/webOS/i, "webOS"], [/Ubuntu/i, "Ubuntu"],
  [/Linux/i, "Linux"], [/FreeBSD/i, "FreeBSD"],
];
// Hardware family hints only. Avoid storing free-form model or serial strings.
const families: [RegExp, string][] = [
  [/iPhone/i, "iPhone"], [/iPad/i, "iPad"], [/iPod/i, "iPod"],
  [/\bPixel\s/i, "Google Pixel"], [/\bSM-[A-Z]\d/i, "Samsung Galaxy"],
  [/kindle|silk\//i, "Kindle / Fire"], [/raspberry[\s-]?pi/i, "Raspberry Pi"],
  [/esp32/i, "ESP32"], [/esp8266/i, "ESP8266"], [/arduino/i, "Arduino"],
  [/playstation/i, "PlayStation"], [/xbox/i, "Xbox"], [/roku/i, "Roku"],
];

function identify(headers: Headers, verifiedBot: boolean) {
  const ua = (headers.get("user-agent") || "").slice(0, 512);
  const platform = (headers.get("sec-ch-ua-platform") || "").slice(0, 30);
  let software = "";
  let kind: ClientType | undefined;
  for (const [pattern, name, category] of products) {
    const match = pattern.exec(ua);
    if (!match) continue;
    software = name + (match[1] ? " " + match[1] : "");
    kind = category;
    break;
  }
  let system = "";
  for (const [pattern, name] of systems) {
    const match = pattern.exec(ua + " " + platform);
    if (!match) continue;
    system = name + (match[1] ? " " + match[1] : "");
    break;
  }
  const hardware = families.find(([pattern]) => pattern.test(ua))?.[1] ?? "";
  const architecture = /aarch64|arm64/i.test(ua) ? "ARM64" : /armv[6-8]/i.test(ua) ? "ARM"
    : /x86_64|x86-64|x64|win64|amd64/i.test(ua) ? "x86-64" : /i[3-6]86|\bx86\b/i.test(ua) ? "x86" : "";
  const client: ClientType = verifiedBot ? "Crawler / scraper" : kind ||
    (/smart-?tv|tizen|webos|playstation|xbox|roku/i.test(ua) ? "TV / console"
      : /iPad|tablet|kindle|silk\//i.test(ua) ? "Tablet"
      : /iPhone|iPod|mobile|windows phone/i.test(ua) || headers.get("sec-ch-ua-mobile") === "?1" ? "Phone"
      : /Android/i.test(ua) && software ? "Tablet"
      : system && software ? "Computer" : "Unknown");
  return { client, hardware, software, system, architecture };
}

export function observeConnection(
  request: Request, env: Env, at: number, fingerprint: string | null | undefined,
): ConnectionObservation {
  const metadata = readConnectionMetadata(request);
  const ip = getCloudflareClientIp(request);
  const pepper = readLogPepper(env);
  const bot = request.cf?.botManagement;
  const verifiedBot = !!bot && typeof bot === "object" && "verifiedBot" in bot && bot.verifiedBot === true;
  // A hosting ASN might also be a VPN, proxy or enterprise gateway.
  const hosting = /amazon (?:technologies|data services)|amazon\.com|digitalocean|hetzner|linode|akamai connected cloud|ovh|vultr|choopa|leaseweb|scaleway|oracle cloud|contabo|microsoft corporation|google cloud/i.test(metadata.networkOrganization || "") ||
    [14061, 16276, 16509, 14618, 24940, 63949, 20473, 396982, 8075, 31898].includes(metadata.networkAsn || 0);
  return {
    id: crypto.randomUUID(), at,
    auth: fingerprint === undefined ? "Unknown" : fingerprint ? "Signed in" : "Guest",
    networkRef: ip ? networkHash(ip, pepper).slice(0, 12) : "",
    accountRef: fingerprint ? accountHash(fingerprint, pepper).slice(0, 12) : "",
    addressFamily: ip?.includes(":") ? "IPv6" : ip?.includes(".") ? "IPv4" : "",
    city: limitApiText(request.cf?.city, 64),
    region: limitApiText(request.cf?.region, 64),
    hosting, verifiedBot, ...metadata, ...identify(request.headers, verifiedBot),
  };
}

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function deviceDetails(value: unknown): DeviceSnapshot | null {
  if (!object(value)) return null;
  const { threads, memory, touch, viewport, speed, saveData, secure, crypto, rtc, wasm } = value;
  if (typeof secure !== "boolean" || typeof crypto !== "boolean" ||
      typeof rtc !== "boolean" || typeof wasm !== "boolean") return null;
  return {
    threads: typeof threads === "number" && Number.isInteger(threads) && threads >= 1 && threads <= 256 ? threads : null,
    memory: MEMORY.find(m => m === memory) ?? null,
    touch: typeof touch === "boolean" ? touch : null,
    viewport: DISPLAY.find(v => v === viewport) ?? null,
    speed: SPEED.find(s => s === speed) ?? null,
    saveData: typeof saveData === "boolean" ? saveData : null,
    secure, crypto, rtc, wasm,
  };
}

function sharedArea(value: unknown): SharedArea | null {
  if (!object(value)) return null;
  const { lat, lng } = value;
  const accuracy = ACCURACY.find(a => a === value.accuracy);
  if (typeof lat !== "number" || !Number.isFinite(lat) || Math.abs(lat) > 90 ||
      typeof lng !== "number" || !Number.isFinite(lng) || Math.abs(lng) > 180 || !accuracy) return null;
  return { lat: Math.round(lat * 10) / 10, lng: Math.round(lng * 10) / 10, accuracy };
}

// Never accept auth, event identity, timestamps, arbitrary strings or a target socket.
export function parseSharedDetails(message: Record<string, unknown>, now: number): SharedDetails | null {
  const area = sharedArea(message.area);
  const device = deviceDetails(message.device);
  if ((!device && !area) || (message.device && !device) || (message.area && !area)) return null;
  return { device, area, at: now };
}
