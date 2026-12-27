import { getSessionUser, type AuthEnv } from "./auth";

const reports = new Set([
  "ada", "cmmc", "fedramp", "fips", "fsma", "gdpr", "gfsi", "glba", "haccp", "hipaa",
  "ics-ot", "iso-22000", "iso-27001", "itar", "nerc-cip", "nist", "pci-dss", "sox",
]);

type ReportEnv = AuthEnv & { ASSETS?: Fetcher };

async function templateBody(file: string, env: ReportEnv, request: Request): Promise<ArrayBuffer | null> {
  const stored = await env.BILLING_KV?.get(`market:template:v1:${file}.docx`, "arrayBuffer");
  if (stored) return stored;
  if (!env.ASSETS) return null;
  const assetUrl = new URL(`/market-reports/${file}.docx`, request.url);
  const asset = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: "GET" }));
  if (!asset.ok) return null;
  return asset.arrayBuffer();
}

export async function marketReport(request: Request, env: ReportEnv): Promise<Response> {
  const headers = { "cache-control": "private, no-store", vary: "Cookie" };
  const file = /^\/market-reports\/([a-z0-9-]+)\.docx$/.exec(new URL(request.url).pathname)?.[1];
  const head = request.method === "HEAD";
  if (!file || !reports.has(file)) return new Response(head ? null : "Report not found", { status: 404, headers });
  if (!await getSessionUser(request, env)) {
    return new Response(null, { status: 303, headers: { ...headers, location: "/?signin=market-templates" } });
  }
  const body = await templateBody(file, env, request);
  if (!body) return new Response(head ? null : "Report temporarily unavailable", { status: 503, headers });
  return new Response(head ? null : body, {
    headers: {
      ...headers,
      "content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      "content-disposition": `attachment; filename="FederalKey-${file}-report-template.docx"`,
      "content-length": String(body.byteLength),
    },
  });
}
