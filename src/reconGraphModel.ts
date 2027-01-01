// Authenticated, read-only adapter for the deployed recon JSON contract.
// The caller supplies the existing server-side admin gate and rate limit.
export type ReconNode = { id: string; label: string; type: string };
export type ReconEdge = { from: string; to: string; relationship: string };
export type ReconReport = {
  target: {kind: string; value: string};
  observedAt: string;
  graph: {nodes: ReconNode[]; edges: ReconEdge[]};
  sources?: {source:string;status:string}[];
};
export function parseReconReport(value: unknown): ReconReport {
  if (!value || typeof value !== "object") throw new Error("Invalid recon response");
  const x = value as Partial<ReconReport>;
  if (!x.target || typeof x.target.value !== "string" || typeof x.target.kind !== "string" ||
    typeof x.observedAt !== "string" || !x.graph || !Array.isArray(x.graph.nodes) || !Array.isArray(x.graph.edges)) {
    throw new Error("Recon response does not contain a relationship graph");
  }
  const nodes = x.graph.nodes.slice(0,24).filter(n => n && typeof n.id === "string" && typeof n.label === "string" && typeof n.type === "string");
  const ids = new Set(nodes.map(n=>n.id));
  const edges = x.graph.edges.slice(0,80).filter(e=>e && ids.has(e.from) && ids.has(e.to) && typeof e.relationship === "string");
  if (!nodes.length) throw new Error("No relationship nodes returned");
  return {target:x.target,observedAt:x.observedAt,graph:{nodes,edges},sources:Array.isArray(x.sources)?x.sources.slice(0,60).filter(s=>s&&typeof s.source==="string"&&typeof s.status==="string"):[]};
}

function addNode(nodes: ReconNode[], edges: ReconEdge[], id: string, label: string, type: string, relationship: string): void {
  if (nodes.length >= 24 || nodes.some(node => node.id === id)) return;
  nodes.push({ id, label: label.slice(0, 80), type });
  edges.push({ from: "target", to: id, relationship });
}

export function domainReconReport(domain: string, results: {
  dns: { label: string; values: string[] | null }[];
  certificates: { names: string[] } | null;
}, observedAt = new Date().toISOString()): ReconReport {
  const nodes: ReconNode[] = [{ id: "target", label: domain, type: "domain" }];
  const edges: ReconEdge[] = [];
  for (const group of results.dns) {
    for (const value of group.values ?? []) addNode(nodes, edges, `dns:${group.label}:${value}`, value, group.label, group.label);
  }
  for (const name of results.certificates?.names ?? []) addNode(nodes, edges, `cert:${name}`, name, "certificate", "certificate name");
  return {
    target: { kind: "domain", value: domain },
    observedAt,
    graph: { nodes, edges },
    sources: [
      { source: "dns", status: results.dns.some(group => group.values) ? "ok" : "unavailable" },
      { source: "certificates", status: results.certificates ? "ok" : "unavailable" },
    ],
  };
}

export function addressReconReport(address: string, ip: {
  names: string[] | null;
  routing: { prefix: string | null; asns: number[] } | null;
}, observedAt = new Date().toISOString()): ReconReport {
  const nodes: ReconNode[] = [{ id: "target", label: address, type: "address" }];
  const edges: ReconEdge[] = [];
  for (const name of ip.names ?? []) addNode(nodes, edges, `name:${name}`, name, "hostname", "reverse name");
  for (const asn of ip.routing?.asns ?? []) addNode(nodes, edges, `asn:${asn}`, `AS${asn}`, "asn", "announced by");
  if (ip.routing?.prefix) addNode(nodes, edges, `prefix:${ip.routing.prefix}`, ip.routing.prefix, "prefix", "routed prefix");
  return {
    target: { kind: "address", value: address },
    observedAt,
    graph: { nodes, edges },
    sources: [
      { source: "reverse", status: ip.names ? "ok" : "unavailable" },
      { source: "routing", status: ip.routing ? "ok" : "unavailable" },
    ],
  };
}
