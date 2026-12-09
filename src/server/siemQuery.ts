/** Small AND-only search language: `category:auth outcome:fail country:RU "free text"`. */

export const SIEM_QUERY_FIELDS = [
  "category", "outcome", "country", "asn", "colo", "path", "method",
  "severity", "source", "action", "status", "network", "account", "ua",
] as const;

export type SiemQueryField = (typeof SIEM_QUERY_FIELDS)[number];

export type SiemQuery = {
  fields: { field: SiemQueryField; value: string }[];
  text: string[];
  errors: string[];
};

const FIELD_SET = new Set<string>(SIEM_QUERY_FIELDS);

function unquote(raw: string): string {
  if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
    return raw.slice(1, -1).replace(/\\"/g, '"');
  }
  return raw;
}

export function parseSiemQuery(input: string): SiemQuery {
  const fields: SiemQuery["fields"] = [];
  const text: string[] = [];
  const errors: string[] = [];
  const source = input.slice(0, 500);
  const parts: string[] = [];
  let current = "";
  let quote = false;
  for (let i = 0; i < source.length; i++) {
    const char = source[i]!;
    if (char === '"') {
      quote = !quote;
      current += char;
      continue;
    }
    if (!quote && /\s/.test(char)) {
      if (current) parts.push(current);
      current = "";
      continue;
    }
    current += char;
  }
  if (current) parts.push(current);
  if (quote) errors.push("Unclosed quote.");

  for (const part of parts) {
    const colon = part.indexOf(":");
    if (colon > 0 && !part.startsWith('"')) {
      const name = part.slice(0, colon).toLowerCase();
      const value = unquote(part.slice(colon + 1)).slice(0, 80);
      if (!FIELD_SET.has(name)) {
        errors.push("Unknown field " + name.slice(0, 24) + ".");
        continue;
      }
      if (!value) {
        errors.push("Empty value for " + name + ".");
        continue;
      }
      fields.push({ field: name as SiemQueryField, value });
      continue;
    }
    const word = unquote(part).replace(/[\u0000-\u001f]/g, "").slice(0, 80);
    if (word) text.push(word);
  }
  return { fields: fields.slice(0, 12), text: text.slice(0, 8), errors };
}

export function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, (char) => "\\" + char);
}

/** Column whitelist. Never pass a client string into SQL as an identifier. */
export function siemColumn(field: SiemQueryField): string {
  return field;
}
