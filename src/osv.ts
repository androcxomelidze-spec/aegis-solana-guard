import type { Dep, Ecosystem } from './deps.js';

/**
 * OSV.dev (free, no key): which known advisories apply to an exact package version. Only package names and versions are sent, never code.
 * Two calls: querybatch (ids only) and one GET per advisory id (details, cached by the caller).
 */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export type Advisory = {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  /** Versions that fix it, per "ecosystem|name". */
  fixed: Record<string, string[]>;
  url: string;
};
export type OsvHit = { id: string; modified?: string };

export const severityRank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 2 };

export interface OsvPort {
  /** For each package (same order), the advisory ids that affect that exact version. */
  query(packages: ReadonlyArray<Pick<Dep, 'ecosystem' | 'name' | 'version'>>): Promise<OsvHit[][]>;
  advisory(id: string): Promise<Advisory | undefined>;
}

const BATCH = 1000;
const API = 'https://api.osv.dev/v1';

export function toSeverity(raw: unknown): Severity {
  const value = String(raw ?? '').toUpperCase();
  if (value === 'CRITICAL') return 'critical';
  if (value === 'HIGH') return 'high';
  if (value === 'MODERATE' || value === 'MEDIUM') return 'medium';
  if (value === 'LOW') return 'low';
  return 'unknown';
}

type RawVuln = {
  id?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  withdrawn?: string;
  database_specific?: { severity?: string };
  affected?: Array<{ package?: { name?: string; ecosystem?: string }; ranges?: Array<{ events?: Array<{ fixed?: string }> }> }>;
};

export function parseAdvisory(raw: RawVuln): Advisory | undefined {
  if (!raw?.id || raw.withdrawn) return undefined;
  const fixed: Record<string, string[]> = {};
  for (const affected of raw.affected ?? []) {
    const key = `${affected.package?.ecosystem}|${affected.package?.name}`;
    for (const range of affected.ranges ?? []) for (const event of range.events ?? []) if (event.fixed) (fixed[key] ??= []).push(event.fixed);
  }
  const summary = (raw.summary || raw.details || '').replace(/\s+/g, ' ').trim().slice(0, 160);
  return { id: raw.id, aliases: (raw.aliases ?? []).slice(0, 6), summary, severity: toSeverity(raw.database_specific?.severity), fixed, url: `https://osv.dev/${raw.id}` };
}

export class OsvClient implements OsvPort {
  constructor(private readonly fetchFn: typeof fetch = fetch) {}

  async query(packages: ReadonlyArray<Pick<Dep, 'ecosystem' | 'name' | 'version'>>): Promise<OsvHit[][]> {
    const out: OsvHit[][] = [];
    for (let i = 0; i < packages.length; i += BATCH) {
      const chunk = packages.slice(i, i + BATCH);
      const response = await this.fetchFn(`${API}/querybatch`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem as Ecosystem }, version: p.version })) }),
        signal: AbortSignal.timeout(45_000),
      });
      if (!response.ok) throw new Error(`OSV querybatch ${response.status}`);
      const json = (await response.json()) as { results?: Array<{ vulns?: OsvHit[] }> };
      const results = json.results ?? [];
      for (let j = 0; j < chunk.length; j += 1) out.push((results[j]?.vulns ?? []).map((v) => ({ id: v.id, modified: v.modified })));
    }
    return out;
  }

  async advisory(id: string): Promise<Advisory | undefined> {
    if (!/^[A-Za-z0-9._:-]{3,80}$/.test(id)) return undefined;
    const response = await this.fetchFn(`${API}/vulns/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(20_000) });
    if (response.status === 404) return undefined;
    if (!response.ok) throw new Error(`OSV vulns ${response.status}`);
    return parseAdvisory((await response.json()) as RawVuln);
  }
}
