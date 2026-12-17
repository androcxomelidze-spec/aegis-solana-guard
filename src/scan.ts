import fs from 'node:fs';
import path from 'node:path';
import { classifyPath, parseManifest, type Dep } from './deps.js';
import { severityRank, type Advisory, type OsvPort, type Severity } from './osv.js';

/** One audited dependency file. */
export type FileResult = { file: string; deps: number; skipped: number };
/** A known advisory that applies to an exact package version found in the project. */
export type Finding = { dep: Dep; advisory: Advisory; fixedIn: string[] };
export type ScanResult = {
  root: string;
  files: FileResult[];
  /** Dependency files found but not supported yet (go.sum, composer.lock, Gemfile.lock). */
  unsupported: string[];
  packages: number;
  findings: Finding[];
};

const SKIP_DIRS = new Set(['node_modules', '.git', 'vendor', 'third_party', 'dist', 'build', 'target', '.anchor', '.next', 'coverage']);
const MAX_FILES = 50;
const MAX_FILE_BYTES = 30 * 1024 * 1024;

/** Every dependency file under `root` (relative paths, sorted), skipping build output and installed packages. */
export function findManifests(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (out.length >= MAX_FILES * 4) return;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(root, full).split(path.sep).join('/');
        if (classifyPath(rel)) out.push(rel);
      }
    }
  };
  walk(root);
  return out.sort();
}

/** Reads the lockfiles under `root`, asks OSV about every exact version, and returns what applies. No source code is sent anywhere. */
export async function scan(root: string, osv: OsvPort): Promise<ScanResult> {
  const files: FileResult[] = [];
  const unsupported: string[] = [];
  const all = new Map<string, Dep>();
  for (const rel of findManifests(root)) {
    const kind = classifyPath(rel)!;
    if (kind === 'unsupported') {
      unsupported.push(rel);
      continue;
    }
    if (files.length >= MAX_FILES) break;
    const full = path.join(root, rel);
    if (fs.statSync(full).size > MAX_FILE_BYTES) continue;
    const parsed = parseManifest(kind, fs.readFileSync(full, 'utf8'), rel);
    files.push({ file: rel, deps: parsed.deps.length, skipped: parsed.skipped });
    for (const dep of parsed.deps) {
      const key = `${dep.ecosystem}|${dep.name}|${dep.version}`;
      const seen = all.get(key);
      if (!seen) all.set(key, dep);
      else all.set(key, { ...seen, dev: seen.dev && dep.dev, direct: seen.direct || dep.direct });
    }
  }
  const deps = [...all.values()];
  const hits = deps.length ? await osv.query(deps) : [];
  const cache = new Map<string, Advisory | undefined>();
  const findings: Finding[] = [];
  for (let i = 0; i < deps.length; i += 1) {
    for (const hit of hits[i] ?? []) {
      if (!cache.has(hit.id)) cache.set(hit.id, await osv.advisory(hit.id));
      const advisory = cache.get(hit.id);
      if (!advisory) continue;
      const dep = deps[i];
      findings.push({ dep, advisory, fixedIn: advisory.fixed[`${dep.ecosystem}|${dep.name}`] ?? [] });
    }
  }
  findings.sort((a, b) => severityRank[b.advisory.severity] - severityRank[a.advisory.severity] || Number(a.dep.dev) - Number(b.dep.dev) || a.dep.name.localeCompare(b.dep.name));
  return { root, files, unsupported, packages: deps.length, findings };
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'unknown'];

/** The findings that should fail the check: at or above `failOn`, shipping code only unless `includeDev`. */
export function failing(result: ScanResult, failOn: Severity | 'none', includeDev: boolean): Finding[] {
  if (failOn === 'none') return [];
  const min = failOn === 'unknown' ? 0 : severityRank[failOn];
  // an advisory without any severity counts as medium (its rank), so `fail-on: medium` or lower fails on it instead of never
  return result.findings.filter((f) => (includeDev || !f.dep.dev) && severityRank[f.advisory.severity] >= min);
}
