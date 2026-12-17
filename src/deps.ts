import YAML from 'yaml';

/**
 * Reading the dependency lists out of a project. Pure functions over text: nothing here touches the network.
 * Only exact versions are audited (a lockfile, or a pinned requirements line); a range like "^4.17.0" says nothing about what is installed.
 *
 * Formats: npm (package-lock.json), pnpm (pnpm-lock.yaml v5/v6/v9), Yarn (yarn.lock classic and Berry), Rust (Cargo.lock), Python
 * (requirements*.txt pinned with ==, Pipfile.lock, poetry.lock). Anything else is named in the report as "not supported yet".
 */
export type Ecosystem = 'npm' | 'PyPI' | 'crates.io';
export type Dep = {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Listed by the project itself (as opposed to pulled in by another package). Meaningful only when `directKnown`. */
  direct: boolean;
  /** Only needed for development (tests, build tools). Unknown formats count as shipping, so a serious finding is never hidden. */
  dev: boolean;
  /** false for lockfiles that do not say which packages the project itself asked for (yarn.lock, Cargo.lock, poetry.lock). */
  directKnown: boolean;
  file: string;
};
export type ParsedFile = { deps: Dep[]; skipped: number };

const SEMVERISH = /^\d+(\.\d+)*([-+.~a-zA-Z0-9]*)$/;

function add(map: Map<string, Dep>, dep: Dep) {
  const key = `${dep.ecosystem}|${dep.name}|${dep.version}`;
  const seen = map.get(key);
  if (!seen) map.set(key, dep);
  else map.set(key, { ...seen, direct: seen.direct || dep.direct, dev: seen.dev && dep.dev, directKnown: seen.directKnown && dep.directKnown });
}

// ---------- npm ----------

type LockEntry = { version?: string; name?: string; dev?: boolean; link?: boolean; dependencies?: Record<string, LockEntry>; [key: string]: unknown };
type PackageLock = {
  lockfileVersion?: number;
  packages?: Record<string, LockEntry & { dependencies?: Record<string, string>; devDependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }>;
  dependencies?: Record<string, LockEntry>;
};

/** npm: package-lock.json (lockfile v1, v2, v3). Git/file/linked entries have no registry version and are skipped (counted). */
export function parsePackageLock(text: string, file: string): ParsedFile {
  let lock: PackageLock;
  try {
    lock = JSON.parse(text) as PackageLock;
  } catch {
    return { deps: [], skipped: 0 };
  }
  const found = new Map<string, Dep>();
  let skipped = 0;
  if (lock.packages && typeof lock.packages === 'object') {
    const root = lock.packages[''] ?? {};
    const direct = new Set([...Object.keys(root.dependencies ?? {}), ...Object.keys(root.devDependencies ?? {}), ...Object.keys(root.optionalDependencies ?? {})]);
    for (const [key, entry] of Object.entries(lock.packages)) {
      if (key === '' || !key.includes('node_modules/')) continue;
      // an alias ("wrap-ansi-cjs": "npm:wrap-ansi@7") keeps the folder name in the key and the real package in `name`
      const folder = key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
      const name = typeof entry.name === 'string' && entry.name ? entry.name : folder;
      if (!name || entry.link || typeof entry.version !== 'string' || !SEMVERISH.test(entry.version)) {
        skipped += 1;
        continue;
      }
      add(found, { ecosystem: 'npm', name, version: entry.version, direct: key === `node_modules/${folder}` && direct.has(folder), dev: Boolean(entry.dev), directKnown: true, file });
    }
  } else if (lock.dependencies && typeof lock.dependencies === 'object') {
    const walk = (deps: Record<string, LockEntry>, top: boolean) => {
      for (const [name, entry] of Object.entries(deps)) {
        const alias = typeof entry.version === 'string' ? /^npm:((?:@[^/@]+\/)?[^@]+)@(.+)$/.exec(entry.version) : null; // v1 alias: "npm:wrap-ansi@7.0.0"
        if (alias && SEMVERISH.test(alias[2])) add(found, { ecosystem: 'npm', name: alias[1], version: alias[2], direct: top, dev: Boolean(entry.dev), directKnown: true, file });
        else if (typeof entry.version === 'string' && SEMVERISH.test(entry.version)) add(found, { ecosystem: 'npm', name, version: entry.version, direct: top, dev: Boolean(entry.dev), directKnown: true, file });
        else skipped += 1;
        if (entry.dependencies) walk(entry.dependencies, false);
      }
    };
    walk(lock.dependencies, true);
  }
  return { deps: [...found.values()], skipped };
}

// ---------- pnpm ----------

type PnpmDepRef = string | { version?: string };
type PnpmImporter = { dependencies?: Record<string, PnpmDepRef>; devDependencies?: Record<string, PnpmDepRef>; optionalDependencies?: Record<string, PnpmDepRef> };
type PnpmLock = {
  lockfileVersion?: string | number;
  importers?: Record<string, PnpmImporter>;
  packages?: Record<string, { dev?: boolean; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }>;
  snapshots?: Record<string, { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }>;
} & PnpmImporter;

const stripPeers = (value: string) => value.replace(/\(.*$/, '').replace(/_[A-Za-z0-9@._+-]*$/, '');
const refVersion = (ref: PnpmDepRef | undefined) => (typeof ref === 'string' ? ref : ref?.version) ?? '';

/** "name@1.2.3(peer@4)" (v9/v6, with or without a leading slash) or "/name/1.2.3_peer" (v5) -> name and clean version. */
function pnpmKey(key: string): { name: string; version: string } | undefined {
  const bare = key.replace(/^\//, '');
  // v5: "/name/1.2.3_peer@4" or "/@scope/name/1.2.3"; the peer part may contain an @, so this style is recognised first.
  const v5 = bare.match(/^(@[^/]+\/[^/]+|[^/@]+)\/(\d[^/_]*)(_.*)?$/);
  if (v5) return SEMVERISH.test(v5[2]) ? { name: v5[1], version: v5[2] } : undefined;
  const at = bare.lastIndexOf('@', bare.indexOf('(') >= 0 ? bare.indexOf('(') : bare.length);
  if (at > 0) {
    const version = stripPeers(bare.slice(at + 1));
    return SEMVERISH.test(version) ? { name: bare.slice(0, at), version } : undefined;
  }
  const slash = bare.lastIndexOf('/');
  if (slash > 0) {
    const version = stripPeers(bare.slice(slash + 1));
    return SEMVERISH.test(version) ? { name: bare.slice(0, slash), version } : undefined;
  }
  return undefined;
}

export function parsePnpmLock(text: string, file: string): ParsedFile {
  let lock: PnpmLock;
  try {
    lock = YAML.parse(text) as PnpmLock;
  } catch {
    return { deps: [], skipped: 0 };
  }
  if (!lock || typeof lock !== 'object' || !lock.packages) return { deps: [], skipped: 0 };
  const importers: PnpmImporter[] = lock.importers ? Object.values(lock.importers) : [lock];
  const directNames = new Set<string>();
  const prodRoots: Array<[string, string]> = [];
  for (const importer of importers) {
    for (const section of ['dependencies', 'optionalDependencies'] as const) {
      for (const [name, ref] of Object.entries(importer[section] ?? {})) {
        directNames.add(name);
        prodRoots.push([name, stripPeers(refVersion(ref))]);
      }
    }
    for (const name of Object.keys(importer.devDependencies ?? {})) directNames.add(name);
  }

  // Which packages ship: everything reachable from a production dependency (v6/v5 also carry a per-package "dev" flag).
  const graph = lock.snapshots ?? lock.packages;
  const reachable = new Set<string>();
  const queue = prodRoots.map(([name, version]) => `${name}@${version}`);
  const edges = new Map<string, string[]>();
  for (const [key, entry] of Object.entries(graph)) {
    const parsed = pnpmKey(key);
    if (!parsed) continue;
    const children = Object.entries({ ...(entry.dependencies ?? {}), ...(entry.optionalDependencies ?? {}) }).map(([n, v]) => `${n}@${stripPeers(String(v))}`);
    edges.set(`${parsed.name}@${parsed.version}`, children);
  }
  while (queue.length) {
    const id = queue.pop()!;
    if (reachable.has(id)) continue;
    reachable.add(id);
    for (const child of edges.get(id) ?? []) if (!reachable.has(child)) queue.push(child);
  }

  const found = new Map<string, Dep>();
  let skipped = 0;
  for (const [key, entry] of Object.entries(lock.packages)) {
    const parsed = pnpmKey(key);
    if (!parsed) {
      skipped += 1;
      continue;
    }
    const flagged = typeof entry.dev === 'boolean' ? entry.dev : undefined; // v5/v6 know it per package
    const dev = flagged ?? !reachable.has(`${parsed.name}@${parsed.version}`);
    add(found, { ecosystem: 'npm', name: parsed.name, version: parsed.version, direct: directNames.has(parsed.name), dev, directKnown: true, file });
  }
  return { deps: [...found.values()], skipped };
}

// ---------- yarn ----------

/** yarn.lock, classic ("version \"1.2.3\"") and Berry ("version: 1.2.3"). It does not say what the project asked for itself, so direct/dev stay unknown. */
export function parseYarnLock(text: string, file: string): ParsedFile {
  const found = new Map<string, Dep>();
  let names: string[] = [];
  let skipped = 0;
  for (const raw of text.split(/\r?\n/)) {
    if (!raw || raw.startsWith('#')) continue;
    if (!/^\s/.test(raw)) {
      names = raw
        .replace(/:$/, '')
        .split(',')
        .map((spec) => spec.trim().replace(/^"|"$/g, ''))
        .filter((spec) => spec && spec !== '__metadata')
        .map((spec) => {
          // an alias ("wrap-ansi-cjs@npm:wrap-ansi@^7.0.0") is audited as the real package after "@npm:"
          const npm = spec.indexOf('@npm:', 1);
          if (npm > 0) {
            const target = spec.slice(npm + 5);
            const at = target.indexOf('@', 1);
            if (at > 0 && !/^[\d^~<>=*]/.test(target)) return target.slice(0, at);
          }
          return spec.slice(0, spec.indexOf('@', 1) > 0 ? spec.indexOf('@', 1) : spec.length);
        });
      continue;
    }
    const match = raw.match(/^\s+version:?\s+"?([^"\s]+)"?\s*$/);
    if (match && names.length) {
      if (SEMVERISH.test(match[1])) add(found, { ecosystem: 'npm', name: names[0], version: match[1], direct: false, dev: false, directKnown: false, file });
      else skipped += 1;
      names = [];
    }
  }
  return { deps: [...found.values()], skipped };
}

// ---------- TOML lock files (Cargo.lock, poetry.lock): only [[package]] blocks, line by line ----------

function parsePackageBlocks(text: string, ecosystem: Ecosystem, file: string, registryOnly: boolean): ParsedFile {
  const found = new Map<string, Dep>();
  let skipped = 0;
  let current: { name?: string; version?: string; source?: string } | undefined;
  const flush = () => {
    if (!current?.name || !current.version) return;
    if (registryOnly && !current.source?.startsWith('registry+')) return; // the project's own crates have no source: not a dependency to audit
    if (!SEMVERISH.test(current.version)) {
      skipped += 1;
      return;
    }
    add(found, { ecosystem, name: ecosystem === 'PyPI' ? current.name.toLowerCase().replace(/[_.]+/g, '-') : current.name, version: current.version, direct: false, dev: false, directKnown: false, file });
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '[[package]]') {
      flush();
      current = {};
    } else if (line.startsWith('[') && !line.startsWith('[[package')) {
      flush();
      current = undefined;
    } else if (current) {
      const kv = line.match(/^(name|version|source)\s*=\s*"([^"]*)"/);
      if (kv) current[kv[1] as 'name' | 'version' | 'source'] = kv[2];
    }
  }
  flush();
  return { deps: [...found.values()], skipped };
}

export const parseCargoLock = (text: string, file: string) => parsePackageBlocks(text, 'crates.io', file, true);
export const parsePoetryLock = (text: string, file: string) => parsePackageBlocks(text, 'PyPI', file, false);

// ---------- Python ----------

/** requirements*.txt lines pinned with "==". Anything unpinned, a URL or an include is skipped (counted). */
export function parseRequirements(text: string, file: string): ParsedFile {
  const dev = /(^|\/)requirements[-_.]?(dev|test|tests|ci|lint|docs)[^/]*\.txt$/i.test(file);
  const found = new Map<string, Dep>();
  let skipped = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').split(';')[0].trim();
    if (!line || line.startsWith('#') || line.startsWith('-')) continue;
    const match = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)/);
    if (!match) {
      skipped += 1;
      continue;
    }
    add(found, { ecosystem: 'PyPI', name: match[1].toLowerCase().replace(/[_.]+/g, '-'), version: match[3], direct: true, dev, directKnown: true, file });
  }
  return { deps: [...found.values()], skipped };
}

/** Pipfile.lock (JSON): "default" ships, "develop" does not; versions look like "==1.2.3". */
export function parsePipfileLock(text: string, file: string): ParsedFile {
  let lock: { default?: Record<string, { version?: string }>; develop?: Record<string, { version?: string }> };
  try {
    lock = JSON.parse(text);
  } catch {
    return { deps: [], skipped: 0 };
  }
  const found = new Map<string, Dep>();
  let skipped = 0;
  for (const [section, dev] of [['default', false], ['develop', true]] as const) {
    for (const [name, entry] of Object.entries(lock[section] ?? {})) {
      const version = (entry.version ?? '').replace(/^==/, '');
      if (!SEMVERISH.test(version)) {
        skipped += 1;
        continue;
      }
      add(found, { ecosystem: 'PyPI', name: name.toLowerCase().replace(/[_.]+/g, '-'), version, direct: false, dev, directKnown: false, file });
    }
  }
  return { deps: [...found.values()], skipped };
}

// ---------- which files in a tree ----------

export type ManifestKind = 'npm-lock' | 'pnpm-lock' | 'yarn-lock' | 'cargo-lock' | 'poetry-lock' | 'pipfile-lock' | 'requirements' | 'unsupported';
const UNSUPPORTED = new Set(['composer.lock', 'go.sum', 'gemfile.lock']);
const EXCLUDED_DIRS = /(^|\/)(node_modules|vendor|third_party|\.git|dist|build|target)\//;

/** What a path in the repository tree is for the audit, or undefined when it is not a dependency file at all. */
export function classifyPath(path: string): ManifestKind | undefined {
  if (EXCLUDED_DIRS.test(path)) return undefined;
  const base = path.slice(path.lastIndexOf('/') + 1);
  const lower = base.toLowerCase();
  if (base === 'package-lock.json') return 'npm-lock';
  if (base === 'pnpm-lock.yaml') return 'pnpm-lock';
  if (base === 'yarn.lock') return 'yarn-lock';
  if (base === 'Cargo.lock') return 'cargo-lock';
  if (base === 'poetry.lock') return 'poetry-lock';
  if (base === 'Pipfile.lock') return 'pipfile-lock';
  if (/^requirements([-_.][A-Za-z0-9_.-]+)?\.txt$/.test(base)) return 'requirements';
  if (UNSUPPORTED.has(lower)) return 'unsupported';
  return undefined;
}

export const MAX_MANIFESTS_PER_REPO = 12;

export function parseManifest(kind: ManifestKind, text: string, file: string): ParsedFile {
  switch (kind) {
    case 'npm-lock':
      return parsePackageLock(text, file);
    case 'pnpm-lock':
      return parsePnpmLock(text, file);
    case 'yarn-lock':
      return parseYarnLock(text, file);
    case 'cargo-lock':
      return parseCargoLock(text, file);
    case 'poetry-lock':
      return parsePoetryLock(text, file);
    case 'pipfile-lock':
      return parsePipfileLock(text, file);
    case 'requirements':
      return parseRequirements(text, file);
    default:
      return { deps: [], skipped: 0 };
  }
}
