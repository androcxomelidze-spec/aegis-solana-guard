import type { Severity } from './osv.js';
import type { Finding, ScanResult } from './scan.js';

const ICON: Record<Severity, string> = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', unknown: '⚪' };
const ECOSYSTEM: Record<string, string> = { npm: 'npm', 'crates.io': 'Rust', PyPI: 'Python' };

function counts(findings: Finding[]) {
  const by: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const f of findings) by[f.advisory.severity] += 1;
  return by;
}

function cell(text: string) {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/** One-line summary for logs and the check title. */
export function headline(result: ScanResult, failed: number): string {
  if (!result.files.length) return 'No supported lockfile found (Cargo.lock, package-lock.json, pnpm-lock.yaml, yarn.lock, poetry.lock, Pipfile.lock, requirements.txt).';
  const c = counts(result.findings);
  const parts = (['critical', 'high', 'medium', 'low', 'unknown'] as Severity[]).filter((s) => c[s]).map((s) => `${c[s]} ${s}`);
  const base = `${result.packages} packages in ${result.files.length} lockfile(s): ${result.findings.length ? `${result.findings.length} known advisories (${parts.join(', ')})` : 'no known advisories'}`;
  return failed ? `${base}. ${failed} at or above the fail threshold.` : `${base}.`;
}

/** Markdown for the GitHub job summary (and for the CLI with --markdown). */
export function markdown(result: ScanResult, failed: Finding[]): string {
  const lines = ['## 🛡️ Aegis Solana Guard', '', headline(result, failed.length), ''];
  if (result.findings.length) {
    lines.push('| | Package | Version | Where | Advisory | Fixed in |', '|---|---|---|---|---|---|');
    for (const f of result.findings) {
      const where = `${ECOSYSTEM[f.dep.ecosystem] ?? f.dep.ecosystem}${f.dep.dev ? ' (dev)' : ''} · \`${f.dep.file}\``;
      const fixed = f.fixedIn.length ? f.fixedIn.join(', ') : 'no fix yet';
      lines.push(`| ${ICON[f.advisory.severity]} ${f.advisory.severity} | \`${f.dep.name}\` | ${f.dep.version} | ${cell(where)} | [${f.advisory.id}](${f.advisory.url}) ${cell(f.advisory.summary)} | ${cell(fixed)} |`);
    }
    lines.push('');
  }
  lines.push('<details><summary>Lockfiles checked</summary>', '');
  for (const file of result.files) lines.push(`- \`${file.file}\`: ${file.deps} packages${file.skipped ? ` (${file.skipped} without a registry version skipped)` : ''}`);
  for (const file of result.unsupported) lines.push(`- \`${file}\`: not supported yet`);
  lines.push('', '</details>', '', 'Only package names and versions are sent to [OSV.dev](https://osv.dev). No source code leaves the runner.');
  return lines.join('\n');
}

/** Plain text for a terminal. */
export function text(result: ScanResult, failed: Finding[]): string {
  const lines = [`Aegis Solana Guard: ${headline(result, failed.length)}`];
  for (const f of result.findings) {
    const fixed = f.fixedIn.length ? `fixed in ${f.fixedIn.join(', ')}` : 'no fix yet';
    lines.push(`  ${f.advisory.severity.toUpperCase().padEnd(8)} ${f.dep.name}@${f.dep.version}${f.dep.dev ? ' (dev)' : ''}  ${f.advisory.id}  ${fixed}  [${f.dep.file}]`);
    if (f.advisory.summary) lines.push(`           ${f.advisory.summary}`);
  }
  for (const file of result.unsupported) lines.push(`  not supported yet: ${file}`);
  return lines.join('\n');
}
