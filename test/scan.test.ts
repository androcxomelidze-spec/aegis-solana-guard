import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseAdvisory, type Advisory, type OsvPort } from '../src/osv.js';
import { failing, findManifests, scan } from '../src/scan.js';
import { markdown, text } from '../src/report.js';
import { parseOptions } from '../src/main.js';

function project(files: Record<string, string>) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'asg-'));
  for (const [rel, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), body);
  }
  return root;
}

const CARGO = `
version = 3

[[package]]
name = "my-program"
version = "0.1.0"

[[package]]
name = "curve25519-dalek"
version = "3.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
`;

const NPM = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { dependencies: { '@solana/web3.js': '1.95.6' }, devDependencies: { mocha: '10.0.0' } },
    'node_modules/@solana/web3.js': { version: '1.95.6' },
    'node_modules/mocha': { version: '10.0.0', dev: true },
  },
});

const ADVISORIES: Record<string, Advisory> = {
  'GHSA-web3': { id: 'GHSA-web3', aliases: ['CVE-2024-54134'], summary: 'Malicious release steals private keys', severity: 'critical', fixed: { 'npm|@solana/web3.js': ['1.95.8'] }, url: 'https://osv.dev/GHSA-web3' },
  'RUSTSEC-dalek': { id: 'RUSTSEC-dalek', aliases: [], summary: 'Timing variability', severity: 'medium', fixed: { 'crates.io|curve25519-dalek': ['4.1.3'] }, url: 'https://osv.dev/RUSTSEC-dalek' },
  'GHSA-mocha': { id: 'GHSA-mocha', aliases: [], summary: 'ReDoS in a test tool', severity: 'high', fixed: {}, url: 'https://osv.dev/GHSA-mocha' },
};

class FakeOsv implements OsvPort {
  queried: string[] = [];
  advisoryCalls = 0;
  async query(packages: ReadonlyArray<{ ecosystem: string; name: string; version: string }>) {
    this.queried = packages.map((p) => `${p.ecosystem}|${p.name}@${p.version}`);
    return packages.map((p) => {
      if (p.name === '@solana/web3.js' && p.version === '1.95.6') return [{ id: 'GHSA-web3' }];
      if (p.name === 'curve25519-dalek') return [{ id: 'RUSTSEC-dalek' }];
      if (p.name === 'mocha') return [{ id: 'GHSA-mocha' }];
      return [];
    });
  }
  async advisory(id: string) {
    this.advisoryCalls += 1;
    return ADVISORIES[id];
  }
}

test('finds lockfiles in a Solana workspace and skips build output and installed packages', () => {
  const root = project({
    'Cargo.lock': CARGO,
    'app/package-lock.json': NPM,
    'app/node_modules/x/package-lock.json': NPM,
    'target/deploy/Cargo.lock': CARGO,
    'go.sum': '',
    'README.md': '# hi',
  });
  assert.deepEqual(findManifests(root), ['Cargo.lock', 'app/package-lock.json', 'go.sum']);
});

test('audits the Rust program and the JS client together; own crates are not sent; dev findings do not fail by default', async () => {
  const root = project({ 'Cargo.lock': CARGO, 'app/package-lock.json': NPM, 'go.sum': '' });
  const osv = new FakeOsv();
  const result = await scan(root, osv);
  assert.ok(!osv.queried.some((q) => q.includes('my-program')), 'the project own crate is not an external dependency');
  assert.equal(result.packages, 3);
  assert.deepEqual(result.unsupported, ['go.sum']);
  assert.deepEqual(result.findings.map((f) => f.advisory.id), ['GHSA-web3', 'GHSA-mocha', 'RUSTSEC-dalek'], 'sorted by severity');
  assert.deepEqual(result.findings[0].fixedIn, ['1.95.8']);
  assert.deepEqual(failing(result, 'high', false).map((f) => f.advisory.id), ['GHSA-web3'], 'the dev-only high does not fail');
  assert.deepEqual(failing(result, 'high', true).map((f) => f.advisory.id), ['GHSA-web3', 'GHSA-mocha']);
  assert.equal(failing(result, 'none', true).length, 0);
  assert.equal(failing(result, 'medium', false).length, 2);
});

test('report: markdown table with fix versions and the privacy note; text output for terminals', async () => {
  const root = project({ 'Cargo.lock': CARGO, 'package-lock.json': NPM });
  const result = await scan(root, new FakeOsv());
  const failed = failing(result, 'high', false);
  const md = markdown(result, failed);
  assert.match(md, /🔴 critical \| `@solana\/web3.js` \| 1\.95\.6/);
  assert.match(md, /1\.95\.8/);
  assert.match(md, /No source code leaves the runner/);
  assert.match(md, /1 at or above the fail threshold/);
  const plain = text(result, failed);
  assert.match(plain, /CRITICAL\s+@solana\/web3\.js@1\.95\.6/);
  assert.match(plain, /mocha@10\.0\.0 \(dev\)/);
});

test('an empty project says so instead of claiming it is clean', async () => {
  const result = await scan(project({ 'README.md': 'x' }), new FakeOsv());
  assert.match(markdown(result, []), /No supported lockfile found/);
});

test('advisory parsing: severity, fix versions, withdrawn ones dropped', () => {
  const advisory = parseAdvisory({
    id: 'GHSA-1',
    summary: '  Bad\n thing ',
    database_specific: { severity: 'HIGH' },
    affected: [{ package: { name: 'x', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '2.0.0' }] }] }],
  })!;
  assert.equal(advisory.severity, 'high');
  assert.equal(advisory.summary, 'Bad thing');
  assert.deepEqual(advisory.fixed, { 'npm|x': ['2.0.0'] });
  assert.equal(parseAdvisory({ id: 'GHSA-2', withdrawn: '2024-01-01' }), undefined);
});

test('options: action inputs and CLI flags; a bad fail-on is refused', () => {
  const action = parseOptions([], { GITHUB_ACTIONS: 'true', INPUT_PATH: 'programs', 'INPUT_FAIL-ON': 'critical', 'INPUT_INCLUDE-DEV': 'true', GITHUB_WORKSPACE: '/w' });
  assert.equal(action.root, '/w/programs');
  assert.equal(action.failOn, 'critical');
  assert.equal(action.includeDev, true);
  const cli = parseOptions(['some/dir', '--fail-on', 'none', '--markdown'], {});
  assert.equal(cli.failOn, 'none');
  assert.equal(cli.format, 'markdown');
  assert.ok(cli.root.endsWith('some/dir'));
  assert.throws(() => parseOptions(['--fail-on', 'loud'], {}), /fail-on must be one of/);
});

test('severity from the CVSS v3 vector when there is no label (RustSec/PyPA); an advisory without any severity counts as medium', async () => {
  const { cvss3Score } = await import('../src/osv.js');
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N'), 6.4);
  assert.equal(cvss3Score('CVSS:4.0/AV:N'), undefined);
  assert.equal(parseAdvisory({ id: 'RUSTSEC-2026-0001', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }] })?.severity, 'high');
  assert.equal(parseAdvisory({ id: 'GHSA-x', database_specific: { severity: 'LOW' }, severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] })?.severity, 'low', 'the label wins');
  const unknown = { root: '.', files: [], unsupported: [], packages: 1, findings: [{ dep: { ecosystem: 'crates.io', name: 'x', version: '1.0.0', direct: true, dev: false, directKnown: true, file: 'Cargo.lock' }, advisory: { id: 'RUSTSEC-1', aliases: [], summary: '', severity: 'unknown' as const, fixed: {}, url: '' }, fixedIn: [] }] };
  assert.equal(failing(unknown as never, 'medium', false).length, 1);
  assert.equal(failing(unknown as never, 'high', false).length, 0);
});
