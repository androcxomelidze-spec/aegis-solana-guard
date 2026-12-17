import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCargoLock, parsePipfileLock, parsePnpmLock, parsePoetryLock, parseYarnLock, type Dep } from '../src/deps.js';

const find = (deps: Dep[], name: string) => deps.find((d) => d.name === name);

test('pnpm-lock v9: exact versions without peer suffixes, direct from importers, dev = not reachable from a production dependency', () => {
  const text = `
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: ^5.1.0
        version: 5.2.1
      lucide-react:
        specifier: ^0.468.0
        version: 0.468.0(react@19.3.0)
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  express@5.2.1:
    resolution: {integrity: sha512-x}
  lucide-react@0.468.0:
    resolution: {integrity: sha512-x}
  qs@6.13.0:
    resolution: {integrity: sha512-x}
  vitest@1.0.0:
    resolution: {integrity: sha512-x}
  tinypool@0.8.0:
    resolution: {integrity: sha512-x}
  '@scope/tool@2.0.0':
    resolution: {integrity: sha512-x}
  gitdep@https://codeload.github.com/x/y/tar.gz/abc:
    resolution: {tarball: x}
snapshots:
  express@5.2.1:
    dependencies:
      qs: 6.13.0
  lucide-react@0.468.0(react@19.3.0): {}
  qs@6.13.0: {}
  vitest@1.0.0:
    dependencies:
      tinypool: 0.8.0
  tinypool@0.8.0: {}
  '@scope/tool@2.0.0': {}
`;
  const { deps, skipped } = parsePnpmLock(text, 'pnpm-lock.yaml');
  assert.equal(find(deps, 'express')!.version, '5.2.1');
  assert.equal(find(deps, 'express')!.direct, true);
  assert.equal(find(deps, 'express')!.dev, false);
  assert.equal(find(deps, 'lucide-react')!.version, '0.468.0', 'the peer suffix is dropped');
  assert.equal(find(deps, 'qs')!.direct, false);
  assert.equal(find(deps, 'qs')!.dev, false, 'reachable from express');
  assert.equal(find(deps, 'vitest')!.dev, true);
  assert.equal(find(deps, 'tinypool')!.dev, true, 'only vitest needs it');
  assert.ok(find(deps, '@scope/tool'), 'scoped names are split at the last @');
  assert.equal(skipped, 1, 'the tarball dependency has no registry version');
});

test('pnpm-lock v6 and v5 key styles are understood, with the per-package dev flag', () => {
  const v6 = parsePnpmLock(`lockfileVersion: '6.0'\ndependencies:\n  a:\n    specifier: ^1\n    version: 1.2.3\npackages:\n  /a@1.2.3:\n    dev: false\n  /b@2.0.0(c@1.0.0):\n    dev: true\n`, 'pnpm-lock.yaml').deps;
  assert.deepEqual(v6.map((d) => [d.name, d.version, d.dev, d.direct]), [['a', '1.2.3', false, true], ['b', '2.0.0', true, false]]);
  const v5 = parsePnpmLock(`lockfileVersion: 5.4\nspecifiers:\n  a: ^1\ndependencies:\n  a: 1.2.3\npackages:\n  /a/1.2.3:\n    dev: false\n  /@s/b/2.0.0_react@18.0.0:\n    dev: true\n`, 'pnpm-lock.yaml').deps;
  assert.deepEqual(v5.map((d) => [d.name, d.version, d.dev]), [['a', '1.2.3', false], ['@s/b', '2.0.0', true]]);
  assert.deepEqual(parsePnpmLock('not: [valid', 'x'), { deps: [], skipped: 0 });
});

test('yarn.lock classic and Berry: names from the header (scoped too), exact versions, direct unknown', () => {
  const classic = `# yarn lockfile v1\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.2.0"\n  resolved "x"\n\nlodash@^4.17.0:\n  version "4.17.15"\n`;
  const { deps } = parseYarnLock(classic, 'yarn.lock');
  assert.equal(find(deps, '@babel/core')!.version, '7.2.0');
  assert.equal(find(deps, 'lodash')!.version, '4.17.15');
  assert.equal(deps[0].directKnown, false);
  const berry = `__metadata:\n  version: 6\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n`;
  assert.equal(find(parseYarnLock(berry, 'yarn.lock').deps, 'lodash')!.version, '4.17.21');
});

test('Cargo.lock: registry crates only (the project own crates are not audited); poetry.lock and Pipfile.lock for Python', () => {
  const cargo = `[[package]]\nname = "my-program"\nversion = "0.1.0"\n\n[[package]]\nname = "tauri"\nversion = "2.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "x"\n\n[[package]]\nname = "gitcrate"\nversion = "1.0.0"\nsource = "git+https://github.com/x/y"\n`;
  const { deps } = parseCargoLock(cargo, 'desktop/src-tauri/Cargo.lock');
  assert.deepEqual(deps.map((d) => [d.ecosystem, d.name, d.version]), [['crates.io', 'tauri', '2.1.0']]);
  const poetry = `[[package]]\nname = "Django"\nversion = "4.2.1"\n\n[metadata]\nlock-version = "2.0"\n`;
  assert.deepEqual(parsePoetryLock(poetry, 'poetry.lock').deps.map((d) => [d.ecosystem, d.name, d.version]), [['PyPI', 'django', '4.2.1']]);
  const pipfile = JSON.stringify({ default: { requests: { version: '==2.31.0' } }, develop: { pytest: { version: '==7.4.0' }, odd: { version: '>=1' } } });
  const parsed = parsePipfileLock(pipfile, 'Pipfile.lock');
  assert.deepEqual(parsed.deps.map((d) => [d.name, d.version, d.dev]), [['requests', '2.31.0', false], ['pytest', '7.4.0', true]]);
  assert.equal(parsed.skipped, 1);
});


test('aliases are audited as the real package (npm v1/v3 lockfiles, yarn classic and Berry)', async () => {
  const { parsePackageLock } = await import('../src/deps.js');
  const v3 = JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { 'wrap-ansi-cjs': 'npm:wrap-ansi@^7.0.0', lodash: '^4' } }, 'node_modules/wrap-ansi-cjs': { name: 'wrap-ansi', version: '7.0.0' }, 'node_modules/lodash': { version: '4.17.20' } } });
  const deps = parsePackageLock(v3, 'package-lock.json').deps.map((d) => `${d.name}@${d.version}:${d.direct}`).sort();
  assert.deepEqual(deps, ['lodash@4.17.20:true', 'wrap-ansi@7.0.0:true']);
  const v1 = JSON.stringify({ lockfileVersion: 1, dependencies: { 'string-width-cjs': { version: 'npm:string-width@4.2.3' }, '@x/y': { version: 'npm:@scope/real@1.0.0' } } });
  assert.deepEqual(parsePackageLock(v1, 'package-lock.json').deps.map((d) => `${d.name}@${d.version}`).sort(), ['@scope/real@1.0.0', 'string-width@4.2.3']);
  const classic = ['"wrap-ansi-cjs@npm:wrap-ansi@^7.0.0":', '  version "7.0.0"', '', 'lodash@^4.17.0:', '  version "4.17.21"'].join('\n');
  assert.deepEqual(parseYarnLock(classic, 'yarn.lock').deps.map((d) => `${d.name}@${d.version}`).sort(), ['lodash@4.17.21', 'wrap-ansi@7.0.0']);
  const berry = ['"wrap-ansi-cjs@npm:wrap-ansi@^7.0.0":', '  version: 7.0.0', '', '"lodash@npm:^4.17.21":', '  version: 4.17.21'].join('\n');
  assert.deepEqual(parseYarnLock(berry, 'yarn.lock').deps.map((d) => `${d.name}@${d.version}`).sort(), ['lodash@4.17.21', 'wrap-ansi@7.0.0']);
});
