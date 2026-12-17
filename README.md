# 🛡️ Aegis Solana Guard

A free, open-source dependency audit for Solana projects. It checks the Rust program and the JavaScript client in one step, on every pull request. It needs no account and no API key.

Solana teams usually ship two codebases: an on-chain program (`Cargo.lock`) and a client, bot or frontend (`package-lock.json`, `pnpm-lock.yaml` or `yarn.lock`). Aegis Solana Guard reads every lockfile in the repository and asks [OSV.dev](https://osv.dev) about the exact versions you ship. OSV.dev includes RustSec, the GitHub Advisory Database and npm advisories. When a known advisory applies, the guard tells you which version fixes it.

**Not only for Solana.** The audit itself works on any repository that has one of the supported lockfiles: a Node.js or TypeScript app, a Rust crate, a Python project, or a mix of them. Solana is where it is tuned and tested first (see the [Solana roadmap](#roadmap-solana-specific-checks) below), and the Solana-specific checks come on top of the general audit. It is licensed under Apache-2.0, so anyone can use it, change it and ship it, also in commercial projects.

In December 2024, `@solana/web3.js` 1.95.6 and 1.95.7 were published with code that stole private keys. A check like this one flags that kind of version as soon as an advisory exists.

## Use it as a GitHub Action

```yaml
# .github/workflows/aegis.yml
name: Aegis Solana Guard
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: androcxomelidze-spec/aegis-solana-guard@v0.1.0
```

The results appear in the job summary as a table: package, version, where it is used, advisory and fixed version. Advisories at or above `fail-on` also appear as error annotations on the lockfile.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Folder to scan |
| `fail-on` | `high` | Fail at `critical`, `high`, `medium` or `low` and above, or `none` to never fail. An advisory without a severity label is rated from its CVSS v3 vector; with neither it counts as `medium` |
| `include-dev` | `false` | Also fail on dev-only packages (tests, build tools). They are always reported. |

Outputs: `findings` (all advisories found) and `failed` (advisories at or above `fail-on`).

## Use it from the command line

```sh
npx aegis-solana-guard .                  # text report, exit code 1 on high or critical
npx aegis-solana-guard . --fail-on none   # report only
npx aegis-solana-guard . --markdown       # the same table as the Action
npx aegis-solana-guard . --json
```

## What it reads

| Lockfile | Ecosystem |
|---|---|
| `Cargo.lock` | Rust crates (your own workspace crates are not sent) |
| `package-lock.json` (v1-v3) | npm |
| `pnpm-lock.yaml` (v5, v6, v9) | npm |
| `yarn.lock` (classic and Berry) | npm |
| `poetry.lock`, `Pipfile.lock`, pinned `requirements*.txt` | Python |

It skips `node_modules`, `target`, `.anchor`, `dist` and `build`. Unsupported lockfiles (`go.sum`, `composer.lock`, `Gemfile.lock`) are listed as not checked, so the report never looks cleaner than it is.

## Privacy

Only package names and versions are sent to OSV.dev. Your source code never leaves the runner. There is no telemetry.

## Roadmap: Solana-specific checks

- A community-editable **Solana watch list** (JSON in this repo) of compromised or buggy versions of Solana SDKs and crates, and typosquats of popular Solana packages.
- **Program hygiene** warnings: missing `security.txt`, no verifiable-build setup, and a program upgrade authority held by a single key instead of a multisig. These checks read public chain data only.
- A pull request comment with the findings that changed.

## Development

```sh
npm ci
npm test
npm run build   # bundles dist/index.js, which the Action runs
```

## License

[Apache-2.0](LICENSE)
