import fs from 'node:fs';
import path from 'node:path';
import { OsvClient, type Severity } from './osv.js';
import { markdown, text } from './report.js';
import { failing, scan, SEVERITIES } from './scan.js';

/**
 * Entry point for both the GitHub Action and the CLI.
 * Action inputs arrive as INPUT_* environment variables; CLI flags: [path] --fail-on <level|none> --include-dev --markdown --json.
 */
type Options = { root: string; failOn: Severity | 'none'; includeDev: boolean; format: 'text' | 'markdown' | 'json' };

export function parseOptions(argv: string[], env: NodeJS.ProcessEnv): Options {
  const inAction = env.GITHUB_ACTIONS === 'true' && env.INPUT_PATH !== undefined;
  let root = inAction ? env.INPUT_PATH || '.' : '.';
  let failOn = (inAction ? env['INPUT_FAIL-ON'] : undefined) || 'high';
  let includeDev = inAction ? env['INPUT_INCLUDE-DEV'] === 'true' : false;
  let format: Options['format'] = 'text';
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--fail-on') failOn = argv[++i] ?? failOn;
    else if (arg === '--include-dev') includeDev = true;
    else if (arg === '--markdown') format = 'markdown';
    else if (arg === '--json') format = 'json';
    else if (arg === '--help' || arg === '-h') {
      console.log('Usage: aegis-solana-guard [path] [--fail-on critical|high|medium|low|none] [--include-dev] [--markdown|--json]');
      process.exit(0);
    } else if (!arg.startsWith('-')) root = arg;
  }
  failOn = failOn.toLowerCase();
  if (failOn !== 'none' && !SEVERITIES.includes(failOn as Severity)) throw new Error(`fail-on must be one of ${SEVERITIES.join(', ')}, none`);
  return { root: path.resolve(env.GITHUB_WORKSPACE && inAction ? path.join(env.GITHUB_WORKSPACE, root) : root), failOn: failOn as Options['failOn'], includeDev, format };
}

export async function run(argv = process.argv.slice(2), env = process.env): Promise<number> {
  const options = parseOptions(argv, env);
  const result = await scan(options.root, new OsvClient());
  const failed = failing(result, options.failOn, options.includeDev);
  const md = markdown(result, failed);
  if (options.format === 'json') console.log(JSON.stringify({ ...result, failed: failed.length }, null, 2));
  else console.log(options.format === 'markdown' ? md : text(result, failed));
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${md}\n`);
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `findings=${result.findings.length}\nfailed=${failed.length}\n`);
  if (env.GITHUB_ACTIONS === 'true') {
    for (const f of failed) console.log(`::error file=${f.dep.file},title=${f.advisory.severity} ${f.advisory.id}::${f.dep.name}@${f.dep.version}: ${f.advisory.summary}`);
  }
  return failed.length ? 1 : 0;
}
