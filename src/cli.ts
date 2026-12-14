#!/usr/bin/env node
import { run } from './main.js';

run().then(
  (code) => process.exit(code),
  (error: unknown) => {
    console.error(`Aegis Solana Guard failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(2);
  },
);
