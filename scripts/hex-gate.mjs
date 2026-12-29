// Hex parity gate: every artifact's lockingScript hex must hash-match the
// baseline (sha256 of the hex string). Any diff or missing file is red.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const base = JSON.parse(readFileSync(join(root, 'scripts/hex-baseline.json'), 'utf8')).entries;
let match = 0, diff = 0, missing = 0;
for (const [rel, expect] of Object.entries(base)) {
  let hex = null;
  try { hex = JSON.parse(readFileSync(join(root, rel), 'utf8')).hex; } catch { /* missing */ }
  if (hex == null) { missing++; console.error(`MISSING ${rel}`); continue; }
  const got = createHash('sha256').update(hex).digest('hex');
  if (got === expect) { match++; }
  else { diff++; console.error(`DIFF ${rel}\n  base ${expect}\n  cur  ${got}`); }
}
console.log(`hex-gate: ${match} match / ${diff} diff / ${missing} missing (baseline ${Object.keys(base).length} entries)`);
if (diff || missing) { console.error('hex-gate: stop on diff - report, do not continue'); process.exit(1); }
console.log('hex-gate: all green');
