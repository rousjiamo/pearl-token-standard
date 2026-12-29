// Empty-state bootstrap: compile's TS type check needs artifacts/*.json to exist.
// Creates only missing stubs ({}), never overwrites compiled outputs. Aggregate-repo overlay (not from any source repo).
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';

const pkgs = ['pts'];
let n = 0;
for (const pkg of pkgs) {
  const src = readFileSync(join(pkg, 'src/artifact.ts'), 'utf-8');
  const paths = [...new Set([...src.matchAll(/artifacts\/([a-zA-Z0-9/_]+)\.json/g)].map(m => m[1]))];
  for (const p of paths) {
    const f = join(pkg, 'artifacts', `${p}.json`);
    if (!existsSync(f)) {
      mkdirSync(dirname(f), { recursive: true });
      writeFileSync(f, '{}');
      n++;
    }
  }
}
console.log(`bootstrap-stubs: ${n} stub(s) created`);
