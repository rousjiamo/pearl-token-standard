// Contract artifact integrity gate: artifacts/*.json must be exactly the 19 main
// artifacts below; contract hex non-empty, library hex empty. Hex value drift is out of scope (hex baseline gate).
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const root = join(process.cwd(), 'artifacts');

// The 9 contract artifacts: hex must be non-empty
const CONTRACTS = new Set([
  'cat20/cat20.json',
  'cat20/cat20Guard1TokenType.json',
  'cat20/cat20Guard2TokenTypes.json',
  'cat20/minters/cat20ClosedMinter.json',
  'cat20/minters/cat20OpenMinter.json',
  'cat721/cat721.json',
  'cat721/cat721Guard.json',
  'cat721/minters/cat721ClosedMinter.json',
  'cat721/minters/cat721OpenMinter.json',
]);

// Full set of 19 main artifacts (the 10 library ones must have an empty-string hex)
const EXPECTED = new Set([
  ...CONTRACTS,
  'cat20/cat20GuardState.json',
  'cat20/cat20State.json',
  'cat20/types.json',
  'cat721/cat721GuardState.json',
  'cat721/cat721State.json',
  'cat721/types.json',
  'cat721/minters/cat721OpenMinterMerkleTree.json',
  'types.json',
  'utils/ownerUtils.json',
  'utils/safeMath.json',
]);

function walk(dir, out) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith('.') || (dir === root && e.name === 'tests' && e.isDirectory())) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.json')) out.push(relative(root, p).split(sep).join('/'));
  }
}

if (!existsSync(root)) {
  throw new Error(`Missing generated contract directory: ${root}`);
}

const actual = [];
walk(root, actual);
actual.sort();
const expectedSorted = [...EXPECTED].sort();
if (JSON.stringify(actual) !== JSON.stringify(expectedSorted)) {
  throw new Error(
    `Unexpected artifact set: ${actual.join(', ') || '(empty)'}; expected ${expectedSorted.join(', ')}`
  );
}

for (const rel of expectedSorted) {
  const artifact = JSON.parse(readFileSync(join(root, rel), 'utf-8'));
  if (typeof artifact.hex !== 'string') {
    throw new Error(`${rel}: missing lockingScript hex (string)`);
  }
  if (CONTRACTS.has(rel) ? artifact.hex.length === 0 : artifact.hex.length !== 0) {
    throw new Error(
      CONTRACTS.has(rel)
        ? `${rel}: empty lockingScript hex (contract artifact)`
        : `${rel}: non-empty hex on library artifact (expected empty string)`
    );
  }
  if (typeof artifact.contract !== 'string') {
    throw new Error(`${rel}: contract name must be a string`);
  }
  const isTypes = rel.endsWith('types.json');
  if (!isTypes && artifact.contract.length === 0) {
    throw new Error(`${rel}: empty contract name`);
  }
}

console.log(`sdk artifacts ok: ${expectedSorted.length}/19 (${CONTRACTS.size} contract hex + ${expectedSorted.length - CONTRACTS.size} library empty)`);
