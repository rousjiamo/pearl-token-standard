// Ensures the package's scrypt index binds the full public surface: the
// compile entry only binds its own import graph, while downstream
// consumers relink every exported symbol from this index.
import { readFileSync, writeFileSync } from 'node:fs';

const SURFACE = {
  OwnerUtils: 'utils/ownerUtils.scrypt.tpl',
  CAT20State: 'cat20/types.scrypt.tpl',
  CAT20StateLib: 'cat20/cat20State.scrypt.tpl',
  CAT20GuardConstState: 'cat20/types.scrypt.tpl',
  TxUtils: '../../../node_modules/@scrypt-inc/scrypt-ts-btc/assets/.templates/smart-contract/builtin-libs/txUtils.scrypt.scrypt.tpl',
  CAT20GuardStateLib: 'cat20/cat20GuardState.scrypt.tpl',
  ContractUnlockArgs: 'types.scrypt.tpl',
  BacktraceInfo: '../../../node_modules/@scrypt-inc/scrypt-ts-btc/assets/.templates/smart-contract/types/structs.scrypt.scrypt.tpl',
  CAT20: 'cat20/cat20.scrypt.tpl',
  SafeMath: 'utils/safeMath.scrypt.tpl',
  CAT20Guard1TokenType: 'cat20/cat20Guard1TokenType.scrypt.tpl',
  CAT20Guard2TokenTypes: 'cat20/cat20Guard2TokenTypes.scrypt.tpl',
  FTClosedMinterState: 'cat20/types.scrypt.tpl',
  CAT20ClosedMinter: 'cat20/minters/cat20ClosedMinter.scrypt.tpl',
  FTOpenMinterState: 'cat20/types.scrypt.tpl',
  CAT20OpenMinter: 'cat20/minters/cat20OpenMinter.scrypt.tpl',
  CAT721GuardConstState: 'cat721/types.scrypt.tpl',
  CAT721GuardStateLib: 'cat721/cat721GuardState.scrypt.tpl',
  CAT721State: 'cat721/types.scrypt.tpl',
  CAT721StateLib: 'cat721/cat721State.scrypt.tpl',
  CAT721: 'cat721/cat721.scrypt.tpl',
  CAT721Guard: 'cat721/cat721Guard.scrypt.tpl',
  CAT721ClosedMinterState: 'cat721/types.scrypt.tpl',
  CAT721ClosedMinter: 'cat721/minters/cat721ClosedMinter.scrypt.tpl',
  CAT721MerkleLeaf: 'cat721/types.scrypt.tpl',
  CAT721OpenMinterMerkleTree: 'cat721/minters/cat721OpenMinterMerkleTree.scrypt.tpl',
  CAT721OpenMinterState: 'cat721/types.scrypt.tpl',
  CAT721OpenMinter: 'cat721/minters/cat721OpenMinter.scrypt.tpl',
  ReusableGuardOwner: 'tests/reusableGuardOwner.scrypt.tpl',
};

const idxPath = new URL('../scrypt.index.json', import.meta.url);
const idx = JSON.parse(readFileSync(idxPath, 'utf8'));
const have = new Set(idx.bindings.map((b) => b.symbol));
let added = 0;
for (const [symbol, path] of Object.entries(SURFACE)) {
  if (!have.has(symbol)) {
    idx.bindings.push({ symbol, path });
    added++;
  }
}
writeFileSync(idxPath, JSON.stringify(idx, null, 1) + '\n');
console.log(`scrypt index: ${idx.bindings.length} bindings (${added} added from the public surface map)`);
