import { expect } from 'chai';
import { CAT721, CAT721Guard, CAT721StateLib } from '@pearl/cat-sdk';
import { PubKey, Sig, sha256 } from '@scrypt-inc/scrypt-ts-btc';
import { loadAllArtifacts } from './features/cat20/utils';

const tokenScript = `5120${'11'.repeat(32)}`;
const guardScript = `5120${'22'.repeat(32)}`;
const otherScript = `5120${'77'.repeat(32)}`;
const minterScript = `5120${'88'.repeat(32)}`;

function fakeCtx(spentScripts: string[]) {
    return {
        isFinalizing: true,
        setSighashType: () => undefined,
        getInputCtx: () => ({
            shPreimage: {},
            inputIndexVal: 0n,
            inputCount: BigInt(spentScripts.length),
            prevouts: [],
            prevout: {},
            spentScripts: [...spentScripts, ...Array(6 - spentScripts.length).fill('')],
            spentAmounts: [],
            inputStateProofs: [],
            inputStateProof: {},
            nextStateHashes: [],
        }),
    } as never;
}

function runCat721WithGuardCount(guardCount: 1 | 2): void {
    const ownerAddr = sha256(otherScript);
    const guardState = CAT721Guard.createEmptyState();
    guardState.nftScripts[0] = tokenScript;
    guardState.nftScriptIndexes[0] = 0n;
    guardState.inputStateHashes[0] = CAT721StateLib.stateHash({ ownerAddr, localId: 0n });
    const nft = new CAT721(minterScript, guardScript);
    Object.assign(nft, {
        state: { ownerAddr, localId: 0n },
        backtraceToScript: () => undefined,
        checkInputStateHash: () => undefined,
        extendMethodArgs: () => undefined,
    });
    nft.spentFromInput(fakeCtx([tokenScript, guardScript, otherScript, guardCount === 2 ? guardScript : '']), 0);
    nft.unlock(
        {
            userPubKeyPrefix: '',
            userXOnlyPubKey: '' as unknown as PubKey,
            userSig: '' as unknown as Sig,
            contractInputIndexVal: 2n,
        },
        guardState,
        1n,
        undefined as never,
    );
}

describe('risk 11: CAT721 guard checks', () => {
    before(() => {
        loadAllArtifacts();
    });

    it('risk 11: CAT721 unlock accepts two guard inputs', () => {
        expect(() => runCat721WithGuardCount(1)).to.not.throw();
        expect(() => runCat721WithGuardCount(2)).to.not.throw();
    });

    it('risk 11: CAT721 checkGuardState rejects a negative script index', () => {
        const stateHash = CAT721StateLib.stateHash({ ownerAddr: `5120${'33'.repeat(32)}`, localId: 0n });
        const guardState = CAT721Guard.createEmptyState();
        guardState.nftScripts[0] = tokenScript;
        guardState.inputStateHashes[0] = stateHash;
        guardState.nftScriptIndexes[0] = -1n;
        const nft = new CAT721(minterScript, guardScript);
        expect(() => nft.checkGuardState(guardState, tokenScript, stateHash, 0n)).to.throw('Execution failed');
    });
});
