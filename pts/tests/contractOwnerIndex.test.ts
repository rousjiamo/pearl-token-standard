import { expect } from 'chai';
import {
    CAT20,
    CAT20GuardCovenant,
    CAT20StateLib,
    CAT721,
    CAT721Guard,
    CAT721StateLib,
} from '@pearl/cat-sdk';
import { sha256, PubKey, Sig } from '@scrypt-inc/scrypt-ts-btc';
import { loadAllArtifacts } from './features/cat20/utils';

/**
 * Contract-owner input check (method level): a token owned by a contract hash names the input that
 * carries that contract. The named input is never the token input itself and
 * never the guard input; any other input whose script hashes to the owner is
 * accepted. The script-VM counterpart is contractOwnerIndexVm.test.ts.
 *
 * Layout of every case: input 0 = the token, input 1 = the guard,
 * input 2 = another contract (scriptC).
 */
const tokenScript = `5120${'11'.repeat(32)}`;
const guardScript = `5120${'22'.repeat(32)}`;
const scriptC = `5120${'77'.repeat(32)}`;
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

const contractArgs = (index: bigint) => ({
    userPubKeyPrefix: '',
    userXOnlyPubKey: '' as unknown as PubKey,
    userSig: '' as unknown as Sig,
    contractInputIndexVal: index,
});

function runCat20(ownerAddr: string, index: bigint): void {
    const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
    guardState.tokenScripts[0] = tokenScript;
    guardState.inputStateHashes[0] = CAT20StateLib.stateHash({ ownerAddr, amount: 1n });
    guardState.tokenScriptIndexes[0] = 0n;
    guardState.tokenAmounts[0] = 1n;
    const ft = new CAT20(minterScript, guardScript);
    Object.assign(ft, {
        state: { ownerAddr, amount: 1n },
        backtraceToScript: () => undefined,
        checkInputStateHash: () => undefined,
        extendMethodArgs: () => undefined,
    });
    ft.spentFromInput(fakeCtx([tokenScript, guardScript, scriptC]), 0);
    ft.unlock(contractArgs(index), guardState, 1n, undefined as never);
}

function runCat721(ownerAddr: string, index: bigint): void {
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
    nft.spentFromInput(fakeCtx([tokenScript, guardScript, scriptC]), 0);
    nft.unlock(contractArgs(index), guardState, 1n, undefined as never);
}

describe('the owning contract input is another input (method level)', () => {
    before(() => {
        loadAllArtifacts();
    });

    for (const [name, run] of [
        ['CAT20', runCat20],
        ['CAT721', runCat721],
    ] as const) {
        describe(name, () => {
            it('accepts an owner hash matched by another contract input', () => {
                expect(() => run(sha256(scriptC), 2n)).to.not.throw();
            });

            it('rejects an owner hash matched only by naming the token input itself', () => {
                expect(sha256(tokenScript)).to.not.equal(sha256(scriptC));
                expect(() => run(sha256(tokenScript), 0n)).to.throw('Execution failed');
            });

            it('rejects an owner hash matched only by naming the guard input', () => {
                expect(() => run(sha256(guardScript), 1n)).to.throw('Execution failed');
            });

            it('still rejects an owner hash no input carries', () => {
                expect(() => run(sha256(scriptC), 0n)).to.throw('Execution failed');
            });
        });
    }
});
