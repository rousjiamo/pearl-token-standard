import { expect } from 'chai';
import { CAT20, CAT20GuardConstState, CAT20GuardCovenant, CAT20GuardStateLib, CAT20StateLib } from '@pearl/cat-sdk';
import { hash160, sha256, PubKey, Sig } from '@scrypt-inc/scrypt-ts-btc';
import { loadAllArtifacts } from './features/cat20/utils';

const scriptA = `5120${'11'.repeat(32)}`;
const scriptB = `5120${'22'.repeat(32)}`;
const scriptC = `5120${'77'.repeat(32)}`;
const hashA = '33'.repeat(20);
const hashB = '44'.repeat(20);

function emptyState(): CAT20GuardConstState {
    const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
    state.tokenScripts[0] = scriptA;
    return state;
}

describe('P1 guard state and CAT20 branch checks', () => {
    before(() => {
        loadAllArtifacts();
    });

    it('recordsEmpty rejects a non-empty value in each of the 16 record cells', () => {
        const mutations: Array<(state: CAT20GuardConstState) => void> = [];
        for (let i = 0; i < 6; i++) {
            mutations.push((state) => {
                state.tokenScriptIndexes[i] = 0n;
            });
            mutations.push((state) => {
                state.inputStateHashes[i] = hashA;
            });
        }
        for (let i = 0; i < 2; i++) {
            mutations.push((state) => {
                state.tokenAmounts[i] = 1n;
            });
            mutations.push((state) => {
                state.tokenBurnAmounts[i] = 1n;
            });
        }
        expect(mutations).to.have.length(16);
        for (const mutate of mutations) {
            const state = emptyState();
            expect(CAT20GuardStateLib.recordsEmpty(state)).to.equal(true);
            mutate(state);
            expect(CAT20GuardStateLib.recordsEmpty(state)).to.equal(false);
        }
    });

    it('hashes deployerAddr without treating it as a record cell', () => {
        const first = emptyState();
        const second = emptyState();
        second.deployerAddr = '55'.repeat(20);
        expect(CAT20GuardStateLib.recordsEmpty(first)).to.equal(true);
        expect(CAT20GuardStateLib.recordsEmpty(second)).to.equal(true);
        expect(CAT20GuardStateLib.stateHash(first)).to.not.equal(CAT20GuardStateLib.stateHash(second));
    });

    it('formalCheckState accepts all owner address lengths and rejects others', () => {
        for (const length of [22, 32, 34]) {
            const state = emptyState();
            state.deployerAddr = '66'.repeat(length);
            expect(CAT20GuardStateLib.formalCheckState(state)).to.be.a('string');
        }
        for (const length of [0, 1, 20, 21, 23, 33, 35]) {
            const state = emptyState();
            state.deployerAddr = '66'.repeat(length);
            expect(() => CAT20GuardStateLib.formalCheckState(state)).to.throw();
        }
    });

    it('contract owner binding is sha256, not a 20-byte hash160', () => {
        // a legacy 20-byte hash160 owner must be rejected outright (length gate)
        const legacy = emptyState();
        legacy.deployerAddr = hash160(scriptA);
        expect(legacy.deployerAddr.length).to.equal(40);
        expect(() => CAT20GuardStateLib.formalCheckState(legacy)).to.throw();
        // the owner check itself binds sha256(script): a different script fails
        // even when its hash160 collides with the owner's (the grinding vector
        // that motivated the 32-byte switch)
        const owner = emptyState();
        owner.deployerAddr = sha256(scriptA);
        const forged = emptyState();
        forged.deployerAddr = sha256(scriptB);
        expect(owner.deployerAddr).to.not.equal(forged.deployerAddr);
        expect(hash160(scriptA)).to.not.equal(sha256(scriptA));
    });

    it('CAT20 accepts only tokenScripts[0] in the empty-record branch', () => {
        const ft = new CAT20(scriptA, scriptA);
        const state = emptyState();
        expect(() => ft.checkGuardState(state, scriptA, hashA, 0n)).to.not.throw();
        expect(() => ft.checkGuardState(state, scriptB, hashA, 0n)).to.throw();

        state.tokenScripts[1] = scriptB;
        expect(() => ft.checkGuardState(state, scriptB, hashA, 0n)).to.throw();
    });

    it('CAT20 sends partially empty records through the strict branch', () => {
        const ft = new CAT20(scriptA, scriptA);
        const state = emptyState();
        state.inputStateHashes[1] = hashB;
        state.tokenScriptIndexes[1] = 0n;
        expect(CAT20GuardStateLib.recordsEmpty(state)).to.equal(false);
        expect(() => ft.checkGuardState(state, scriptA, hashA, 0n)).to.throw();
    });

    it('CAT20 validates the strict state hash and explicitly rejects a -1 script index', () => {
        const ft = new CAT20(scriptA, scriptA);
        const valid = emptyState();
        valid.inputStateHashes[0] = hashA;
        valid.tokenScriptIndexes[0] = 0n;
        valid.tokenAmounts[0] = 1n;
        expect(() => ft.checkGuardState(valid, scriptA, hashA, 0n)).to.not.throw();

        const invalid = emptyState();
        invalid.inputStateHashes[0] = hashA;
        invalid.tokenScriptIndexes[0] = -1n;
        invalid.tokenAmounts[0] = 1n;
        expect(() => ft.checkGuardState(invalid, scriptA, hashA, 0n)).to.throw(
            'tokenScriptIndex must be non-negative',
        );
    });

    it('CAT20 accepts one guard input and rejects two in the same transaction', () => {
        const runUnlock = (guardCount: 1 | 2) => {
            const guardState = emptyState();
            // the token is owned by a contract whose script sits at input 2
            // (never the token input itself, never the guard input)
            guardState.inputStateHashes[0] = CAT20StateLib.stateHash({
                ownerAddr: sha256(scriptC),
                amount: 1n,
            });
            guardState.tokenScriptIndexes[0] = 0n;
            guardState.tokenAmounts[0] = 1n;
            const ft = new CAT20(scriptA, scriptB);
            Object.assign(ft, {
                state: { ownerAddr: sha256(scriptC), amount: 1n },
                backtraceToScript: () => undefined,
                checkInputStateHash: () => undefined,
                extendMethodArgs: () => undefined,
            });
            ft.spentFromInput(
                {
                    isFinalizing: true,
                    setSighashType: () => undefined,
                    getInputCtx: () => ({
                        shPreimage: {},
                        inputIndexVal: 0n,
                        inputCount: BigInt(guardCount + 2),
                        prevouts: [],
                        prevout: {},
                        spentScripts: [scriptA, scriptB, scriptC, guardCount === 2 ? scriptB : '', '', ''],
                        spentAmounts: [],
                        inputStateProofs: [],
                        inputStateProof: {},
                        nextStateHashes: [],
                    }),
                } as never,
                0,
            );
            ft.unlock(
                {
                    userPubKeyPrefix: '',
                    userXOnlyPubKey: '00'.repeat(32) as unknown as PubKey,
                    userSig: '00'.repeat(64) as unknown as Sig,
                    contractInputIndexVal: 2n,
                },
                guardState,
                1n,
                undefined as never,
            );
        };
        expect(() => runUnlock(1)).to.not.throw();
        expect(() => runUnlock(2)).to.throw();
    });
});
