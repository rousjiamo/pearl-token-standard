import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes, catToXOnly, getDummyUtxo, isP2TR, pubKeyPrefix, toTokenAddress, CAT20Covenant, unlockCAT20Guard } from '@pearl/cat-sdk';
import {
    PubKey,
    ExtPsbt,
    bvmVerify,
    getBackTraceInfo,
    fill,
    toByteString,
    STATE_OUTPUT_COUNT_MAX,
    uint8ArrayToHex,
    TX_INPUT_COUNT_MAX,
    Witness,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { createFt, TestFt } from './utils/testFTGenerater';
import {
    CAT20,
    CAT20GuardConstState,
    CAT20State,
    CAT20StateLib,
    Postage,
    CAT20GuardCovenant,
} from '@pearl/cat-sdk';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';

const { witnessStackToScriptWitness } = psbtutils;

/**
 * T4.3 (plan v0.8 §4.4): the guard state handed to the CAT20 contract must match
 * the state hash actually carried by the guard input on chain
 * (ft.ts `this.checkInputStateHash(guardInputIndex, guardStateHash)`).
 *
 * Unlike errorState.test.ts "should fail ft state correct, ftGuard state
 * incorrect" — which builds the guard UTXO from the same wrong state it later
 * hands to the CAT20 (so checkInputStateHash passes and the guard's own amount
 * check is what rejects) — here the guard UTXO is built from the TRUE state (A)
 * and spent with A, while the CAT20 inputs are unlocked with a state (B) that
 * differs from A in exactly one slot (tokenAmounts[0]). Only ft.ts
 * checkInputStateHash can catch this: the guard runs with A and passes its own
 * checks, and CAT20 reads tokenAmounts nowhere else.
 *
 * The rejection is proven at BOTH layers:
 * - TS simulation layer: finalizeAllInputs() re-runs the @method body, whose
 *   assert throws ('Execution failed').
 * - Script VM layer: the witness is materialized before the method body runs
 *   (SmartContract method decorator calls extendMethodArgs first and skips the
 *   body while the psbt is not finalizing — extPsbt.updateCovenantInput), so
 *   after signing we capture the fully-signed witness and finalize the inputs
 *   by attaching it directly, with no simulation in the way — exactly the
 *   transaction an attacker would build by hand. bvmVerify then runs the
 *   compiled script in the bitcoinjs Interpreter and must reject it, while the
 *   honestly-unlocked guard input of the SAME transaction still verifies.
 *
 * Red proof: comment out the checkInputStateHash line in ft.ts and BOTH
 * rejection cases must turn red (the simulation accepts the forged state and
 * the script VM accepts the forged witness), while the control case stays
 * green.
 */
describe('T4.3 CAT20 rejects guard state not matching the guard input on chain', () => {
    let mainAddress: string;
    let mainPubKey: {
        prefix: string;
        xOnlyPubKey: PubKey;
    };

    before(async () => {
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
    });

    function buildTrueGuardState(ft: TestFt): CAT20GuardConstState {
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        state.deployerAddr = toTokenAddress(mainAddress);
        return state;
    }

    function cloneGuardState(state: CAT20GuardConstState): CAT20GuardConstState {
        return {
            tokenScripts: [...state.tokenScripts] as typeof state.tokenScripts,
            tokenAmounts: [...state.tokenAmounts] as typeof state.tokenAmounts,
            tokenBurnAmounts: [...state.tokenBurnAmounts] as typeof state.tokenBurnAmounts,
            inputStateHashes: [...state.inputStateHashes] as typeof state.inputStateHashes,
            tokenScriptIndexes: [...state.tokenScriptIndexes] as typeof state.tokenScriptIndexes,
            deployerAddr: state.deployerAddr,
        };
    }

    it('control: guard state matching the guard input finalizes and verifies on the script VM', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const onChainState = buildTrueGuardState(ft);
        // hand the CAT20 exactly the state the guard input carries
        const claimedState = cloneGuardState(onChainState);

        const { psbt, guardInputIndex } = await buildGuardSpendTx(ft, onChainState, claimedState);
        psbt.finalizeAllInputs();
        expect(psbt.isFinalized).to.equal(true);

        // every input (CAT20 x1 + guard) must also unlock on the real compiled
        // script, not just in the TS simulation
        for (let i = 0; i <= guardInputIndex; i++) {
            expect(bvmVerify(psbt, i), `input ${i} should verify on the script VM`).to.equal(true);
        }
    });

    it('simulation layer rejects when the state handed to CAT20 differs from the guard input actual state', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const onChainState = buildTrueGuardState(ft);

        // B differs from A in exactly one slot: tokenAmounts[0] 1000 -> 2000
        const claimedState = cloneGuardState(onChainState);
        claimedState.tokenAmounts[0] = 2000n;

        const { psbt } = await buildGuardSpendTx(ft, onChainState, claimedState);
        expect(() => psbt.finalizeAllInputs()).to.throw('Execution failed');
    });

    it('script VM rejects the forged-state witness built without the simulation', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const onChainState = buildTrueGuardState(ft);

        const claimedState = cloneGuardState(onChainState);
        claimedState.tokenAmounts[0] = 2000n;

        const { psbt, guardInputIndex, witnesses } = await buildGuardSpendTx(ft, onChainState, claimedState);

        // finalize by attaching the captured (fully signed) witnesses directly:
        // no @method body ever runs, so the TS simulation cannot be what
        // rejects — this is the hand-built attacker transaction
        for (let i = 0; i <= guardInputIndex; i++) {
            psbt.finalizeInput(i, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witnesses[i]),
            }));
        }

        // sanity anchor: in this same transaction the honestly-unlocked guard
        // input verifies on the script VM, so a rejection below is caused by
        // the forged CAT20 state, not by a malformed transaction
        expect(bvmVerify(psbt, guardInputIndex)).to.equal(true);

        const vmResult = bvmVerify(psbt, 0);
        // interp.getErr() string when rejected, e.g. the opcode that failed
        console.log('T4.3 script VM rejection reason:', vmResult);
        expect(
            vmResult,
            'script VM must reject the CAT20 input unlocked with a forged guard state',
        ).to.not.equal(true);
    });

    /**
     * Build the guard UTXO from `onChainState` and spend it with `onChainState`
     * (all of the guard's own checks pass), but unlock every CAT20 input with
     * `claimedState`. Signs and combines the transaction, then re-invokes each
     * unlock once more so the captured witnesses carry the real signatures
     * (during the update phase the @method decorator materializes the witness
     * via extendMethodArgs and skips the method body entirely).
     */
    async function buildGuardSpendTx(
        ft: TestFt,
        onChainState: CAT20GuardConstState,
        claimedState: CAT20GuardConstState,
    ): Promise<{ psbt: ExtPsbt; guardInputIndex: number; witnesses: Witness[] }> {
        const guardCovenant = new CAT20GuardCovenant(onChainState);
        {
            const psbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        }

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        ft.tracedUtxos.forEach((utxo) => {
            psbt.addCovenantInput(utxo.token);
        });
        psbt.addCovenantInput(guardCovenant);

        // Add correct token as output
        const outputState: CAT20State = {
            ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
            amount: 1000n,
        };
        const outputToken = new CAT20Covenant(ft.generater.deployInfo.minterAddr, outputState);
        psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);
        psbt.change(mainAddress, 0);

        const witnesses: Witness[] = [];
        const ftContracts: CAT20[] = [];
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;

        const ftInvoke = (inputIndex: number) => (contract: CAT20, curPsbt: ExtPsbt) => {
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                claimedState,
                BigInt(guardInputIndex),
                getBackTraceInfo(ft.tracedUtxos[inputIndex].trace.prevTxHex, ft.tracedUtxos[inputIndex].trace.prevPrevTxHex, ft.tracedUtxos[inputIndex].trace.prevTxInput),
            );
            ftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };

        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            const outputScripts = curPsbt.txOutputs
                .slice(1)
                .map((output) => toByteString(uint8ArrayToHex(output.script)));
            applyArray(outputScripts, ownerAddrOrScripts, 0);
            applyArray([outputToken.state.ownerAddr], ownerAddrOrScripts, 0);

            const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputToken.state.amount], outputTokens, 0);

            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], tokenScriptIndexes, 0);

            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);

            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            const inputFtStates = ft.tracedUtxos.map((utxo) => utxo.token.state);
            applyArray(inputFtStates, ftStates, 0);

            const outputCount = curPsbt.txOutputs.length - 1; // exclude the state hash root output
            unlockCAT20Guard(
                contract,
                ownerAddrOrScripts,
                outputTokens,
                tokenScriptIndexes,
                outputSatoshis,
                ftStates,
                BigInt(outputCount),
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(guardInputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
            );
            guardContract = contract;
            witnesses[guardInputIndex] = contract.methodCallToWitness();
        };

        // first pass: register the signature requests and shape the witnesses
        ft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.token, {
                invokeMethod: ftInvoke(inputIndex),
            });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, {
            invokeMethod: guardInvoke,
        });

        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex));

        // Re-invoke each unlock now that real signatures are available: the
        // @method decorator materializes the witness (extendMethodArgs) first
        // and skips the method body while the psbt is not finalizing, so even
        // a forged claimedState gets a fully signed witness here without the
        // simulation throwing. This is what an attacker attaches on chain.
        ft.tracedUtxos.forEach((_utxo, inputIndex) => {
            ftInvoke(inputIndex)(ftContracts[inputIndex], psbt);
        });
        guardInvoke(guardContract!, psbt);

        return { psbt, guardInputIndex, witnesses };
    }
});
