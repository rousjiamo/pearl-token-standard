import * as dotenv from 'dotenv';
dotenv.config();

import {
    expect } from 'chai';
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
 * C3a / S1 (plan v0.8 §2): guard1 must reject a guard state that claims a
 * token burn. The withdrawal contract (burn.ts) reads tokenBurnAmounts from
 * the guard state of the guard input and can only check that the input is the
 * guard tree — not which leaf — so a guard1 spend carrying a forged burn
 * claim must be rejected by guard1 itself.
 *
 * The forged claim lives in the LOCKED state: the attacker funds the guard
 * output with tokenBurnAmounts[0] = 100 (formalCheckState only requires
 * >= 0), then spends it via guard1 with token outputs summing to 900 —
 * arithmetic that the pre-C3a guard1 accepted (in == out + burn). The
 * strengthened guard1 requires burn == 0 and in == out.
 *
 * Both layers must reject (see T4.3 for the two-layer model):
 * - TS simulation layer: finalizeAllInputs() re-runs the @method body, whose
 *   assert throws ('Execution failed').
 * - Script VM layer: the witness is materialized before the method body runs
 *   (the @method decorator skips the body while the psbt is not finalizing),
 *   so after signing we capture the fully-signed witness and attach it with
 *   finalizeInput directly — the hand-built attacker transaction — and
 *   bvmVerify must reject it while the honestly-unlocked CAT20 input of the SAME
 *   transaction still verifies.
 *
 * Red proof: restore the old ending (in == out + burn via SafeMath.add) and
 * the attack case must turn green at BOTH layers, while the control stays
 * green either way.
 */
describe('C3a/S1: guard1 rejects a guard state claiming a token burn', () => {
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

    function buildClaimedBurnState(ft: TestFt, burnAmount: bigint): CAT20GuardConstState {
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        state.tokenBurnAmounts[0] = burnAmount;
        state.deployerAddr = toTokenAddress(mainAddress);
        return state;
    }

    it('control: a zero-burn state with input sum == output sum finalizes and verifies on the script VM', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt, guardInputIndex } = await buildGuard1SpendTx(ft, 0n, 1000n);
        psbt.finalizeAllInputs();
        expect(psbt.isFinalized).to.equal(true);

        // every input (CAT20 x1 + guard) must also unlock on the real compiled
        // script, not just in the TS simulation
        for (let i = 0; i <= guardInputIndex; i++) {
            expect(bvmVerify(psbt, i), `input ${i} should verify on the script VM`).to.equal(true);
        }
    });

    it('simulation layer rejects the forged-burn state (burn=100, outputs=900)', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt } = await buildGuard1SpendTx(ft, 100n, 900n);
        expect(() => psbt.finalizeAllInputs()).to.throw('Execution failed');
    });

    it('script VM rejects the forged-burn witness built without the simulation', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt, guardInputIndex, witnesses } = await buildGuard1SpendTx(ft, 100n, 900n);

        // finalize by attaching the captured (fully signed) witnesses directly:
        // no @method body ever runs, so the TS simulation cannot be what
        // rejects — this is the hand-built attacker transaction
        for (let i = 0; i <= guardInputIndex; i++) {
            psbt.finalizeInput(i, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witnesses[i]),
            }));
        }

        // Under the new CAT20 branch, the non-empty burn record also forces the
        // strict path and rejects the CAT20 input; the guard input rejects too.
        expect(bvmVerify(psbt, 0)).to.not.equal(true);

        const vmResult = bvmVerify(psbt, guardInputIndex);
        // interp.getErr() string when rejected
        console.log('C3a/S1 script VM rejection reason:', vmResult);
        expect(
            vmResult,
            'script VM must reject the guard1 input unlocked with a forged burn claim',
        ).to.not.equal(true);
    });

    /**
     * Fund a guard output whose LOCKED state carries `burnAmount` (this is the
     * attacker's previous transaction — formalCheckState only requires
     * burn >= 0, so a forged claim locks fine), then spend it via guard1
     * presenting exactly that state, with token outputs summing to
     * `outputAmount`. Signs and combines, then re-invokes each unlock once
     * more so the captured witnesses carry the real signatures.
     */
    async function buildGuard1SpendTx(
        ft: TestFt,
        burnAmount: bigint,
        outputAmount: bigint,
    ): Promise<{ psbt: ExtPsbt; guardInputIndex: number; witnesses: Witness[] }> {
        const claimedState = buildClaimedBurnState(ft, burnAmount);
        // the attacker hand-picks the guard1 leaf: honest SDK routing now sends
        // burns to guard2, but that routing is chain-side trustless only if the
        // leaf itself rejects a burn claim — which is what this file proves
        const guardCovenant = new CAT20GuardCovenant(claimedState, undefined, 'guard1TokenType');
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

        const outputState: CAT20State = {
            ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
            amount: outputAmount,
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
        // @method decorator materializes the witness first and skips the
        // method body while the psbt is not finalizing, so even the forged
        // burn claim gets a fully signed witness here without the simulation
        // throwing. This is what an attacker attaches on chain.
        ft.tracedUtxos.forEach((_utxo, inputIndex) => {
            ftInvoke(inputIndex)(ftContracts[inputIndex], psbt);
        });
        guardInvoke(guardContract!, psbt);

        return { psbt, guardInputIndex, witnesses };
    }
});
