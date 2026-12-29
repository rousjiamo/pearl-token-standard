import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardCovenant,
    CAT20StateLib,
    Postage,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
    unlockCAT20Guard,
} from '@pearl/cat-sdk';
import {
    ExtPsbt,
    PubKey,
    Witness,
    bvmVerify,
    fill,
    getBackTraceInfo,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    TX_OUTPUT_COUNT_MAX,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { createFt, TestFt } from './utils/testFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

describe('Test ExtPsbt inputCount/outputCount exceed limit', () => {
    let mainAddress: string;
    let mainPubKey: {
        prefix: string;
        xOnlyPubKey: PubKey;
    };
    let ft: TestFt;

    before(async function () {
        this.timeout(120_000);
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
        ft = await createFt([1000n], mainAddress, 'test');
    });

    function expectValidSpend(psbt: ExtPsbt): void {
        expectAllInputsVerify(psbt);
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
        const expectedOutput = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: toTokenAddress(mainAddress),
            amount: 1000n,
        });
        expect(uint8ArrayToHex(psbt.txOutputs[1].script)).to.equal(expectedOutput.lockingScriptHex);
        expect(psbt.getTxoStateHashes()[0]).to.equal(
            CAT20StateLib.stateHash({ ownerAddr: toTokenAddress(mainAddress), amount: 1000n }),
        );
    }

    it('control: six inputs verify and pin the output state', async () => {
        const psbt = await buildSpend(4, 0);
        expect(psbt.txInputs.length).to.equal(TX_INPUT_COUNT_MAX);
        expectValidSpend(psbt);
    });

    it('CAT20 and guard reject a seven-input transaction on the VM', async () => {
        const psbt = await buildSpend(5, 0);
        expect(psbt.txInputs.length).to.equal(TX_INPUT_COUNT_MAX + 1);
        const tokenReason = expectInputRejectedByVm(psbt, 0, 'SCRIPT_ERR_EQUALVERIFY');
        const guardReason = expectInputRejectedByVm(psbt, 1, 'SCRIPT_ERR_EQUALVERIFY');
        console.log('seven-input CAT20 VM reason:', tokenReason);
        console.log('seven-input guard VM reason:', guardReason);
    });

    it('control: six outputs verify and pin the token output state', async () => {
        const psbt = await buildSpend(0, 4);
        expect(psbt.txOutputs.length).to.equal(TX_OUTPUT_COUNT_MAX);
        expectValidSpend(psbt);
    });

    it('guard rejects seven outputs while the CAT20 input verifies', async () => {
        const psbt = await buildSpend(0, 5);
        expect(psbt.txOutputs.length).to.equal(TX_OUTPUT_COUNT_MAX + 1);
        expect(bvmVerify(psbt, 0)).to.equal(true);
        const reason = expectInputRejectedByVm(psbt, 1, 'SCRIPT_ERR_VERIFY');
        console.log('seven-output guard VM reason:', reason);
    });

    function applySevenInputContextShim(psbt: ExtPsbt): void {
        const context = psbt.getInputCtx(1);
        const fullPrevouts = [...context.prevouts];
        const fullSpentAmounts = [...context.spentAmounts];
        const fullSpentScripts = [...context.spentScripts];
        expect(fullPrevouts.length).to.equal(TX_INPUT_COUNT_MAX + 1);
        expect(fullSpentAmounts.length).to.equal(TX_INPUT_COUNT_MAX + 1);
        expect(fullSpentScripts.length).to.equal(TX_INPUT_COUNT_MAX + 1);

        // Test-only shim: fixed ABI arrays contain six entries, but context
        // serialization still commits to all seven real transaction inputs.
        context.prevouts.length = TX_INPUT_COUNT_MAX;
        context.spentAmounts.length = TX_INPUT_COUNT_MAX;
        context.spentScripts.length = TX_INPUT_COUNT_MAX;
        context.prevouts.join = (separator?: string) => fullPrevouts.join(separator);
        context.spentAmounts.join = (separator?: string) => fullSpentAmounts.join(separator);
        context.spentScripts.reduce = fullSpentScripts.reduce.bind(
            fullSpentScripts,
        ) as typeof context.spentScripts.reduce;
        if (context.inputStateProofs && context.inputStateProofs.length > TX_INPUT_COUNT_MAX) {
            context.inputStateProofs.length = TX_INPUT_COUNT_MAX;
        }
    }

    async function buildSpend(dummyInputCount: number, plainOutputCount: number): Promise<ExtPsbt> {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        guardState.deployerAddr = toTokenAddress(mainAddress);
        const guardCovenant = new CAT20GuardCovenant(guardState, undefined, 'guard1TokenType');
        const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
        const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
        guardPsbt.combine(ExtPsbt.fromHex(signedGuard)).finalizeAllInputs();
        guardCovenant.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));

        const guardInputIndex = 1;
        const psbt = new ExtPsbt().addCovenantInput(ft.tracedUtxos[0].token);
        psbt.addCovenantInput(guardCovenant, guardCovenant.selectedAlias);
        let inputLimitError: unknown;
        for (let i = 0; i < dummyInputCount; i++) {
            try {
                psbt.spendUTXO(getDummyUtxo(mainAddress));
            } catch (error) {
                inputLimitError = error;
            }
        }
        if (dummyInputCount > TX_INPUT_COUNT_MAX - 2) {
            expect(inputLimitError).to.be.instanceOf(Error);
            expect((inputLimitError as Error).message).to.include('inputs which exceeds the limit of');
            // The post-mutation limit throw skips the seventh input's request.
            psbt.getSig(TX_INPUT_COUNT_MAX, { address: mainAddress });
        } else {
            expect(inputLimitError).to.equal(undefined);
        }
        expect(psbt.txInputs.length).to.equal(dummyInputCount + 2);

        const outputToken = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: toTokenAddress(mainAddress),
            amount: 1000n,
        });
        psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);
        let outputLimitError: unknown;
        for (let i = 0; i < plainOutputCount; i++) {
            try {
                psbt.addOutput({ address: mainAddress, value: 1000n });
            } catch (error) {
                outputLimitError = error;
            }
        }
        if (plainOutputCount > TX_OUTPUT_COUNT_MAX - 2) {
            expect(outputLimitError).to.be.instanceOf(Error);
            expect((outputLimitError as Error).message).to.include('outputs which exceeds the limit of');
        } else {
            expect(outputLimitError).to.equal(undefined);
        }
        expect(psbt.txOutputs.length).to.equal(plainOutputCount + 2);

        let tokenContract: CAT20;
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;
        const witnesses: Witness[] = [];
        const tokenInvoke = (contract: CAT20, curPsbt: ExtPsbt) => {
            const trace = ft.tracedUtxos[0].trace;
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(0, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardState,
                BigInt(guardInputIndex),
                getBackTraceInfo(trace.prevTxHex, trace.prevPrevTxHex, trace.prevTxInput),
            );
            tokenContract = contract;
            witnesses[0] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(
                curPsbt.txOutputs
                    .slice(1, STATE_OUTPUT_COUNT_MAX + 1)
                    .map((output) => toByteString(uint8ArrayToHex(output.script))),
                ownerAddrOrScripts,
                0,
            );
            applyArray([outputToken.state.ownerAddr], ownerAddrOrScripts, 0);
            const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputToken.state.amount], outputTokens, 0);
            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], tokenScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1, STATE_OUTPUT_COUNT_MAX + 1), outputSatoshis, 0);
            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            ftStates[0] = ft.tracedUtxos[0].token.state;
            unlockCAT20Guard(
                contract,
                ownerAddrOrScripts,
                outputTokens,
                tokenScriptIndexes,
                outputSatoshis,
                ftStates,
                BigInt(curPsbt.txOutputs.length - 1),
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

        if (psbt.txInputs.length > TX_INPUT_COUNT_MAX) {
            psbt.seal();
            applySevenInputContextShim(psbt);
        }
        psbt.updateCovenantInput(0, ft.tracedUtxos[0].token, { invokeMethod: tokenInvoke });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, {
            contractAlias: guardCovenant.selectedAlias,
            invokeMethod: guardInvoke,
        });
        if (!psbt.isSealed) {
            psbt.seal();
        }
        const signed = await testSigner.signPsbt(psbt.toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        tokenInvoke(tokenContract!, psbt);
        guardInvoke(guardContract!, psbt);
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[0]) }));
        psbt.finalizeInput(guardInputIndex, () => ({
            finalScriptWitness: witnessStackToScriptWitness(witnesses[guardInputIndex]),
        }));
        for (let i = 2; i < psbt.txInputs.length; i++) {
            psbt.finalizeInput(i);
        }
        return psbt;
    }
});
