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
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { createFt, TestFt } from './utils/testFTGenerater';
import { testSigner } from './utils/testSigner';
import { loadAllArtifacts } from './features/cat20/utils';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

describe('Test for ft overflow', () => {
    const INT32_MAX = 2147483647n;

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

    it('control: the exact int32-max aggregate verifies and pins both outputs', async function () {
        this.timeout(120_000);
        const ft = await createFt([INT32_MAX - 1n, 1n], mainAddress, 'test');
        const psbt = await buildFtSpend(ft, 1n);
        expectAllInputsVerify(psbt);
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
        [INT32_MAX - 1n, 1n].forEach((amount, i) => {
            const expectedOutput = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
                ownerAddr: toTokenAddress(mainAddress),
                amount,
            });
            expect(uint8ArrayToHex(psbt.txOutputs[i + 1].script)).to.equal(expectedOutput.lockingScriptHex);
            expect(psbt.getTxoStateHashes()[i]).to.equal(
                CAT20StateLib.stateHash({ ownerAddr: toTokenAddress(mainAddress), amount }),
            );
        });
    });

    it('CAT20 guard rejects an aggregate one above int32 max on the VM', async function () {
        this.timeout(120_000);
        const ft = await createFt([INT32_MAX - 1n, 2n], mainAddress, 'test');
        const psbt = await buildFtSpend(ft, 2n);
        expect(bvmVerify(psbt, 0)).to.equal(true);
        expect(bvmVerify(psbt, 1)).to.equal(true);
        const reason = expectInputRejectedByVm(psbt, 2, 'SCRIPT_ERR_UNKNOWN_ERROR');
        console.log('aggregate CAT20 overflow VM reason:', reason);
    });

    async function buildFtSpend(ft: TestFt, secondAmount: bigint): Promise<ExtPsbt> {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        guardState.deployerAddr = toTokenAddress(mainAddress);
        const guardCovenant = new CAT20GuardCovenant(guardState, undefined, 'guard1TokenType');
        const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
        const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
        guardPsbt.combine(ExtPsbt.fromHex(signedGuard)).finalizeAllInputs();
        guardCovenant.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        ft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.token));
        psbt.addCovenantInput(guardCovenant, guardCovenant.selectedAlias);
        const outputAmounts = [INT32_MAX - 1n, secondAmount];
        const outputTokens = outputAmounts.map(
            (amount) =>
                new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
                    ownerAddr: toTokenAddress(mainAddress),
                    amount,
                }),
        );
        outputTokens.forEach((outputToken) => psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE));
        psbt.change(mainAddress, 0);

        const witnesses: Witness[] = [];
        const ftContracts: CAT20[] = [];
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;
        const ftInvoke = (inputIndex: number) => (contract: CAT20, curPsbt: ExtPsbt) => {
            const trace = ft.tracedUtxos[inputIndex].trace;
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardState,
                BigInt(guardInputIndex),
                getBackTraceInfo(trace.prevTxHex, trace.prevPrevTxHex, trace.prevTxInput),
            );
            ftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(
                curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))),
                ownerAddrOrScripts,
                0,
            );
            applyArray(
                outputTokens.map((outputToken) => outputToken.state.ownerAddr),
                ownerAddrOrScripts,
                0,
            );
            const outputAmounts = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray(
                outputTokens.map((outputToken) => outputToken.state.amount),
                outputAmounts,
                0,
            );
            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray(
                outputTokens.map(() => 0n),
                tokenScriptIndexes,
                0,
            );
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            applyArray(
                ft.tracedUtxos.map((utxo) => utxo.token.state),
                ftStates,
                0,
            );
            unlockCAT20Guard(
                contract,
                ownerAddrOrScripts,
                outputAmounts,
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

        ft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.token, { invokeMethod: ftInvoke(inputIndex) });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, {
            contractAlias: guardCovenant.selectedAlias,
            invokeMethod: guardInvoke,
        });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        ft.tracedUtxos.forEach((_utxo, inputIndex) => ftInvoke(inputIndex)(ftContracts[inputIndex], psbt));
        guardInvoke(guardContract!, psbt);
        for (let i = 0; i < psbt.txInputs.length; i++) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return psbt;
    }
});
