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
    Ripemd160,
    Witness,
    fill,
    getBackTraceInfo,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { createFt, TestFt } from './utils/testFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

describe('Test Transfer Attack', () => {
    let mainAddress: string;
    let mainPubKey: {
        prefix: string;
        xOnlyPubKey: PubKey;
    };
    let tokenReceiverAddr: Ripemd160;

    before(async () => {
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
        tokenReceiverAddr = Ripemd160(toTokenAddress(mainAddress));
    });

    it('control: honest CAT20 input states verify and pin the output state', async function () {
        this.timeout(120_000);
        const ft = await createFt([10064n, 10064n], mainAddress, 'test');
        const psbt = await buildFtSpend(ft, false);
        expectAllInputsVerify(psbt);
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
        const expectedOutput = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: tokenReceiverAddr,
            amount: 20128n,
        });
        expect(uint8ArrayToHex(psbt.txOutputs[1].script)).to.equal(expectedOutput.lockingScriptHex);
        expect(psbt.getTxoStateHashes()[0]).to.equal(
            CAT20StateLib.stateHash({ ownerAddr: tokenReceiverAddr, amount: 20128n }),
        );
    });

    it('CAT20 rejects forged input-state amounts on the VM', async function () {
        this.timeout(120_000);
        const ft = await createFt([10064n, 10064n], mainAddress, 'test');
        const psbt = await buildFtSpend(ft, true);
        const reason = expectInputRejectedByVm(psbt, ft.tracedUtxos.length, 'SCRIPT_ERR_EQUALVERIFY');
        console.log('forged CAT20 input-state amounts VM reason:', reason);
    });

    async function buildFtSpend(ft: TestFt, forgeInputStates: boolean): Promise<ExtPsbt> {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        guardState.deployerAddr = toTokenAddress(mainAddress);
        const guardCovenant = new CAT20GuardCovenant(guardState);
        {
            const psbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        }

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        ft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.token));
        psbt.addCovenantInput(guardCovenant);
        const outputToken = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: tokenReceiverAddr,
            amount: forgeInputStates ? 5252983n : 20128n,
        });
        psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);

        const witnesses: Witness[] = [];
        const ftContracts: CAT20[] = [];
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;
        const ftInvoke = (inputIndex: number) => (contract: CAT20, curPsbt: ExtPsbt) => {
            const utxo = ft.tracedUtxos[inputIndex];
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardState,
                BigInt(guardInputIndex),
                getBackTraceInfo(utxo.trace.prevTxHex, utxo.trace.prevPrevTxHex, utxo.trace.prevTxInput),
            );
            ftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray([tokenReceiverAddr], ownerAddrOrScripts, 0);
            const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputToken.state.amount], outputTokens, 0);
            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], tokenScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);

            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            applyArray(
                ft.tracedUtxos.map((utxo) => ({ ...utxo.token.state })),
                ftStates,
                0,
            );
            if (forgeInputStates) {
                ftStates[0].amount = 5252944n;
                ftStates[1].amount = 39n;
            }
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

        ft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.token, { invokeMethod: ftInvoke(inputIndex) });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, { invokeMethod: guardInvoke });
        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex));
        ft.tracedUtxos.forEach((_utxo, inputIndex) => ftInvoke(inputIndex)(ftContracts[inputIndex], psbt));
        guardInvoke(guardContract!, psbt);
        for (let i = 0; i < psbt.txInputs.length; i++) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return psbt;
    }
});
