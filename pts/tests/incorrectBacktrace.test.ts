import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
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
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardCovenant,
    CAT20StateLib,
    CAT721,
    CAT721Covenant,
    CAT721Guard,
    CAT721GuardCovenant,
    CAT721StateLib,
    Postage,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
    unlockCAT20Guard,
} from '../src';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { createFt, TestFt } from './utils/testFTGenerater';
import { createNft, TestNft } from './utils/testNFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

describe('Test Incorrect BacktraceInfo', () => {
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

    function expectRootBytes(psbt: ExtPsbt): void {
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
    }

    it('control: exact CAT20 ancestry verifies and pins the output state', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const psbt = await buildFtSpend(ft, false);
        expectAllInputsVerify(psbt);
        expectRootBytes(psbt);
        const expectedOutput = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: tokenReceiverAddr,
            amount: 1000n,
        });
        expect(uint8ArrayToHex(psbt.txOutputs[1].script)).to.equal(expectedOutput.lockingScriptHex);
        expect(psbt.getTxoStateHashes()[0]).to.equal(
            CAT20StateLib.stateHash({ ownerAddr: tokenReceiverAddr, amount: 1000n }),
        );
    });

    it('CAT20 rejects an incorrect previous-previous transaction on the VM', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const psbt = await buildFtSpend(ft, true);
        const reason = expectInputRejectedByVm(psbt, 0, 'SCRIPT_ERR_EQUALVERIFY');
        console.log('incorrect CAT20 backtrace VM reason:', reason);
    });

    it('control: exact CAT721 ancestry verifies and pins the output state', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 1, mainAddress);
        const psbt = await buildNftSpend(nft, false);
        expectAllInputsVerify(psbt);
        expectRootBytes(psbt);
        const expectedOutput = new CAT721Covenant(nft.generater.deployInfo.minterAddr, {
            ownerAddr: tokenReceiverAddr,
            localId: 0n,
        });
        expect(uint8ArrayToHex(psbt.txOutputs[1].script)).to.equal(expectedOutput.lockingScriptHex);
        expect(psbt.getTxoStateHashes()[0]).to.equal(
            CAT721StateLib.stateHash({ ownerAddr: tokenReceiverAddr, localId: 0n }),
        );
    });

    it('CAT721 rejects an incorrect backtrace output index on the VM', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 1, mainAddress);
        const psbt = await buildNftSpend(nft, true);
        const reason = expectInputRejectedByVm(psbt, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
        console.log('incorrect CAT721 backtrace VM reason:', reason);
    });

    async function buildFtSpend(ft: TestFt, incorrectBacktrace: boolean): Promise<ExtPsbt> {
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
            amount: 1000n,
        });
        psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);

        const witnesses: Witness[] = [];
        const ftContracts: CAT20[] = [];
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;
        const ftInvoke = (inputIndex: number) => (contract: CAT20, curPsbt: ExtPsbt) => {
            const trace = ft.tracedUtxos[inputIndex].trace;
            const backtraceInfo = getBackTraceInfo(
                trace.prevTxHex,
                incorrectBacktrace ? trace.prevTxHex : trace.prevPrevTxHex,
                trace.prevTxInput,
            );
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardState,
                BigInt(guardInputIndex),
                backtraceInfo,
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
            applyArray(
                ft.tracedUtxos.map((utxo) => utxo.token.state),
                ftStates,
                0,
            );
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

    async function buildNftSpend(nft: TestNft, incorrectBacktrace: boolean): Promise<ExtPsbt> {
        const guardState = CAT721Guard.createEmptyState();
        guardState.nftScripts[0] = nft.tracedUtxos[0].nft.lockingScriptHex;
        nft.tracedUtxos.forEach((utxo, i) => {
            guardState.nftScriptIndexes[i] = 0n;
            guardState.inputStateHashes[i] = CAT721StateLib.stateHash(utxo.nft.state);
        });
        const guardCovenant = new CAT721GuardCovenant(guardState);
        {
            const psbt = new ExtPsbt()
                .spendUTXO(getDummyUtxo(mainAddress))
                .addCovenantOutput(guardCovenant, 1e8)
                .seal();
            const signedPsbtHex = await testSigner.signPsbt(psbt.toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        }

        const psbt = new ExtPsbt();
        nft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.nft));
        psbt.addCovenantInput(guardCovenant);
        const guardInputIndex = nft.tracedUtxos.length;
        const outputNft = new CAT721Covenant(nft.generater.deployInfo.minterAddr, {
            ownerAddr: tokenReceiverAddr,
            localId: nft.tracedUtxos[0].nft.state.localId,
        });
        psbt.addCovenantOutput(outputNft, Postage.NFT_POSTAGE);

        const witnesses: Witness[] = [];
        const nftContracts: CAT721[] = [];
        let guardContract: CAT721Guard;
        const nftInvoke = (inputIndex: number) => (contract: CAT721, curPsbt: ExtPsbt) => {
            const trace = nft.tracedUtxos[inputIndex].trace;
            const backtraceInfo = getBackTraceInfo(
                trace.prevTxHex,
                trace.prevPrevTxHex,
                incorrectBacktrace ? 3 : trace.prevTxInput,
            );
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardState,
                BigInt(guardInputIndex),
                backtraceInfo,
            );
            nftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT721Guard, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            const outputScripts = curPsbt.txOutputs
                .slice(1)
                .map((output) => toByteString(uint8ArrayToHex(output.script)));
            applyArray(outputScripts, ownerAddrOrScripts, 0);
            applyArray([outputNft.state.ownerAddr], ownerAddrOrScripts, 0);

            const outputLocalIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputNft.state.localId], outputLocalIds, 0);
            const nftScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], nftScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
            const nftStates = fill({ ownerAddr: toByteString(''), localId: 0n }, TX_INPUT_COUNT_MAX);
            applyArray(
                nft.tracedUtxos.map((utxo) => utxo.nft.state),
                nftStates,
                0,
            );
            contract.unlock(
                ownerAddrOrScripts,
                outputLocalIds,
                nftScriptIndexes,
                outputSatoshis,
                nftStates,
                BigInt(curPsbt.txOutputs.length - 1),
            );
            guardContract = contract;
            witnesses[guardInputIndex] = contract.methodCallToWitness();
        };

        nft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.nft, { invokeMethod: nftInvoke(inputIndex) });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, { invokeMethod: guardInvoke });
        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex));
        nft.tracedUtxos.forEach((_utxo, inputIndex) => nftInvoke(inputIndex)(nftContracts[inputIndex], psbt));
        guardInvoke(guardContract!, psbt);
        for (let i = 0; i < psbt.txInputs.length; i++) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return psbt;
    }
});
