import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardCovenant,
    CAT20State,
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
} from '@pearl/cat-sdk';
import {
    PubKey,
    ExtPsbt,
    Witness,
    getBackTraceInfo,
    fill,
    toByteString,
    STATE_OUTPUT_COUNT_MAX,
    uint8ArrayToHex,
    TX_INPUT_COUNT_MAX,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { createFt, TestFt } from './utils/testFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { TestNft, createNft } from './utils/testNFTGenerater';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

describe('Test incorrect state for ft/nft', () => {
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

    function expectFtOutput(psbt: ExtPsbt, ft: TestFt): void {
        expectAllInputsVerify(psbt);
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
        const expectedOutput = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
            amount: 1000n,
        });
        expect(uint8ArrayToHex(psbt.txOutputs[1].script)).to.equal(expectedOutput.lockingScriptHex);
        expect(psbt.getTxoStateHashes()[0]).to.equal(
            CAT20StateLib.stateHash({ ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr, amount: 1000n }),
        );
    }

    function expectNftOutputs(psbt: ExtPsbt, nft: TestNft): void {
        expectAllInputsVerify(psbt);
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
        [0n, 1n].forEach((localId, i) => {
            const expectedOutput = new CAT721Covenant(nft.generater.deployInfo.minterAddr, {
                ownerAddr: nft.tracedUtxos[i].nft.state.ownerAddr,
                localId,
            });
            expect(uint8ArrayToHex(psbt.txOutputs[i + 1].script)).to.equal(expectedOutput.lockingScriptHex);
            expect(psbt.getTxoStateHashes()[i]).to.equal(
                CAT721StateLib.stateHash({ ownerAddr: nft.tracedUtxos[i].nft.state.ownerAddr, localId }),
            );
        });
    }

    it('control: correct FT output and guard states verify and pin the output', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt } = await buildFtSpend(ft, false, false);
        expectFtOutput(psbt, ft);
    });

    it('CAT20 rejects an incorrect output state with a correct guard state', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt, guardInputIndex } = await buildFtSpend(ft, true, false);
        const reason = expectInputRejectedByVm(psbt, guardInputIndex, 'SCRIPT_ERR_NUMEQUALVERIFY');
        console.log('incorrect FT output state VM reason:', reason);
    });

    it('control: correct FT output state with the guard-state variant verifies', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt } = await buildFtSpend(ft, false, false);
        expectFtOutput(psbt, ft);
    });

    it('CAT20 rejects a correct output state with an incorrect guard state', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt, guardInputIndex } = await buildFtSpend(ft, false, true);
        const reason = expectInputRejectedByVm(psbt, guardInputIndex, 'SCRIPT_ERR_NUMEQUALVERIFY');
        console.log('incorrect FT guard state VM reason:', reason);
    });

    it('control: correct FT output and guard states verify in the combined variant', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt } = await buildFtSpend(ft, false, false);
        expectFtOutput(psbt, ft);
    });

    it('CAT20 rejects incorrect output and guard states together', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt, guardInputIndex } = await buildFtSpend(ft, true, true);
        const reason = expectInputRejectedByVm(psbt, guardInputIndex, 'SCRIPT_ERR_NUMEQUALVERIFY');
        console.log('incorrect FT output and guard states VM reason:', reason);
    });

    it('control: correct NFT output and guard states verify and pin both outputs', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt } = await buildNftSpend(nft, false, false);
        expectNftOutputs(psbt, nft);
    });

    it('CAT721 rejects an incorrect output state with a correct guard state', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt, guardInputIndex } = await buildNftSpend(nft, true, false);
        const reason = expectInputRejectedByVm(psbt, guardInputIndex, 'SCRIPT_ERR_EQUALVERIFY');
        console.log('incorrect NFT output state VM reason:', reason);
    });

    it('control: correct NFT output state with the guard-state variant verifies', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt } = await buildNftSpend(nft, false, false);
        expectNftOutputs(psbt, nft);
    });

    it('CAT721 rejects a correct output state with an incorrect guard state', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt } = await buildNftSpend(nft, false, true);
        const reason = expectInputRejectedByVm(psbt, 0, 'SCRIPT_ERR_EQUALVERIFY');
        console.log('incorrect NFT guard state VM reason:', reason);
    });

    it('control: correct NFT output and guard states verify in the combined variant', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt } = await buildNftSpend(nft, false, false);
        expectNftOutputs(psbt, nft);
    });

    it('CAT721 rejects incorrect output and guard states together', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt } = await buildNftSpend(nft, true, true);
        const reason = expectInputRejectedByVm(psbt, 0, 'SCRIPT_ERR_EQUALVERIFY');
        console.log('incorrect NFT output and guard states VM reason:', reason);
    });

    async function buildFtSpend(
        ft: TestFt,
        incorrectOutput: boolean,
        incorrectGuard: boolean,
    ): Promise<{ psbt: ExtPsbt; guardInputIndex: number }> {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.deployerAddr = toTokenAddress(mainAddress);
        guardState.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        guardState.tokenAmounts[0] = incorrectGuard ? 2000n : 1000n;
        ft.tracedUtxos.forEach((utxo, i) => {
            guardState.inputStateHashes[i] = CAT20StateLib.stateHash(utxo.token.state);
            guardState.tokenScriptIndexes[i] = 0n;
        });
        const guardCovenant = new CAT20GuardCovenant(guardState, undefined, 'guard2TokenTypes');
        const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
        const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
        guardPsbt.combine(ExtPsbt.fromHex(signedGuard)).finalizeAllInputs();
        guardCovenant.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        ft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.token));
        psbt.addCovenantInput(guardCovenant, guardCovenant.selectedAlias);
        const outputState: CAT20State = {
            ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
            amount: incorrectOutput ? 1001n : 1000n,
        };
        const outputToken = new CAT20Covenant(ft.generater.deployInfo.minterAddr, outputState);
        psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE).change(mainAddress, 0);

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
        return { psbt, guardInputIndex };
    }

    async function buildNftSpend(
        nft: TestNft,
        incorrectOutput: boolean,
        incorrectGuard: boolean,
    ): Promise<{ psbt: ExtPsbt; guardInputIndex: number }> {
        const guardState = CAT721Guard.createEmptyState();
        guardState.nftScripts[0] = nft.tracedUtxos[0].nft.lockingScriptHex;
        nft.tracedUtxos.forEach((utxo, i) => {
            guardState.nftScriptIndexes[i] = 0n;
            guardState.inputStateHashes[i] = incorrectGuard
                ? toByteString('')
                : CAT721StateLib.stateHash(utxo.nft.state);
        });
        const guardCovenant = new CAT721GuardCovenant(guardState);
        const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
        const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
        guardPsbt.combine(ExtPsbt.fromHex(signedGuard)).finalizeAllInputs();
        guardCovenant.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));

        const guardInputIndex = nft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        nft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.nft));
        psbt.addCovenantInput(guardCovenant);
        const outputNfts = nft.tracedUtxos.map(
            (utxo, i) =>
                new CAT721Covenant(nft.generater.deployInfo.minterAddr, {
                    ownerAddr: utxo.nft.state.ownerAddr,
                    localId: utxo.nft.state.localId + (incorrectOutput && i === 0 ? 1n : 0n),
                }),
        );
        outputNfts.forEach((outputNft) => psbt.addCovenantOutput(outputNft, Postage.NFT_POSTAGE));

        const witnesses: Witness[] = [];
        const nftContracts: CAT721[] = [];
        let guardContract: CAT721Guard;
        const nftInvoke = (inputIndex: number) => (contract: CAT721, curPsbt: ExtPsbt) => {
            const trace = nft.tracedUtxos[inputIndex].trace;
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
            nftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT721Guard, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(
                curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))),
                ownerAddrOrScripts,
                0,
            );
            applyArray(
                outputNfts.map((outputNft) => outputNft.state.ownerAddr),
                ownerAddrOrScripts,
                0,
            );
            const outputLocalIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray(
                outputNfts.map((outputNft) => outputNft.state.localId),
                outputLocalIds,
                0,
            );
            const nftScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray(
                outputNfts.map(() => 0n),
                nftScriptIndexes,
                0,
            );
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
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        nft.tracedUtxos.forEach((_utxo, inputIndex) => nftInvoke(inputIndex)(nftContracts[inputIndex], psbt));
        guardInvoke(guardContract!, psbt);
        for (let i = 0; i < psbt.txInputs.length; i++) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return { psbt, guardInputIndex };
    }
});
