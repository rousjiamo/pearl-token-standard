import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardConstState,
    CAT20GuardCovenant,
    CAT20StateLib,
    CAT721,
    CAT721Covenant,
    CAT721Guard,
    CAT721GuardConstState,
    CAT721GuardCovenant,
    CAT721StateLib,
    Postage,
    catToXOnly,
    getDummyUtxo,
    getStateProvableUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
    unlockCAT20Guard,
} from '../src';
import {
    ExtPsbt,
    PubKey,
    Witness,
    fill,
    getBackTraceInfo,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { createFt, TestFt } from './utils/testFTGenerater';
import { createNft, TestNft } from './utils/testNFTGenerater';
import { testSigner } from './utils/testSigner';
import { loadAllArtifacts } from './features/cat20/utils';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

type FtGuardVariant = 'missingGuard' | 'tokenScriptIndex' | 'duplicateScripts';

describe('Test the guard input, fake or missing', () => {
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

    function buildFtGuardState(ft: TestFt, variant: FtGuardVariant, honest: boolean): CAT20GuardConstState {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.deployerAddr = toTokenAddress(mainAddress);
        guardState.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        ft.tracedUtxos.forEach((utxo, i) => {
            guardState.inputStateHashes[i] = CAT20StateLib.stateHash(utxo.token.state);
            guardState.tokenScriptIndexes[i] = 0n;
        });

        if (variant === 'tokenScriptIndex') {
            guardState.tokenAmounts[0] = 1000n;
            guardState.tokenScriptIndexes[0] = honest ? 0n : 4n;
        } else if (variant === 'duplicateScripts' && !honest) {
            guardState.tokenScripts[1] = ft.tracedUtxos[0].token.lockingScriptHex;
            guardState.tokenAmounts[0] = 1000n;
            guardState.tokenAmounts[1] = 2000n;
            guardState.tokenScriptIndexes[1] = 1n;
        } else {
            guardState.tokenAmounts[0] = ft.tracedUtxos.reduce((acc, utxo) => acc + utxo.token.state.amount, 0n);
        }
        return guardState;
    }

    function expectFtOutput(psbt: ExtPsbt, ft: TestFt, amount: bigint): void {
        expectAllInputsVerify(psbt);
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
        const expectedOutput = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
            amount,
        });
        expect(uint8ArrayToHex(psbt.txOutputs[1].script)).to.equal(expectedOutput.lockingScriptHex);
        expect(psbt.getTxoStateHashes()[0]).to.equal(
            CAT20StateLib.stateHash({ ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr, amount }),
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

    it('control: a funded FT guard verifies and pins the output state', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n, 2000n], mainAddress, 'test');
        const { psbt } = await buildFtSpend(ft, 'missingGuard', true);
        expectFtOutput(psbt, ft, 3000n);
    });

    it('CAT20 rejects a missing guard input on the VM', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n, 2000n], mainAddress, 'test');
        const { psbt } = await buildFtSpend(ft, 'missingGuard', false);
        const reason = expectInputRejectedByVm(psbt, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
        console.log('missing FT guard VM reason:', reason);
    });

    it('control: an in-capacity tokenScriptIndex verifies and pins the output state', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt } = await buildFtSpend(ft, 'tokenScriptIndex', true);
        expectFtOutput(psbt, ft, 1000n);
    });

    it('CAT20 rejects an out-of-capacity tokenScriptIndex on the VM', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n], mainAddress, 'test');
        const { psbt, guardInputIndex } = await buildFtSpend(ft, 'tokenScriptIndex', false);
        const reason = expectInputRejectedByVm(psbt, guardInputIndex, 'SCRIPT_ERR_VERIFY');
        console.log('out-of-capacity tokenScriptIndex VM reason:', reason);
    });

    it('control: unique guard token scripts verify and pin the output state', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n, 2000n], mainAddress, 'test');
        const { psbt } = await buildFtSpend(ft, 'duplicateScripts', true);
        expectFtOutput(psbt, ft, 3000n);
    });

    it('CAT20 rejects duplicate guard token scripts on the VM', async function () {
        this.timeout(120_000);
        const ft = await createFt([1000n, 2000n], mainAddress, 'test');
        const { psbt, guardInputIndex } = await buildFtSpend(ft, 'duplicateScripts', false);
        const reason = expectInputRejectedByVm(psbt, guardInputIndex, 'SCRIPT_ERR_VERIFY');
        console.log('duplicate FT guard token scripts VM reason:', reason);
    });

    it('control: a funded NFT guard verifies and pins both output states', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt } = await buildNftSpend(nft, true);
        expectNftOutputs(psbt, nft);
    });

    it('CAT721 rejects a missing guard input on the VM', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 2, mainAddress);
        const { psbt } = await buildNftSpend(nft, false);
        const reason = expectInputRejectedByVm(psbt, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
        console.log('missing NFT guard VM reason:', reason);
    });

    it('risk 11: CAT721 rejects a negative input script index on the VM', async function () {
        this.timeout(120_000);
        const nft = await createNft('test', 1, mainAddress);
        const { psbt } = await buildNftSpend(nft, true, true);
        const reason = expectInputRejectedByVm(psbt, 0, /SCRIPT_ERR/);
        console.log('negative NFT input script index VM reason:', reason);
    });

    async function buildFtSpend(
        ft: TestFt,
        variant: FtGuardVariant,
        honest: boolean,
    ): Promise<{ psbt: ExtPsbt; guardInputIndex: number }> {
        const guardState = buildFtGuardState(ft, variant, honest);
        const guardCovenant = new CAT20GuardCovenant(guardState, undefined, 'guard2TokenTypes');
        const includeGuard = variant !== 'missingGuard' || honest;
        if (includeGuard) {
            const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
            const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
            guardPsbt.combine(ExtPsbt.fromHex(signedGuard)).finalizeAllInputs();
            guardCovenant.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));
        }

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        ft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.token));
        if (includeGuard) {
            psbt.addCovenantInput(guardCovenant, guardCovenant.selectedAlias);
        } else {
            psbt.spendUTXO(getStateProvableUtxo(mainAddress));
        }
        const outputAmount = ft.tracedUtxos.reduce((acc, utxo) => acc + utxo.token.state.amount, 0n);
        const outputToken = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
            amount: outputAmount,
        });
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
        if (includeGuard) {
            psbt.updateCovenantInput(guardInputIndex, guardCovenant, {
                contractAlias: guardCovenant.selectedAlias,
                invokeMethod: guardInvoke,
            });
        }
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        ft.tracedUtxos.forEach((_utxo, inputIndex) => ftInvoke(inputIndex)(ftContracts[inputIndex], psbt));
        if (includeGuard) {
            guardInvoke(guardContract!, psbt);
        }
        ft.tracedUtxos.forEach((_utxo, inputIndex) => {
            psbt.finalizeInput(inputIndex, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witnesses[inputIndex]),
            }));
        });
        if (includeGuard) {
            psbt.finalizeInput(guardInputIndex, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witnesses[guardInputIndex]),
            }));
        } else {
            psbt.finalizeInput(guardInputIndex);
        }
        return { psbt, guardInputIndex };
    }

    async function buildNftSpend(
        nft: TestNft,
        includeGuard: boolean,
        negativeScriptIndex = false,
    ): Promise<{ psbt: ExtPsbt; guardInputIndex: number }> {
        const guardState: CAT721GuardConstState = CAT721Guard.createEmptyState();
        guardState.nftScripts[0] = nft.tracedUtxos[0].nft.lockingScriptHex;
        nft.tracedUtxos.forEach((utxo, i) => {
            guardState.inputStateHashes[i] = CAT721StateLib.stateHash(utxo.nft.state);
            guardState.nftScriptIndexes[i] = 0n;
        });
        if (negativeScriptIndex) {
            guardState.nftScriptIndexes[0] = -1n;
            Object.assign(guardState.nftScripts, { '-1': guardState.nftScripts[0] });
        }
        const guardCovenant = new CAT721GuardCovenant(guardState);
        if (includeGuard) {
            const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
            const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
            guardPsbt.combine(ExtPsbt.fromHex(signedGuard)).finalizeAllInputs();
            guardCovenant.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));
        }

        const guardInputIndex = nft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        nft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.nft));
        if (includeGuard) {
            psbt.addCovenantInput(guardCovenant);
        } else {
            psbt.spendUTXO(getStateProvableUtxo(mainAddress));
        }
        const outputNfts = nft.tracedUtxos.map(
            (utxo) =>
                new CAT721Covenant(nft.generater.deployInfo.minterAddr, {
                    ownerAddr: utxo.nft.state.ownerAddr,
                    localId: utxo.nft.state.localId,
                }),
        );
        outputNfts.forEach((outputNft) => psbt.addCovenantOutput(outputNft, Postage.NFT_POSTAGE));
        psbt.change(mainAddress, 0);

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
        if (includeGuard) {
            psbt.updateCovenantInput(guardInputIndex, guardCovenant, { invokeMethod: guardInvoke });
        }
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        nft.tracedUtxos.forEach((_utxo, inputIndex) => nftInvoke(inputIndex)(nftContracts[inputIndex], psbt));
        if (includeGuard) {
            guardInvoke(guardContract!, psbt);
        }
        nft.tracedUtxos.forEach((_utxo, inputIndex) => {
            psbt.finalizeInput(inputIndex, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witnesses[inputIndex]),
            }));
        });
        if (includeGuard) {
            psbt.finalizeInput(guardInputIndex, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witnesses[guardInputIndex]),
            }));
        } else {
            psbt.finalizeInput(guardInputIndex);
        }
        return { psbt, guardInputIndex };
    }
});
