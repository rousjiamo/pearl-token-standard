import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    CAT721,
    CAT721Covenant,
    CAT721Guard,
    CAT721GuardConstState,
    CAT721GuardCovenant,
    CAT721State,
    CAT721StateLib,
    Postage,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
} from '@pearl/cat-sdk';
import {
    ExtPsbt,
    PubKey,
    Ripemd160,
    STATE_OUTPUT_COUNT_MAX,
    Sig,
    TX_INPUT_COUNT_MAX,
    Witness,
    bvmVerify,
    fill,
    getBackTraceInfo,
    toByteString,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { createNft, TestNft } from './utils/testNFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { expectAllInputsVerify } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

type ExpectedOutput = {
    state: CAT721State;
    scriptHex: string;
    satoshis: bigint;
};

type Built = {
    psbt: ExtPsbt;
    witnesses: Witness[];
    expectedOutputs: ExpectedOutput[];
};

describe('CAT721 multi-guard script VM checks', () => {
    let mainAddress: string;
    let mainPubKey: { prefix: string; xOnlyPubKey: PubKey };

    before(async () => {
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
    });

    it('rejects two NFTs from one series assigned to different guards', async () => {
        const nft = await createNft('same-series', 2, mainAddress);
        const built = await buildMultiGuardSpend(
            [
                { nft, utxoIndex: 0 },
                { nft, utxoIndex: 1 },
            ],
            [false, false],
        );
        const results = verifyAllInputs(built);

        expect(results.slice(0, 2), 'both signed NFT inputs remain valid').to.deep.equal([true, true]);
        expect(results[2], 'the first guard must reject the split-series outputs').to.not.equal(true);
        expect(results[3], 'the second guard must reject the split-series outputs').to.not.equal(true);
    });

    it('passes two different series with one guard each and conserves both NFTs', async () => {
        const nftA = await createNft('series-a', 1, mainAddress);
        const nftB = await createNft('series-b', 1, mainAddress);
        const built = await buildMultiGuardSpend(
            [
                { nft: nftA, utxoIndex: 0 },
                { nft: nftB, utxoIndex: 0 },
            ],
            [false, false],
        );

        expect(verifyAllInputs(built)).to.deep.equal([true, true, true, true]);
        expect(built.psbt.txOutputs).to.have.length(3);
        expect(built.psbt.txOutputs.slice(1).map((output) => output.value)).to.deep.equal([
            BigInt(Postage.NFT_POSTAGE),
            BigInt(Postage.NFT_POSTAGE),
        ]);

        const [inputA, inputB] = [nftA.tracedUtxos[0].nft, nftB.tracedUtxos[0].nft];
        const actualScripts = built.psbt.txOutputs.slice(1).map((output) => uint8ArrayToHex(output.script));
        expect(actualScripts).to.deep.equal([inputA.lockingScriptHex, inputB.lockingScriptHex]);
        expect(built.psbt.getTxoStateHashes().slice(0, built.expectedOutputs.length)).to.deep.equal([
            CAT721StateLib.stateHash({ ownerAddr: inputA.state.ownerAddr, localId: inputA.state.localId }),
            CAT721StateLib.stateHash({ ownerAddr: inputB.state.ownerAddr, localId: inputB.state.localId }),
        ]);
        expect(
            built.expectedOutputs.map((output) => ({
                scriptHex: output.scriptHex,
                localId: output.state.localId,
                satoshis: output.satoshis,
            })),
        ).to.deep.equal([
            {
                scriptHex: inputA.lockingScriptHex,
                localId: inputA.state.localId,
                satoshis: BigInt(Postage.NFT_POSTAGE),
            },
            {
                scriptHex: inputB.lockingScriptHex,
                localId: inputB.state.localId,
                satoshis: BigInt(Postage.NFT_POSTAGE),
            },
        ]);
    });

    it('rejects a same-series burn on one guard while the other guard transfers', async () => {
        const nft = await createNft('same-series-burn', 2, mainAddress);
        const built = await buildMultiGuardSpend(
            [
                { nft, utxoIndex: 0 },
                { nft, utxoIndex: 1 },
            ],
            [true, false],
        );
        const results = verifyAllInputs(built);

        expect(results.slice(0, 2), 'both signed NFT inputs remain valid').to.deep.equal([true, true]);
        expect(results[2], 'the burning guard must reject the other same-series output').to.not.equal(true);
        expect(results[3], 'the transferring guard remains valid').to.equal(true);
        expect(built.psbt.txOutputs).to.have.length(2);
        expect(uint8ArrayToHex(built.psbt.txOutputs[1].script)).to.equal(nft.tracedUtxos[1].nft.lockingScriptHex);
        expect(built.psbt.getTxoStateHashes().slice(0, built.expectedOutputs.length)).to.deep.equal([
            CAT721StateLib.stateHash({
                ownerAddr: nft.tracedUtxos[1].nft.state.ownerAddr,
                localId: nft.tracedUtxos[1].nft.state.localId,
            }),
        ]);
    });

    it('allows same-script guards differing only in unmarked slot 5 and preserves NFT signature checks', async function () {
        this.timeout(120_000);
        loadAllArtifacts();
        const address = await testSigner.getAddress();
        const pubkey = await testSigner.getPublicKey();
        const ownerAddr = Ripemd160(toTokenAddress(address));
        const nft = await createNft('k3case4standalone', 1, address);
        const traced = nft.tracedUtxos[0];
        const token = traced.nft;

        const ownerArgs = (inputIndex: number, curPsbt: ExtPsbt, badSig = false) => ({
            userPubKeyPrefix: isP2TR(address) ? '' : pubKeyPrefix(pubkey),
            userXOnlyPubKey: PubKey(catToXOnly(pubkey, isP2TR(address))),
            userSig: badSig ? (toByteString('00'.repeat(64)) as Sig) : (curPsbt.getSig(inputIndex, { address }) as Sig),
            contractInputIndexVal: -1n,
        });

        const { guard, outputNfts } = CAT721Covenant.createTransferGuard(
            [{ nft: token, inputIndex: 0 }],
            [{ address: ownerAddr, outputIndex: 1 }],
        );
        const guardPsbt1 = new ExtPsbt().spendUTXO(getDummyUtxo(address)).addCovenantOutput(guard, 1e8);
        const signed1 = await testSigner.signPsbt(guardPsbt1.seal().toHex(), guardPsbt1.psbtOptions());
        guardPsbt1.combine(ExtPsbt.fromHex(signed1)).finalizeAllInputs();
        guard.bindToUtxo(guardPsbt1.getStatefulCovenantUtxo(1));

        const s1 = guard.state!;
        const s2: CAT721GuardConstState = {
            nftScripts: [...s1.nftScripts] as typeof s1.nftScripts,
            nftBurnMasks: [...s1.nftBurnMasks] as typeof s1.nftBurnMasks,
            inputStateHashes: [...s1.inputStateHashes] as typeof s1.inputStateHashes,
            nftScriptIndexes: [...s1.nftScriptIndexes] as typeof s1.nftScriptIndexes,
        };
        // Slot 5 is unmarked and is neither guard's own input slot.
        s2.inputStateHashes[5] = 'ab'.repeat(20);
        const guard2 = new CAT721GuardCovenant(s2);
        expect(CAT721Guard.stateHash(s1)).to.not.equal(CAT721Guard.stateHash(s2));
        expect(guard2.lockingScriptHex).to.equal(guard.lockingScriptHex);

        const guardPsbt2 = new ExtPsbt().spendUTXO(getDummyUtxo(address)).addCovenantOutput(guard2, 1e8);
        const signed2 = await testSigner.signPsbt(guardPsbt2.seal().toHex(), guardPsbt2.psbtOptions());
        guardPsbt2.combine(ExtPsbt.fromHex(signed2)).finalizeAllInputs();
        guard2.bindToUtxo(guardPsbt2.getStatefulCovenantUtxo(1));

        async function buildSpend(badNftSig: boolean) {
            const outputNft = outputNfts[0]!;
            const psbt = new ExtPsbt()
                .addCovenantInput(token)
                .addCovenantInput(guard)
                .addCovenantInput(guard2)
                .addCovenantOutput(outputNft, Postage.NFT_POSTAGE)
                .change(address, 0);
            const witnesses: Witness[] = [];
            const backtrace = getBackTraceInfo(
                traced.trace.prevTxHex,
                traced.trace.prevPrevTxHex,
                traced.trace.prevTxInput,
            );
            let tc: CAT721 | undefined, gc1: CAT721Guard | undefined, gc2: CAT721Guard | undefined;

            const tokenInvoke = (contract: CAT721, curPsbt: ExtPsbt) => {
                contract.unlock(ownerArgs(0, curPsbt, badNftSig), s1, 1n, backtrace);
                tc = contract;
                witnesses[0] = contract.methodCallToWitness();
            };
            const makeGuardInvoke = (idx: number) => (contract: CAT721Guard, curPsbt: ExtPsbt) => {
                const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                applyArray(
                    curPsbt.txOutputs.slice(1).map((o) => toByteString(uint8ArrayToHex(o.script))),
                    ownerAddrOrScripts,
                    0,
                );
                applyArray([outputNft.state.ownerAddr], ownerAddrOrScripts, 0);
                const localIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                applyArray([outputNft.state.localId], localIds, 0);
                const scriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                applyArray([0n], scriptIndexes, 0);
                const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
                const states = fill<CAT721State, typeof TX_INPUT_COUNT_MAX>(
                    { ownerAddr: '', localId: 0n },
                    TX_INPUT_COUNT_MAX,
                );
                states[0] = token.state;
                contract.unlock(
                    ownerAddrOrScripts,
                    localIds,
                    scriptIndexes,
                    outputSatoshis,
                    states,
                    BigInt(curPsbt.txOutputs.length - 1),
                );
                if (idx === 1) gc1 = contract;
                else gc2 = contract;
                witnesses[idx] = contract.methodCallToWitness();
            };
            const gi1 = makeGuardInvoke(1),
                gi2 = makeGuardInvoke(2);
            psbt.updateCovenantInput(0, token, { invokeMethod: tokenInvoke });
            psbt.updateCovenantInput(1, guard, { invokeMethod: gi1 });
            psbt.updateCovenantInput(2, guard2, { invokeMethod: gi2 });
            const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signed));
            tokenInvoke(tc!, psbt);
            gi1(gc1!, psbt);
            gi2(gc2!, psbt);
            for (let i = 0; i < 3; i++) {
                psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
            }
            return psbt;
        }

        const good = await buildSpend(false);
        expect([0, 1, 2].map((i) => bvmVerify(good, i))).to.deep.equal([true, true, true]);
        expectAllInputsVerify(good);

        const bad = await buildSpend(true);
        expect(bvmVerify(bad, 0)).to.equal('SCRIPT_ERR_SCHNORR_SIG');
        expect(bvmVerify(bad, 1)).to.equal(true);
        expect(bvmVerify(bad, 2)).to.equal(true);
    });

    async function fundGuard(guard: CAT721GuardCovenant): Promise<void> {
        const psbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guard, 1e8);
        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
    }

    async function buildMultiGuardSpend(
        inputs: Array<{ nft: TestNft; utxoIndex: number }>,
        burnMasks: boolean[],
    ): Promise<Built> {
        const traced = inputs.map((input) => input.nft.tracedUtxos[input.utxoIndex]);
        const guardStates = traced.map((utxo, ownInputIndex) => {
            const state = CAT721Guard.createEmptyState();
            state.nftScripts[0] = utxo.nft.lockingScriptHex;
            state.nftScriptIndexes[ownInputIndex] = 0n;
            state.inputStateHashes[ownInputIndex] = CAT721StateLib.stateHash(utxo.nft.state);
            state.nftBurnMasks[ownInputIndex] = burnMasks[ownInputIndex];
            return state;
        });
        const guards = guardStates.map((state) => new CAT721GuardCovenant(state));
        for (const guard of guards) {
            await fundGuard(guard);
        }

        const guardInputOffset = traced.length;
        const psbt = new ExtPsbt({ forceAddStateRootHashOutput: true });
        traced.forEach((utxo) => psbt.addCovenantInput(utxo.nft));
        guards.forEach((guard) => psbt.addCovenantInput(guard));

        const expectedOutputs: ExpectedOutput[] = [];
        traced.forEach((utxo, inputIndex) => {
            if (!burnMasks[inputIndex]) {
                const state = { ...utxo.nft.state };
                const output = new CAT721Covenant(inputs[inputIndex].nft.generater.deployInfo.minterAddr, state);
                psbt.addCovenantOutput(output, Postage.NFT_POSTAGE);
                expectedOutputs.push({
                    state,
                    scriptHex: output.lockingScriptHex,
                    satoshis: BigInt(Postage.NFT_POSTAGE),
                });
            }
        });

        const witnesses: Witness[] = [];
        const nftContracts: CAT721[] = [];
        const guardContracts: CAT721Guard[] = [];

        const nftInvoke = (inputIndex: number) => (contract: CAT721, curPsbt: ExtPsbt) => {
            const utxo = traced[inputIndex];
            const guardInputIndex = guardInputOffset + inputIndex;
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardStates[inputIndex],
                BigInt(guardInputIndex),
                getBackTraceInfo(utxo.trace.prevTxHex, utxo.trace.prevPrevTxHex, utxo.trace.prevTxInput),
            );
            nftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };

        const guardInvoke = (guardIndex: number) => (contract: CAT721Guard, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(
                curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))),
                ownerAddrOrScripts,
                0,
            );
            const outputLocalIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            const nftScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            let localIdIndex = 0;
            expectedOutputs.forEach((output, outputIndex) => {
                if (output.scriptHex === traced[guardIndex].nft.lockingScriptHex) {
                    ownerAddrOrScripts[outputIndex] = output.state.ownerAddr;
                    outputLocalIds[localIdIndex] = output.state.localId;
                    nftScriptIndexes[outputIndex] = 0n;
                    localIdIndex++;
                }
            });
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(curPsbt).slice(1), outputSatoshis, 0);
            const nftStates = fill({ ownerAddr: toByteString(''), localId: 0n }, TX_INPUT_COUNT_MAX);
            applyArray(
                traced.map((utxo) => utxo.nft.state),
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
            guardContracts[guardIndex] = contract;
            witnesses[guardInputOffset + guardIndex] = contract.methodCallToWitness();
        };

        traced.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.nft, { invokeMethod: nftInvoke(inputIndex) });
        });
        guards.forEach((guard, guardIndex) => {
            psbt.updateCovenantInput(guardInputOffset + guardIndex, guard, {
                invokeMethod: guardInvoke(guardIndex),
            });
        });

        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex));
        traced.forEach((_utxo, inputIndex) => nftInvoke(inputIndex)(nftContracts[inputIndex], psbt));
        guards.forEach((_guard, guardIndex) => guardInvoke(guardIndex)(guardContracts[guardIndex], psbt));
        return { psbt, witnesses, expectedOutputs };
    }

    function verifyAllInputs(built: Built): Array<true | string> {
        built.witnesses.forEach((witness, inputIndex) => {
            built.psbt.finalizeInput(inputIndex, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witness),
            }));
        });
        return built.witnesses.map((_witness, inputIndex) => bvmVerify(built.psbt, inputIndex));
    }
});
