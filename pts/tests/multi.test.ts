import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes,
    catToXOnly,
    CAT20,
    CAT20GuardConstState,
    CAT20GuardCovenant,
    CAT20StateLib,
    CAT721,
    CAT721GuardConstState,
    CAT721GuardCovenant,
    Postage,
    CAT721StateLib,
    getDummyUtxo, isP2TR, pubKeyPrefix, toTokenAddress, CAT721Guard, CAT20Covenant, TracedCAT20Token, CAT721Covenant, TracedCAT721Token, unlockCAT20Guard
} from '@pearl/cat-sdk';
import {
    ExtPsbt,
    fill,
    getBackTraceInfo,
    Int32,
    PubKey,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    uint8ArrayToHex,
    TX_INPUT_COUNT_MAX,
    bvmVerify,
} from '@scrypt-inc/scrypt-ts-btc';
import { createFt, TestFTGenerater } from './utils/testFTGenerater';
import { createNft, TestNFTGenerater } from './utils/testNFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
use(chaiAsPromised);

/**
 * test multiple ft & nft token types transfer/burn in a single txn
 */

describe('Test multiple ft & nft token types transfer/burn in a single txn', async () => {
    let mainAddress: string;
    let mainPubKey: {
        prefix: string;
        xOnlyPubKey: PubKey;
    };

    let ft_1: Ft;
    let ft_2: Ft;
    let ft_3: Ft;

    let nft_1: Nft;
    let nft_2: Nft;
    let nft_3: Nft;

    before(async () => {
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
        ft_1 = await _createFt(1000n, '1');
        ft_2 = await _createFt(2000n, '2');
        ft_3 = await _createFt(3000n, '3');

        nft_1 = await _createNft('1');
        nft_2 = await _createNft('2');
        nft_3 = await _createNft('3');
    });

    it('txn should be success when send 2 types of ft tokens in a single txn', async () => {
        await TestCase.create().addFt(ft_1, 1000n, 0n).addFt(ft_2, 2000n, 0n).test();
    });
    it('txn should be success when send 2 types of nft tokens in a single txn', async () => {
        await TestCase.create().addNft(nft_1, false).addNft(nft_2, false).test();
    });
    it('txn should be success when send 1 type of ft & 1 type of nft tokens in a single txn', async () => {
        await TestCase.create().addFt(ft_1, 1000n, 0n).addNft(nft_1, false).test();
    });

    it('rejects building a single txn with 3 ft token types (guard state now holds 2)', async () => {
        // C-shrink: GUARD_TOKEN_TYPE_MAX 4 -> 2, so a 3-type single txn is no
        // longer representable. The guard state build must fail closed at the
        // CAT20GuardCovenant length precheck instead of silently truncating.
        await expect(
            TestCase.create()
                .addFt(ft_1, 1000n, 0n)
                // full burn ft_2
                .addFt(ft_2, 0n, 2000n)
                .addFt(ft_3, 3000n, 0n)
                .test(),
        ).to.be.rejectedWith('exactly 2 slots');

        await expect(
            TestCase.create()
                .addFt(ft_1, 1000n, 0n)
                // partial burn ft_2
                .addFt(ft_2, 1000n, 1000n)
                .addFt(ft_3, 3000n, 0n)
                .test(),
        ).to.be.rejectedWith('exactly 2 slots');
    });
    it('txn should be success when send 3 types of nft tokens and burn one of them in a single txn', async () => {
        await TestCase.create().addNft(nft_1, false).addNft(nft_2, true).addNft(nft_3, false).test();
    });
    it('txn should be success when send 2 types of ft tokens, 2 type of nft tokens, and burn one of them in a single txn', async () => {
        await TestCase.create()
            .addFt(ft_1, 1000n, 0n)
            // full burn ft_2
            .addFt(ft_2, 0n, 2000n)
            .addNft(nft_1, false)
            .addNft(nft_2, true)
            .test();

        await TestCase.create()
            .addFt(ft_1, 1000n, 0n)
            // partial burn ft_2
            .addFt(ft_2, 1000n, 1000n)
            .addNft(nft_1, false)
            .addNft(nft_2, true)
            .test();
    });

    async function _createFt(amount: bigint, symbol: string): Promise<Ft> {
        const res = await createFt([amount], mainAddress, symbol);
        return {
            generater: res.generater,
            utxo: res.tracedUtxos[0],
        };
    }

    async function _createNft(symbol: string): Promise<Nft> {
        const res = await createNft(symbol, 1, mainAddress);
        return {
            generater: res.generater,
            utxo: res.tracedUtxos[0],
        };
    }

    type Ft = {
        generater: TestFTGenerater;
        utxo: TracedCAT20Token;
    };
    type Nft = {
        generater: TestNFTGenerater;
        utxo: TracedCAT721Token;
    };
    class TestCase {
        fts: Array<{ ft: Ft; sendAmount: bigint; burnAmount: bigint }> = [];
        nfts: Array<{ nft: Nft; isBurn: boolean }> = [];
        psbt: ExtPsbt;

        private tested = false;

        static create() {
            return new TestCase();
        }

        private static async createFtGuardCovenant(guardState: CAT20GuardConstState) {
            const covenant = new CAT20GuardCovenant(guardState);
            const psbt = new ExtPsbt()
                .spendUTXO(getDummyUtxo(mainAddress))
                // 1e8 is enough for the next txn's fee
                .addCovenantOutput(covenant, 1e8)
                .seal();
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
            return covenant;
        }

        private static async createNftGuardCovenant(guardState: CAT721GuardConstState) {
            const covenant = new CAT721GuardCovenant(guardState);
            const psbt = new ExtPsbt()
                .spendUTXO(getDummyUtxo(mainAddress))
                // 1e8 is enough for the next txn's fee
                .addCovenantOutput(covenant, 1e8)
                .seal();
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
            return covenant;
        }

        addFt(ft: Ft, sendAmount: bigint, burnAmount: bigint) {
            this.fts.push({ ft, sendAmount, burnAmount });
            return this;
        }

        addNft(nft: Nft, isBurn: boolean) {
            this.nfts.push({ nft, isBurn });
            return this;
        }

        async test() {
            if (this.tested) {
                throw new Error('TestCase already tested');
            }
            this.tested = true;

            const psbt = new ExtPsbt();
            // Expected token outputs, collected while building
            const expectedOutputs: Array<{ index: number; scriptHex: string; stateHash: string }> = [];

            const ftGuardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
            const nftGuardState = CAT721Guard.createEmptyState();

            const hasFt = this.fts.length > 0;
            const hasNft = this.nfts.length > 0;

            let inputIndex = 0;
            let ftGuardInputIndex = -1;
            let nftGuardInputIndex = -1;
            // first output is state hash root output
            let outputIndex = 1;
            const ftOutputStartIndex = 1;
            const ftInputStartIndex = 0;
            let nftOutputStartIndex = -1;
            let nftInputStartIndex = -1;
            // let ftScriptInputIndexes: Int32[] = [];
            const ftScriptOutputIndexes: Int32[] = [];
            // let nftScriptInputIndexes: Int32[] = [];
            const nftScriptOutputIndexes: Int32[] = [];
            if (hasFt) {
                const hasBurn = this.fts.some(({ burnAmount }) => burnAmount > 0n);
                const useGuard1 = this.fts.length === 1 && !hasBurn;
                // guard1 and guard2 both require the deployer's authorization
                ftGuardState.deployerAddr = toTokenAddress(mainAddress);
                this.fts.forEach(({ ft, sendAmount, burnAmount }, index) => {
                    ftGuardState.tokenScripts[index] = ft.utxo.token.lockingScriptHex;
                    if (!useGuard1) {
                        ftGuardState.tokenAmounts[index] = ft.utxo.token.state.amount;
                        ftGuardState.tokenBurnAmounts[index] = burnAmount;
                        ftGuardState.tokenScriptIndexes[inputIndex] = BigInt(index);
                        ftGuardState.inputStateHashes[inputIndex] = CAT20StateLib.stateHash(ft.utxo.token.state);
                    }

                    const covenant = new CAT20Covenant(ft.generater.deployInfo.minterAddr, ft.utxo.token.state);
                    covenant.bindToUtxo(ft.utxo.token.utxo!);
                    psbt.addCovenantInput(covenant);

                    // ftScriptInputIndexes.push(BigInt(index));
                    if (sendAmount > 0n) {
                        // transfer to main address
                        const covenant = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
                            ownerAddr: ft.utxo.token.state.ownerAddr,
                            amount: sendAmount,
                        });
                        psbt.addCovenantOutput(covenant, Postage.TOKEN_POSTAGE);
                        expectedOutputs.push({ index: outputIndex, scriptHex: covenant.lockingScriptHex, stateHash: covenant.stateHash });
                        ftScriptOutputIndexes.push(BigInt(index));
                        outputIndex++;
                    }

                    inputIndex++;
                });

                ftGuardInputIndex = inputIndex++;
                const guardCovenant = await TestCase.createFtGuardCovenant(ftGuardState);
                psbt.addCovenantInput(guardCovenant);
            }
            if (hasNft) {
                nftInputStartIndex = inputIndex;
                nftOutputStartIndex = outputIndex;
                this.nfts.forEach(({ nft, isBurn }, index) => {
                    nftGuardState.nftScripts[index] = nft.utxo.nft.lockingScriptHex;
                    nftGuardState.nftBurnMasks[inputIndex] = isBurn;
                    nftGuardState.nftScriptIndexes[inputIndex] = BigInt(index);

                    nftGuardState.inputStateHashes[inputIndex] = CAT721StateLib.stateHash(nft.utxo.nft.state);
                    inputIndex++;

                    const covenant = new CAT721Covenant(nft.generater.deployInfo.minterAddr, nft.utxo.nft.state);
                    covenant.bindToUtxo(nft.utxo.nft.utxo!);
                    psbt.addCovenantInput(covenant);
                    if (!isBurn) {
                        // transfer to main address
                        const covenant = new CAT721Covenant(nft.generater.deployInfo.minterAddr, {
                            ...nft.utxo.nft.state,
                        });
                        psbt.addCovenantOutput(covenant, Postage.NFT_POSTAGE);
                        expectedOutputs.push({ index: outputIndex, scriptHex: covenant.lockingScriptHex, stateHash: covenant.stateHash });
                        nftScriptOutputIndexes.push(BigInt(index));
                        outputIndex++;
                    }
                });

                nftGuardInputIndex = inputIndex++;
                const guardCovenant = await TestCase.createNftGuardCovenant(nftGuardState);
                psbt.addCovenantInput(guardCovenant);
            }

            if (hasFt) {
                this.fts.forEach(({ ft }, index) => {
                    const inputIndex = index;
                    psbt.updateCovenantInput(inputIndex, psbt.getInputCovernant(inputIndex), {
                        invokeMethod: (contract: CAT20, curPsbt: ExtPsbt) => {
                            contract.unlock(
                                {
                                    userPubKeyPrefix: mainPubKey.prefix,
                                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                                    contractInputIndexVal: -1n,
                                },
                                ftGuardState,
                                BigInt(ftGuardInputIndex),
                                getBackTraceInfo(
                                    ft.utxo.trace.prevTxHex,
                                    ft.utxo.trace.prevPrevTxHex,
                                    ft.utxo.trace.prevTxInput,
                                ),
                            );
                        },
                    });
                });
                psbt.updateCovenantInput(ftGuardInputIndex, psbt.getInputCovernant(ftGuardInputIndex), {
                    invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
                        const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                        {
                            // exclude the state hash root output
                            const outputScripts = curPsbt.txOutputs
                                .slice(1)
                                .map((output) => toByteString(uint8ArrayToHex(output.script)));
                            applyArray(outputScripts, ownerAddrOrScripts, ftOutputStartIndex - 1);
                            const ftOwnerAddrs = this.fts
                                .filter(({ sendAmount }) => sendAmount > 0n)
                                .map(({ ft }) => ft.utxo.token.state.ownerAddr);
                            applyArray(ftOwnerAddrs, ownerAddrOrScripts, ftInputStartIndex);
                        }

                        const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
                        {
                            const ftOutputAmounts = this.fts
                                .filter(({ sendAmount }) => sendAmount > 0n)
                                .map(({ sendAmount }) => sendAmount);
                            applyArray(ftOutputAmounts, outputTokens, ftOutputStartIndex - 1);
                        }

                        const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                        {
                            applyArray(ftScriptOutputIndexes, tokenScriptIndexes, ftOutputStartIndex - 1);
                        }
                        const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                        {
                            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
                        }
                        const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
                        {
                            const inputFtStates = this.fts.map(({ ft }) => ft.utxo.token.state);
                            applyArray(inputFtStates, ftStates, ftInputStartIndex);
                        }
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
                                userSig: curPsbt.getSig(ftGuardInputIndex, { address: mainAddress }),
                                contractInputIndexVal: -1n,
                            },
                        );
                    },
                });
            }

            if (hasNft) {
                this.nfts.forEach(({ nft }, index) => {
                    const inputIndex = nftInputStartIndex + index;
                    psbt.updateCovenantInput(inputIndex, psbt.getInputCovernant(inputIndex), {
                        invokeMethod: (contract: CAT721, curPsbt: ExtPsbt) => {
                            contract.unlock(
                                {
                                    userPubKeyPrefix: mainPubKey.prefix,
                                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                                    contractInputIndexVal: -1n,
                                },
                                nftGuardState,
                                BigInt(nftGuardInputIndex),
                                getBackTraceInfo(
                                    nft.utxo.trace.prevTxHex,
                                    nft.utxo.trace.prevPrevTxHex,
                                    nft.utxo.trace.prevTxInput,
                                ),
                            );
                        },
                    });
                });

                psbt.updateCovenantInput(nftGuardInputIndex, psbt.getInputCovernant(nftGuardInputIndex), {
                    invokeMethod: (contract: CAT721Guard, curPsbt: ExtPsbt) => {
                        const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                        {
                            // exclude the state hash root output
                            const outputScripts = curPsbt.txOutputs
                                .slice(1)
                                .map((output) => toByteString(uint8ArrayToHex(output.script)));
                            applyArray(outputScripts, ownerAddrOrScripts, 0);
                            const nftOwnerAddrs = this.nfts
                                .filter(({ isBurn }) => !isBurn)
                                .map(({ nft }) => nft.utxo.nft.state.ownerAddr);
                            applyArray(nftOwnerAddrs, ownerAddrOrScripts, nftOutputStartIndex - 1);
                        }

                        const outputLocalIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                        {
                            const nftOutputLocalIds = this.nfts
                                .filter(({ isBurn }) => !isBurn)
                                .map(({ nft }) => nft.utxo.nft.state.localId);
                            applyArray(nftOutputLocalIds, outputLocalIds, 0);
                        }

                        const nftScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                        {
                            applyArray(nftScriptOutputIndexes, nftScriptIndexes, nftOutputStartIndex - 1);
                        }

                        const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                        {
                            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
                        }
                        const nftStates = fill(
                            { ownerAddr: toByteString(''), amount: 0n, localId: 0n },
                            TX_INPUT_COUNT_MAX,
                        );
                        {
                            const inputNftStates = this.nfts.map(({ nft }) => nft.utxo.nft.state);
                            applyArray(inputNftStates, nftStates, nftInputStartIndex);
                        }
                        const outputCount = curPsbt.txOutputs.length - 1; // exclude the state hash root output

                        contract.unlock(
                            ownerAddrOrScripts,
                            outputLocalIds,
                            nftScriptIndexes,
                            outputSatoshis,
                            nftStates,
                            BigInt(outputCount),
                        );
                    },
                });
            }

            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
            expect(psbt.isFinalized).to.be.true;

            // Every input verifies on the script VM; every expected
            // token output carries exactly its covenant script and state hash;
            // no other output carries a token state.
            for (let i = 0; i < inputIndex; i++) {
                expect(bvmVerify(psbt, i), `input ${i}`).to.be.true;
            }
            for (const expected of expectedOutputs) {
                expect(Buffer.from(psbt.txOutputs[expected.index].script).toString('hex')).to.eq(expected.scriptHex);
                expect(psbt.getTxoStateHashes()[expected.index - 1]).to.eq(expected.stateHash);
            }
            const expectedScripts = new Set(expectedOutputs.map((expected) => expected.scriptHex));
            psbt.txOutputs.forEach((output, i) => {
                if (!expectedScripts.has(Buffer.from(output.script).toString('hex'))) {
                    expect(psbt.getTxoStateHashes()[i - 1] ?? '').to.eq('');
                }
            });
        }
    }
});
