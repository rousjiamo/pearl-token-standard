import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import { getDummyUtxo, pubKeyPrefix, catToXOnly, isP2TR, CAT721Covenant,
    CAT721, CAT721GuardCovenant, Postage, CAT721Guard, CAT721StateLib } from '@pearl/cat-sdk';
import {
    ExtPsbt,
    bvmVerify,
    fill,
    getBackTraceInfo,
    PubKey,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { TestNft, createNft } from './utils/testNFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import chaiAsPromised from 'chai-as-promised';

use(chaiAsPromised);

describe('Test nft incorrect amount/localId', async () => {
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

    it('should be success on transfer, burn, and both when input amount is equal to output amount', async () => {
        const nft = await createNft('test', 2, mainAddress);
        await testCase(nft, [0n, 1n], []);
        await testCase(nft, [], [0n, 1n])
        await testCase(nft, [0n], [1n]);
    });

    describe('should be failed when output amount is less than the input amount', async () => {
        it('failed on transfer: 2 inputs, 1 output', async () => {
            const nft = await createNft('test', 2, mainAddress);
            return expect(testCase(nft, [0n], [])).to.eventually.be.rejectedWith(
                'Failed to finalize input 2: Execution failed, Error: Execution failed',
            );
        });
        it('failed on burn: 3 inputs, 1 output, 1 burn', async () => {
            const nft = await createNft('test', 3, mainAddress);
            return expect(testCase(nft, [0n], [1n])).to.eventually.be.rejectedWith(
                'Failed to finalize input 3: Execution failed, Error: Execution failed',
            );
        });
    });

    describe('should be failed when output amount is greater than the input amount', async () => {
        it('failed on transfer: 2 inputs, 3 output', async () => {
            const nft = await createNft('test', 2, mainAddress);
            return expect(testCase(nft, [0n, 1n, 3n], [])).to.eventually.be.rejectedWith(
                'Failed to finalize input 2: Execution failed, Error: Execution failed',
            );
        });
        it('failed on burn: 1 inputs, 1 output, 1 burn', async () => {
            const nft = await createNft('test', 1, mainAddress);
            return expect(testCase(nft, [0n], [0n])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
        it('failed on both transfer and burn: 1 inputs, 2 output, 1 burn', async () => {
            const nft = await createNft('test', 1, mainAddress);
            return expect(testCase(nft, [0n, 1n], [2n])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
    });

    async function testCase(nft: TestNft, outputLocalIds: bigint[], burnLocalIds: bigint[]) {
        const guardState = CAT721Guard.createEmptyState();

        // only 1 type token
        guardState.nftScripts[0] = nft.tracedUtxos[0].nft.lockingScriptHex;
        nft.tracedUtxos.forEach((utxo, inputIndex) => {
            // set burn mask
            if (burnLocalIds.includes(BigInt(utxo.nft.state.localId))) {
                guardState.nftBurnMasks[inputIndex] = true;
            }

            guardState.nftScriptIndexes[inputIndex] = BigInt(0);
            guardState.inputStateHashes[inputIndex] = CAT721StateLib.stateHash(utxo.nft.state);
        });

        const guardCovenant = new CAT721GuardCovenant(guardState);
        {
            const psbt = new ExtPsbt()
                .spendUTXO(getDummyUtxo(mainAddress))
                // 1e8 is enough for the next txn's fee
                .addCovenantOutput(guardCovenant, 1e8)
                .seal();
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        }

        const psbt = new ExtPsbt({forceAddStateRootHashOutput: true});

        nft.tracedUtxos.forEach((utxo) => {
            psbt.addCovenantInput(utxo.nft);
        });
        psbt.addCovenantInput(guardCovenant);
        const guardInputIndex = nft.tracedUtxos.length;
        outputLocalIds.forEach((localId) => {
            const covenant = new CAT721Covenant(nft.generater.deployInfo.minterAddr, {
                ownerAddr: nft.tracedUtxos[0].nft.state.ownerAddr,
                localId: localId,
            });
            psbt.addCovenantOutput(covenant, Postage.NFT_POSTAGE);
        });

        nft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.nft, {
                invokeMethod: (contract: CAT721, curPsbt: ExtPsbt) => {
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
                },
            });
        });

        const outputHasNft = outputLocalIds.length > 0;
        const nftOutputStartIndex = 1;
        const nftInputStartIndex = 0;
        const outputStates = outputLocalIds.map((localId) => {
            return {
                ownerAddr: nft.tracedUtxos[0].nft.state.ownerAddr,
                localId: localId,
            };
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, {
            invokeMethod: (contract: CAT721Guard, curPsbt: ExtPsbt) => {
                const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                {
                    // exclude the state hash root output
                    const outputScripts = curPsbt.txOutputs
                        .slice(1)
                        .map((output) => toByteString(uint8ArrayToHex(output.script)));
                    applyArray(outputScripts, ownerAddrOrScripts, nftOutputStartIndex - 1);
                    const nftOwnerAddrs = outputStates.map((state) => state.ownerAddr);
                    applyArray(nftOwnerAddrs, ownerAddrOrScripts, nftOutputStartIndex - 1);
                }
                const _outputLocalIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                {
                    if (outputHasNft) {
                        applyArray(outputLocalIds, _outputLocalIds, nftOutputStartIndex - 1);
                    }
                }
                const nftScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                {
                    if (outputHasNft) {
                        applyArray(
                            outputLocalIds.map(() => 0n),
                            nftScriptIndexes,
                            nftOutputStartIndex - 1,
                        );
                    }
                }
                const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                {
                    applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
                }
                const nftStates = fill({ ownerAddr: toByteString(''), localId: 0n }, TX_INPUT_COUNT_MAX);
                {
                    applyArray(
                        nft.tracedUtxos.map((utxo) => utxo.nft.state),
                        nftStates,
                        nftInputStartIndex,
                    );
                }
                const outputCount = curPsbt.txOutputs.length - 1 // exclude the state hash root output
                contract.unlock(
                    ownerAddrOrScripts,
                    _outputLocalIds,
                    nftScriptIndexes,
                    outputSatoshis,
                    nftStates,
                    BigInt(outputCount),
                );
            },
        });

        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        expect(psbt.isFinalized).to.be.true;

        // Success cases: every input verifies on the script VM, and
        // every expected nft output 1..n carries its covenant script and
        // state hash exactly.
        for (let i = 0; i <= guardInputIndex; i++) {
            expect(bvmVerify(psbt, i), `input ${i}`).to.be.true;
        }
        outputStates.forEach((state, i) => {
            const expected = new CAT721Covenant(nft.generater.deployInfo.minterAddr, state);
            const outputIndex = i + 1;
            expect(Buffer.from(psbt.txOutputs[outputIndex].script).toString('hex')).to.eq(expected.lockingScriptHex);
            expect(psbt.getTxoStateHashes()[outputIndex - 1]).to.eq(expected.stateHash);
        });
    }
});
