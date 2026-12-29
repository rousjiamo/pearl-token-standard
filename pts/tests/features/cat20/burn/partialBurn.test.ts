import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { bvmVerify, ByteString, Ripemd160, sha256 } from '@scrypt-inc/scrypt-ts-btc';
import {
    CAT20,
    CAT20Utxo,
    OpenMinterCat20Meta,
    constructPartialBurn,
    partialBurn,
    partialBurnAmounts,
    toTokenAddress,
} from '@pearl/cat-sdk';
import { testSigner } from '../../../utils/testSigner';
import { TestFTGenerater } from '../../../utils/testFTGenerater';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';
import { loadAllArtifacts } from '../utils';

use(chaiAsPromised);

// TEST ONLY: a token owner nobody holds the key of (secp256k1's generator point as an x-only output key).
const RECEIVER = ('5120' + '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798') as ByteString;

const hex = (script: Uint8Array): string => Buffer.from(script).toString('hex');

describe('Test the feature `partialBurn` for `FtCovenant`', () => {
    let owner: Ripemd160;
    let ownerScript: ByteString;
    let metadata: OpenMinterCat20Meta;
    let ftGenerater: TestFTGenerater;
    let feeRate: number;

    before(async () => {
        loadAllArtifacts();
        const address = await testSigner.getAddress();
        owner = Ripemd160(toTokenAddress(address));
        ownerScript = toTokenAddress(address);

        metadata = {
            name: 'c',
            symbol: 'C',
            decimals: 2,
            max: 2100000000n,
            limit: 1000000n,
            premine: 3150000n,
            preminerAddr: owner,
            minterMd5: '',
        };
        ftGenerater = await TestFTGenerater.init(metadata);
        feeRate = await testChainProvider.getFeeRate();
    });

    const mint = (amount: bigint) => ftGenerater.mintTokenToHash160(owner, amount);
    const minterAddr = () => ftGenerater.deployInfo.minterAddr;

    const partial = (
        utxos: CAT20Utxo[],
        burnAmount: bigint,
        receivers: { address: ByteString; amount: bigint }[],
        change: ByteString | undefined,
    ) =>
        partialBurn(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            minterAddr(),
            utxos,
            burnAmount,
            receivers,
            change,
            feeRate,
        );

    /** Every input of both transactions unlocks under the chain's rules, and both are fully signed. */
    const expectVerified = (
        guardTx: Awaited<ReturnType<typeof partialBurn>>['guardTx'],
        burnTx: Awaited<ReturnType<typeof partialBurn>>['burnTx'],
        tokenInputs: number,
    ) => {
        expect(guardTx.isFinalized).to.be.true;
        expect(burnTx.isFinalized).to.be.true;
        for (let i = 0; i < tokenInputs; i++) {
            expect(bvmVerify(burnTx, i), `token input ${i}`).to.be.true;
        }
        expect(bvmVerify(burnTx, tokenInputs), 'guard input').to.be.true;
    };

    describe('When part of the spent tokens is burned and the rest goes to outputs', () => {
        it('burns a third of one token utxo and sends the rest to a receiver, with no change', async () => {
            const utxo = await mint(300n);
            const { guardTx, burnTx } = await partial([utxo], 100n, [{ address: RECEIVER, amount: 200n }], undefined);

            expectVerified(guardTx, burnTx, 1);

            // Outputs: the state root, the receiver's token, the PRL change. No other token output.
            expect(burnTx.txOutputs.length).to.eq(3);
            expect(hex(burnTx.txOutputs[0].script)).to.eq(hex(burnTx.stateHashRootScript));
            expect(hex(burnTx.txOutputs[1].script)).to.eq(utxo.script);
            expect(burnTx.txOutputs[1].value).to.eq(546n);
            const receiverState = burnTx.getTxoStateHashes()[0];
            expect(receiverState).not.to.eq('');
            expect(receiverState).to.eq(CAT20.stateHash({ ownerAddr: RECEIVER, amount: 200n }).toString());
            // Nothing is left over: no second token state.
            expect(burnTx.getTxoStateHashes()[1]).to.eq('');
        });

        it('burns part of two token utxos, pays a receiver and returns the remainder as change', async () => {
            const utxos = [await mint(500n), await mint(350n)];
            const { guardTx, burnTx } = await partial(utxos, 150n, [{ address: RECEIVER, amount: 400n }], ownerScript);

            expectVerified(guardTx, burnTx, 2);

            // Outputs: the state root, the receiver's token, the change, the PRL change.
            expect(burnTx.txOutputs.length).to.eq(4);
            expect(hex(burnTx.txOutputs[1].script)).to.eq(utxos[0].script);
            expect(hex(burnTx.txOutputs[2].script)).to.eq(utxos[0].script);
            expect(burnTx.getTxoStateHashes()[0]).to.eq(
                CAT20.stateHash({ ownerAddr: RECEIVER, amount: 400n }).toString(),
            );
            // 850 in, 150 burned, 400 sent: 300 comes back.
            expect(burnTx.getTxoStateHashes()[1]).to.eq(
                CAT20.stateHash({ ownerAddr: ownerScript, amount: 300n }).toString(),
            );
        });

        it('burns with a change output only', async () => {
            const utxo = await mint(1000n);
            const { guardTx, burnTx } = await partial([utxo], 999n, [], ownerScript);

            expectVerified(guardTx, burnTx, 1);

            expect(burnTx.txOutputs.length).to.eq(3);
            expect(burnTx.getTxoStateHashes()[0]).to.eq(
                CAT20.stateHash({ ownerAddr: ownerScript, amount: 1n }).toString(),
            );
        });

        it('burns everything when the burn is the whole input and nothing is sent on', async () => {
            const utxo = await mint(777n);
            const { guardTx, burnTx } = await partial([utxo], 777n, [], undefined);

            expectVerified(guardTx, burnTx, 1);
            // The same two outputs as a plain burn: the state root and the PRL change.
            expect(burnTx.txOutputs.length).to.eq(2);
            expect(burnTx.getTxoStateHashes()[0]).to.eq('');
        });
    });

    describe('What the guard commits to', () => {
        it('records every input by its state hash and the burn amount, and is spent as a guard2', async () => {
            const utxos = [await mint(500n), await mint(350n)];
            const built = await constructPartialBurn(
                testSigner,
                testUtxoProvider,
                testChainProvider,
                minterAddr(),
                utxos,
                150n,
                [{ address: RECEIVER, amount: 400n }],
                ownerScript,
                feeRate,
            );
            expect(built.guard.selectedAlias).to.eq('guard2TokenTypes');
            expect(built.guard.state.tokenBurnAmounts[0]).to.eq(150n);
            expect(built.guard.state.tokenAmounts[0]).to.eq(850n);
            expect(built.guard.state.tokenScripts[0]).to.eq(utxos[0].script);
            expect(built.guard.state.tokenScriptIndexes.slice(0, 2)).to.deep.eq([0n, 0n]);
            expect(built.guard.state.tokenScriptIndexes[2]).to.eq(-1n);
            built.tracableTokens.forEach((token, index) => {
                expect(built.guard.state.inputStateHashes[index]).to.eq(CAT20.stateHash(token.token.state));
            });
            // The deployer is the user themself: their own token address.
            expect(built.guard.state.deployerAddr).to.eq(ownerScript);
            // The receiver comes first, the change after it.
            expect(built.changeTokenOutputIndex).to.eq(1);
            expect(built.outputTokens[0]!.state).to.deep.eq({ ownerAddr: RECEIVER, amount: 400n });
            expect(built.outputTokens[1]!.state).to.deep.eq({ ownerAddr: ownerScript, amount: 300n });
            expect(built.outputTokens[2]).to.be.undefined;
            // Nothing is signed by constructing.
            expect(built.guardPsbt.isFinalized).to.be.false;
            expect(built.burnPsbt.isFinalized).to.be.false;
        });
    });

    describe('What is refused before anything is read or signed', () => {
        it('refuses a burn of zero or less, a shortfall, a missing change address and a receiver without an amount', () => {
            expect(() => partialBurnAmounts([300n], 0n, [], false)).to.throw(/must be positive/);
            expect(() => partialBurnAmounts([300n], 100n, [], false)).to.throw(/change address is missing/);
            expect(() => partialBurnAmounts([300n], 100n, [{ address: RECEIVER, amount: 250n }], false)).to.throw(
                /Insufficient token input amount/,
            );
            expect(() => partialBurnAmounts([300n], 100n, [{ address: RECEIVER, amount: 0n }], true)).to.throw(
                /Invalid token amount/,
            );
            expect(() => partialBurnAmounts([], 100n, [], true)).to.throw(/No spent tokens/);
        });

        it('balances: input = burn + sent + change', () => {
            expect(partialBurnAmounts([300n, 50n], 100n, [{ address: RECEIVER, amount: 200n }], true)).to.deep.eq({
                input: 350n,
                outputs: 200n,
                change: 50n,
            });
            expect(partialBurnAmounts([300n], 100n, [{ address: RECEIVER, amount: 200n }], true)).to.deep.eq({
                input: 300n,
                outputs: 200n,
                change: 0n,
            });
        });

        it('refuses a bad request before it reads anything from the chain or the wallet', async () => {
            const utxo = await mint(300n);
            let reads = 0;
            const utxoProvider = testUtxoProvider as unknown as { getUtxos: (address: string) => Promise<unknown> };
            const chainProvider = testChainProvider as unknown as {
                getRawTransaction: (txId: string) => Promise<string>;
            };
            const readUtxos = utxoProvider.getUtxos;
            const readTransaction = chainProvider.getRawTransaction;
            utxoProvider.getUtxos = async (address) => {
                reads += 1;
                return readUtxos.call(testUtxoProvider, address);
            };
            chainProvider.getRawTransaction = (txId) => {
                reads += 1;
                return readTransaction.call(testChainProvider, txId);
            };
            try {
                await expect(
                    constructPartialBurn(
                        testSigner,
                        testUtxoProvider,
                        testChainProvider,
                        minterAddr(),
                        [utxo],
                        0n,
                        [],
                        undefined,
                        feeRate,
                    ),
                ).to.be.rejectedWith(/must be positive/);
                await expect(
                    constructPartialBurn(
                        testSigner,
                        testUtxoProvider,
                        testChainProvider,
                        minterAddr(),
                        [utxo],
                        100n,
                        [{ address: RECEIVER, amount: 250n }],
                        undefined,
                        feeRate,
                    ),
                ).to.be.rejectedWith(/Insufficient token input amount/);
            } finally {
                utxoProvider.getUtxos = readUtxos;
                chainProvider.getRawTransaction = readTransaction;
            }
            expect(reads).to.eq(0);
        });

        it('refuses a receiver that is the token covenant itself', async () => {
            const utxo = await mint(300n);
            await expect(
                partial([utxo], 100n, [{ address: sha256(utxo.script) as ByteString, amount: 200n }], undefined),
            ).to.be.rejectedWith(/cannot own its own token/);
        });
    });
});
