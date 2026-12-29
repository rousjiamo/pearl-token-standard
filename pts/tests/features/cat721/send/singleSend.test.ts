import * as dotenv from 'dotenv';
dotenv.config();

// eslint-disable-next-line @typescript-eslint/no-unused-vars
import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { TestNFTGenerater } from '../../../utils/testNFTGenerater';
import { NftParallelClosedMinterCat721Meta, CAT721Utxo, singleSendNft, CAT721Covenant, toTokenAddress } from '@pearl/cat-sdk';
import { loadAllArtifacts } from '../utils';
import { testSigner } from '../../../utils/testSigner';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';
import { bvmVerify, Ripemd160 } from '@scrypt-inc/scrypt-ts-btc';

use(chaiAsPromised);

describe('Test the feature `send` for `CAT721Covenant`', () => {
    let address: string;
    let nftGenerater: TestNFTGenerater;
    let metadata: NftParallelClosedMinterCat721Meta;

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();

        metadata = {
            name: 'Locked-up Cats',
            symbol: 'LCAT',
            max: 10000n,
            minterMd5: '',
            description:
                'It’s the first CAT721 collection distributed on the Bitcoin Network based on the brand new CAT721 protocol.',
        };
        nftGenerater = await TestNFTGenerater.init(metadata);
    });

    const getNftUtxos = async function (generater: TestNFTGenerater, address: string, n: number) {
        const r: CAT721Utxo[] = [];
        for (let index = 0; index < n; index++) {
            const utxo = await generater.mintNFtToAddr(address);
            r.push(utxo);
        }
        return r;
    };

    describe('When sending nfts in a single tx', () => {
        it('should send one token utxo successfully', async () => {
            const nftUtxos = await getNftUtxos(nftGenerater, address, 1);
            await testSendResult(nftUtxos);
        });

        it('should send multiple nft utxos successfully', async () => {
            const nftUtxos = await getNftUtxos(nftGenerater, address, 3);
            await testSendResult(nftUtxos);
        });

        // Receivers that are NOT the current owner, so a wrong ownerAddr
        // in any output would actually change the expectation
        it('should send multiple nfts to a different owner and verify every output', async () => {
            const nftUtxos = await getNftUtxos(nftGenerater, address, 3);
            const otherOwner = Ripemd160(toTokenAddress(nftGenerater.deployInfo.minterAddr));
            for (const utxo of nftUtxos) {
                expect(otherOwner).to.not.eq(utxo.state.ownerAddr);
            }
            const { sendTx } = await singleSendNft(
                testSigner,
                testUtxoProvider,
                testChainProvider,
                nftGenerater.deployInfo.minterAddr,
                nftUtxos,
                nftUtxos.map(() => otherOwner),
                await testChainProvider.getFeeRate(),
            );
            expect(sendTx.isFinalized).to.be.true;
            for (let i = 0; i < nftUtxos.length; i++) {
                expect(bvmVerify(sendTx, i)).to.be.true;
            }
            expect(bvmVerify(sendTx, nftUtxos.length)).to.be.true;
            // every nft output 1..n carries its localId under the NEW owner
            nftUtxos.forEach((utxo, i) => {
                const outputIndex = i + 1;
                const expected = new CAT721Covenant(nftGenerater.deployInfo.minterAddr, {
                    localId: utxo.state.localId,
                    ownerAddr: otherOwner,
                });
                expect(Buffer.from(sendTx.txOutputs[outputIndex].script).toString('hex')).to.eq(
                    expected.lockingScript.toHex(),
                );
                expect(sendTx.getTxoStateHashes()[outputIndex - 1]).to.eq(expected.stateHash);
            });
        });
    });

    async function testSendResult(nftUtxos: CAT721Utxo[]) {
        const { guardTx, sendTx } = await singleSendNft(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            nftGenerater.deployInfo.minterAddr,
            nftUtxos,
            nftUtxos.map((v) => Ripemd160(v.state.ownerAddr)),
            await testChainProvider.getFeeRate(),
        );

        // check guard tx
        expect(guardTx).not.to.be.undefined;
        expect(guardTx.isFinalized).to.be.true;

        // check send tx
        expect(sendTx).not.to.be.undefined;
        expect(sendTx.isFinalized).to.be.true;

        // verify token input unlock
        for (let i = 0; i < nftUtxos.length; i++) {
            expect(bvmVerify(sendTx, i)).to.be.true;
        }

        // verify guard input unlock
        expect(bvmVerify(sendTx, nftUtxos.length)).to.be.true;

        // Verify EVERY nft output 1..n, not just the first
        nftUtxos.forEach((utxo, i) => {
            const outputIndex = i + 1;
            const expected = new CAT721Covenant(nftGenerater.deployInfo.minterAddr, {
                localId: utxo.state.localId,
                ownerAddr: utxo.state.ownerAddr,
            });
            expect(Buffer.from(sendTx.txOutputs[outputIndex].script).toString('hex')).to.eq(
                expected.lockingScript.toHex(),
            );
            expect(sendTx.getTxoStateHashes()[outputIndex - 1]).to.eq(expected.stateHash);
        });
    }
});
