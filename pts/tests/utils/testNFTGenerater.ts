import { ByteString, ExtPsbt, Ripemd160, StatefulCovenantUtxo } from '@scrypt-inc/scrypt-ts-btc';
import { Cat721TokenInfo, ClosedMinterCat721Meta, toTokenAddress, CAT721ClosedMinterState, singleSendNft, CAT721Utxo, CAT721Covenant, TracedCAT721Token } from '@pearl/cat-sdk';
import { testSigner } from './testSigner';
import { expectAllInputsVerify } from './verify-helpers';
import { testChainProvider, testUtxoProvider } from './testProvider';
import { deploy } from './testNFT/features/deploy';
import { mint } from './testNFT/features/mint';

export interface NFTClosedMinterUtxo extends StatefulCovenantUtxo {
    state: CAT721ClosedMinterState;
}

export class TestNFTGenerater {
    deployInfo: Cat721TokenInfo<ClosedMinterCat721Meta> & {
        genesisTx: ExtPsbt;
        revealTx: ExtPsbt;
    };
    minterTx: ExtPsbt;
    minterUtxo: NFTClosedMinterUtxo;

    constructor(
        deployInfo: Cat721TokenInfo<ClosedMinterCat721Meta> & {
            genesisTx: ExtPsbt;
            revealTx: ExtPsbt;
            minterUtxo: NFTClosedMinterUtxo;
        },
    ) {
        this.deployInfo = deployInfo;
        this.minterTx = deployInfo.revealTx;
        this.minterUtxo = deployInfo.minterUtxo;
    }

    static async init(info: ClosedMinterCat721Meta) {
        const deployInfo = await deploy(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            info,
            await testChainProvider.getFeeRate(),
        );
        return new TestNFTGenerater(deployInfo);
    }

    async mintThenTransfer(addr: ByteString) {
        const signerAddr = await testSigner.getAddress();
        const signerTokenAddr = toTokenAddress(signerAddr);
        const mintInfo = await mint(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            this.minterUtxo,
            this.deployInfo.collectionId,
            this.deployInfo.metadata.max,
            signerTokenAddr,
            await testSigner.getAddress(),
            await testChainProvider.getFeeRate(),
        );
        const transferInfo = await singleSendNft(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            this.deployInfo.minterAddr,
            [mintInfo.nftUtxo],
            [Ripemd160(addr)],
            await testChainProvider.getFeeRate(),
        );
        // The NFT generator verifies like the FT one — the mint
        // tx and the send tx must pass the VM on every input before the tool
        // hands the produced UTXO to a test.
        expectAllInputsVerify(mintInfo.mintTx);
        expectAllInputsVerify(transferInfo.sendTx);
        this.minterTx = mintInfo.mintTx;
        this.minterUtxo = mintInfo.minterUtxo;
        return transferInfo.newNFTUtxos[0];
    }

    async mintNFtToAddr(addr: string) {
        const tokenReceiverAddr = toTokenAddress(addr);
        return this.mintThenTransfer(tokenReceiverAddr);
    }

    async mintNftToHash160(hash: string) {
        return this.mintThenTransfer(hash);
    }
}

export type TestNft = {
    generater: TestNFTGenerater;
    tracedUtxos: TracedCAT721Token[];
};
export async function createNft(symbol: string, nftCount: number, toAddress: string): Promise<TestNft> {
    const metadata = {
        name: `nft_${symbol}`,
        symbol: `nft_${symbol}`,
        max: 10000n,
        minterMd5: '',
        description: '',
    };
    const nftGenerater = await TestNFTGenerater.init(metadata);

    const utxos: CAT721Utxo[] = [];
    for (let i = 0; i < nftCount; i++) {
        const utxo = await nftGenerater.mintNFtToAddr(toAddress);
        utxos.push(utxo);
    }
    const tracedUtxos = await CAT721Covenant.backtrace(
        utxos.map((utxo) => {
            return {
                minterAddr: nftGenerater.deployInfo.minterAddr,
                ...utxo,
            };
        }),
        testChainProvider,
    );
    return {
        generater: nftGenerater,
        tracedUtxos,
    };
}
