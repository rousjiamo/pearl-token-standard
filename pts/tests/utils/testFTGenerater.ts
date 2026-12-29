import {
    ByteString,
    ExtPsbt,
    Int32,
    Ripemd160,
    StatefulCovenantUtxo,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import {
    addrToP2trLockingScript,
    CAT20ClosedMinterState,
    CAT20Covenant,
    Cat20TokenInfo,
    ClosedMinterCat20Meta,
    Postage,
    toTokenAddress,
    TracedCAT20Token,
    singleSend,
    CAT20Utxo,
    closedMint,
    deployClosedMinter,
} from '@pearl/cat-sdk';
import { testSigner } from './testSigner';
import { expectAllInputsVerify } from './verify-helpers';
import { testChainProvider, testUtxoProvider } from './testProvider';

export interface CAT20ClosedMinterUtxo extends StatefulCovenantUtxo {
    state: CAT20ClosedMinterState;
}

export class TestFTGenerater {
    deployInfo: Cat20TokenInfo<ClosedMinterCat20Meta> & {
        genesisTx: ExtPsbt;
        revealTx: ExtPsbt;
    };
    minterTx: ExtPsbt;

    constructor(
        deployInfo: Cat20TokenInfo<ClosedMinterCat20Meta> & {
            genesisTx: ExtPsbt;
            revealTx: ExtPsbt;
        },
    ) {
        this.deployInfo = deployInfo;
        this.minterTx = deployInfo.revealTx;
    }

    static async init(info: ClosedMinterCat20Meta) {
        const deployInfo = await deployClosedMinter(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            info,
            await testChainProvider.getFeeRate(),
        );
        return new TestFTGenerater(deployInfo);
    }

    private getFtMinterUtxo() {
        const ftMinterUtxo: CAT20ClosedMinterUtxo = {
            txId: this.minterTx.extractTransaction().getId(),
            outputIndex: 1,
            script: addrToP2trLockingScript(this.deployInfo.minterAddr),
            satoshis: Postage.MINTER_POSTAGE,
            txHashPreimage: uint8ArrayToHex(this.minterTx.extractTransaction().toBuffer(undefined, 0, false)),
            txoStateHashes: this.minterTx.getTxoStateHashes(),
            state: {
                tokenScript: addrToP2trLockingScript(this.deployInfo.tokenAddr),
            },
        };
        return ftMinterUtxo;
    }

    async mintThenTransfer(addr: ByteString, amount: Int32) {
        const signerAddr = await testSigner.getAddress();
        const mintInfo = await closedMint(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            this.getFtMinterUtxo(),
            this.deployInfo.tokenId,
            this.deployInfo.metadata,
            amount,
            await testChainProvider.getFeeRate(),
        );
        // A mint tx only counts as good when the VM accepts every
        // input (the old loop ignored bvmVerify's result — a failing input
        // passed silently).
        expectAllInputsVerify(mintInfo.mintTx);
        this.minterTx = mintInfo.mintTx;
        const transferInfo = await singleSend(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            this.deployInfo.minterAddr,
            [mintInfo.ftUtxo],
            [
                {
                    address: addr,
                    amount,
                },
            ],
            signerAddr,
            await testChainProvider.getFeeRate(),
        );
        return transferInfo.newFTUtxos[0];
    }

    async mintTokenToAddr(addr: string, amount: Int32) {
        const tokenReceiverAddr = toTokenAddress(addr);
        return this.mintThenTransfer(tokenReceiverAddr, amount);
    }

    async mintTokenToHash160(hash: string, amount: Int32) {
        return this.mintThenTransfer(hash, amount);
    }
}

export type TestFt = {
    generater: TestFTGenerater;
    tracedUtxos: TracedCAT20Token[];
};

export async function createFt(amountList: bigint[], toAddress: string, symbol: string): Promise<TestFt> {
    const metadata = {
        name: `ft_${symbol}`,
        symbol: `ft_${symbol}`,
        decimals: 2,
        max: 21000000n,
        limit: 1000n,
        premine: 3150000n,
        preminerAddr: Ripemd160(toTokenAddress(toAddress)),
        minterMd5: '',
    };
    const ftGenerater = await TestFTGenerater.init(metadata);
    const utxoList: CAT20Utxo[] = [];
    for (let i = 0; i < amountList.length; i++) {
        const utxo = await ftGenerater.mintTokenToAddr(toAddress, amountList[i]);
        utxoList.push(utxo);
    }
    const tracedUtxos = await CAT20Covenant.backtrace(
        utxoList.map((v) => {
            return {
                minterAddr: ftGenerater.deployInfo.minterAddr,
                ...v,
            };
        }),
        testChainProvider,
    );

    return {
        generater: ftGenerater,
        tracedUtxos,
    };
}
