import * as dotenv from 'dotenv';
dotenv.config();

// eslint-disable-next-line @typescript-eslint/no-unused-vars
import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { bvmVerify, Int32, Ripemd160 } from '@scrypt-inc/scrypt-ts-btc';
import { CAT20Covenant, OpenMinterCat20Meta, toTokenAddress, CAT20Utxo, singleSend } from '@pearl/cat-sdk';
import { loadAllArtifacts } from '../utils';
import { testErrorSigner } from '../../../utils/testSigner';
import { TestFTGenerater } from '../../../utils/testFTGenerater';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';

use(chaiAsPromised);

export async function singleSendToken(
    minterAddr: string,
    amount: Int32,
    inputTokenUtxos: CAT20Utxo[],
    tokenReceiverAddr: Ripemd160,
) {
    const address = await testErrorSigner.getAddress();
    const tokenChangeAddr = toTokenAddress(address);
    return singleSend(
        testErrorSigner,
        testUtxoProvider,
        testChainProvider,
        minterAddr,
        inputTokenUtxos,
        [
            {
                address: tokenReceiverAddr,
                amount,
            },
        ],
        tokenChangeAddr,
        await testChainProvider.getFeeRate(),
    );
}

describe('Test the feature `send` for `FtCovenant`', () => {
    let address: string;
    let toReceiverAddr: Ripemd160;
    let tokenChangeAddr: Ripemd160;

    let metadata: OpenMinterCat20Meta;
    let ftGenerater: TestFTGenerater;

    before(async () => {
        loadAllArtifacts();
        address = await testErrorSigner.getAddress();
        toReceiverAddr = Ripemd160(toTokenAddress(address));
        tokenChangeAddr = Ripemd160(toTokenAddress(address));

        metadata = {
            name: 'c',
            symbol: 'C',
            decimals: 2,
            max: 21000000n,
            limit: 1000n,
            premine: 3150000n,
            preminerAddr: Ripemd160(toTokenAddress(address)),
            minterMd5: '',
        };
        ftGenerater = await TestFTGenerater.init(metadata);
    });

    const getTokenUtxos = async function (generater: TestFTGenerater, address: string, n: number) {
        const r: CAT20Utxo[] = [];
        for (let index = 0; index < n; index++) {
            const utxo = await generater.mintTokenToAddr(address, BigInt(Math.floor(Math.random() * 1000000)));
            r.push(utxo);
        }
        return r;
    };

    describe('When sending tokens in a single tx', () => {
        it('should failed send one token utxo use incorrect signer', async () => {
            const toReceiverAmount = BigInt(metadata.decimals);
            const tokenUtxos = await getTokenUtxos(ftGenerater, address, 1);
            const total = tokenUtxos.reduce((acc, cur) => acc + cur.state.amount, BigInt(0));
            return expect(
                testSendResult(tokenUtxos, toReceiverAmount, total - toReceiverAmount),
            ).to.eventually.be.rejectedWith('signature check failed');
        });

        it('should failed multiple token utxos use incorrect signer', async () => {
            const toReceiverAmount = BigInt(metadata.decimals);
            const tokenUtxos = await getTokenUtxos(ftGenerater, address, 3);
            const total = tokenUtxos.reduce((acc, cur) => acc + cur.state.amount, BigInt(0));
            return expect(
                testSendResult(tokenUtxos, toReceiverAmount, total - toReceiverAmount),
            ).to.eventually.be.rejectedWith('signature check failed');
        });
    });

    async function testSendResult(ftUtxos: CAT20Utxo[], toReceiverAmount: Int32, tokenChangeAmount?: Int32) {
        const { guardTx, sendTx } = await singleSendToken(
            ftGenerater.deployInfo.minterAddr,
            toReceiverAmount,
            ftUtxos,
            toReceiverAddr,
        );

        // check guard tx
        expect(guardTx).not.to.be.undefined;
        expect(guardTx.isFinalized).to.be.true;

        // check send tx
        expect(sendTx).not.to.be.undefined;
        expect(sendTx.isFinalized).to.be.true;

        // verify token input unlock
        for (let i = 0; i < ftUtxos.length; i++) {
            expect(bvmVerify(sendTx, i)).to.be.true;
        }

        // verify guard input unlock
        expect(bvmVerify(sendTx, ftUtxos.length)).to.be.true;

        // verify token to receiver
        const toReceiverOutputIndex = 1;
        const toReceiverToken = new CAT20Covenant(ftGenerater.deployInfo.minterAddr, {
            amount: toReceiverAmount,
            ownerAddr: toReceiverAddr,
        });
        expect(Buffer.from(sendTx.txOutputs[toReceiverOutputIndex].script).toString('hex')).to.eq(
            toReceiverToken.lockingScript.toHex(),
        );
        expect(sendTx.getTxoStateHashes()[toReceiverOutputIndex - 1]).to.eq(toReceiverToken.stateHash);

        // verify token change
        if (tokenChangeAmount && tokenChangeAmount > 0) {
            const tokenChangeOutputIndex = 2;
            const tokenChange = new CAT20Covenant(ftGenerater.deployInfo.minterAddr, {
                amount: tokenChangeAmount,
                ownerAddr: tokenChangeAddr,
            });
            expect(Buffer.from(sendTx.txOutputs[tokenChangeOutputIndex].script).toString('hex')).to.eq(
                tokenChange.lockingScript.toHex(),
            );
            expect(sendTx.getTxoStateHashes()[tokenChangeOutputIndex - 1]).to.eq(tokenChange.stateHash);
        }
    }
});
