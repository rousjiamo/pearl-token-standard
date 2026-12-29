import * as dotenv from 'dotenv';
dotenv.config();

// eslint-disable-next-line @typescript-eslint/no-unused-vars
import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { CAT20Utxo, CAT20Covenant, OpenMinterCat20Meta, toTokenAddress, contractSend } from '@pearl/cat-sdk';
import { TestFTGenerater } from '../../../utils/testFTGenerater';
import { bvmVerify, sha256, Int32, Ripemd160, Sha256, ByteString } from '@scrypt-inc/scrypt-ts-btc';
import { testSigner } from '../../../utils/testSigner';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';
import { loadAllArtifacts } from '../utils';

use(chaiAsPromised);

describe('Test the feature `contractSend` for `FtCovenant`', () => {
    let address: string;
    let contractScript: ByteString;
    let contractHash: Sha256;
    let ftChangeAddr: Ripemd160;
    let ftGenerater: TestFTGenerater;
    let metadata: OpenMinterCat20Meta;

    before(async () => {
        loadAllArtifacts();
        // await CAT20ClosedMinter.loadArtifact(readArtifact('artifacts/cat20/minters/cat20ClosedMinter.json'));
        // await CAT20.loadArtifact(readArtifact('artifacts/cat20/cat20.json'));
        // await CAT20StateLib.loadArtifact(readArtifact('artifacts/cat20/cat20State.json'));
        // await CAT20Guard.loadArtifact(readArtifact('artifacts/cat20/cat20Guard.json'));
        // await CAT20GuardStateLib.loadArtifact(readArtifact('artifacts/cat20/cat20GuardState.json'));
        address = await testSigner.getAddress();
        contractScript = toTokenAddress(address);
        contractHash = sha256(contractScript);
        ftChangeAddr = Ripemd160(toTokenAddress(address));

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

    const getTokenUtxos = async function (generater: TestFTGenerater, contractHash: string, n: number) {
        const r: CAT20Utxo[] = [];
        for (let index = 0; index < n; index++) {
            const utxo = await generater.mintTokenToHash160(contractHash, BigInt(Math.floor(Math.random() * 1000000)));
            r.push(utxo);
        }
        return r;
    };

    describe('When sending tokens in a single tx', () => {
        it('should contract send one token utxo successfully', async () => {
            const tokenUtxos = await getTokenUtxos(ftGenerater, contractHash, 1);
            const total = tokenUtxos.reduce((p, c) => p + c.state.amount, 0n);
            const toReceiverAmount = total / 2n;
            await testContractSendResult(tokenUtxos, toReceiverAmount, total - toReceiverAmount);
        });

        it('should contract send multiple token utxos successfully', async () => {
            const tokenUtxos = await getTokenUtxos(ftGenerater, contractHash, 3);
            const total = tokenUtxos.reduce((p, c) => p + c.state.amount, 0n);
            const toReceiverAmount = total / 2n;
            await testContractSendResult(tokenUtxos, toReceiverAmount, total - toReceiverAmount);
        });
    });

    async function testContractSendResult(ftUtxos: CAT20Utxo[], toReceiverAmount: Int32, tokenChangeAmount?: Int32) {
        const { guardTx, sendTx } = await contractSend(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            ftGenerater.deployInfo.minterAddr,
            ftUtxos,
            [
                {
                    address: contractHash,
                    amount: toReceiverAmount,
                },
            ],
            ftChangeAddr,
            await testChainProvider.getFeeRate(),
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
            ownerAddr: contractHash,
            amount: toReceiverAmount,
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
                ownerAddr: ftChangeAddr,
            });
            expect(Buffer.from(sendTx.txOutputs[tokenChangeOutputIndex].script).toString('hex')).to.eq(
                tokenChange.lockingScript.toHex(),
            );
            expect(sendTx.getTxoStateHashes()[tokenChangeOutputIndex - 1]).to.eq(tokenChange.stateHash);
        }
    }
});
