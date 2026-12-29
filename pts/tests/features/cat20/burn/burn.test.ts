import * as dotenv from 'dotenv';
dotenv.config();

// eslint-disable-next-line @typescript-eslint/no-unused-vars
import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { bvmVerify, Ripemd160 } from '@scrypt-inc/scrypt-ts-btc';
import { OpenMinterCat20Meta, toTokenAddress, burn, CAT20Utxo } from '@pearl/cat-sdk';
import { testSigner } from '../../../utils/testSigner';
import { TestFTGenerater } from '../../../utils/testFTGenerater';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';
import { loadAllArtifacts } from '../utils';

use(chaiAsPromised);

describe('Test the feature `burn` for `FtCovenant`', () => {
    let toReceiverAddr: Ripemd160;
    let metadata: OpenMinterCat20Meta;
    let ftGenerater: TestFTGenerater;

    before(async () => {
        loadAllArtifacts();
        const address = await testSigner.getAddress();
        toReceiverAddr = Ripemd160(toTokenAddress(address));

        metadata = {
            name: 'c',
            symbol: 'C',
            decimals: 2,
            max: 21000000n,
            limit: 1000n,
            premine: 3150000n,
            preminerAddr: toReceiverAddr,
            minterMd5: '',
        };
        ftGenerater = await TestFTGenerater.init(metadata);
    });

    const getTokenUtxos = async function (generater: TestFTGenerater, toReceiverAddr: string, n: number) {
        const r: CAT20Utxo[] = [];
        for (let index = 0; index < n; index++) {
            const utxo = await generater.mintTokenToHash160(
                toReceiverAddr,
                BigInt(Math.floor(Math.random() * 1000000)),
            );
            r.push(utxo);
        }
        return r;
    };

    describe('When burn tokens in a single tx', () => {
        it('should burn one token utxo successfully', async () => {
            await testBurnResult(await getTokenUtxos(ftGenerater, toReceiverAddr, 1));
        });

        it('should burn multiple token utxos successfully', async () => {
            await testBurnResult(await getTokenUtxos(ftGenerater, toReceiverAddr, 2));
        });
    });

    async function testBurnResult(ftUtxos: CAT20Utxo[]) {
        const { guardTx, burnTx } = await burn(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            ftGenerater.deployInfo.minterAddr,
            ftUtxos,
            await testChainProvider.getFeeRate(),
        );

        // check guard tx
        expect(guardTx).not.to.be.undefined;
        expect(guardTx.isFinalized).to.be.true;

        // check send tx
        expect(burnTx).not.to.be.undefined;
        expect(burnTx.isFinalized).to.be.true;

        // verify token input unlock
        for (let i = 0; i < ftUtxos.length; i++) {
            expect(bvmVerify(burnTx, i)).to.be.true;
        }

        // verify guard input unlock
        expect(bvmVerify(burnTx, ftUtxos.length)).to.be.true;

        // A burn leaves NO token outputs - only the state root and the
        // btc change. Assert the output count and that no output carries any
        // burned token's script, and that no output carries a token state.
        expect(burnTx.txOutputs.length).to.eq(2);
        expect(burnTx.getTxoStateHashes()[0]).to.eq('');
        for (const ftUtxo of ftUtxos) {
            expect(
                burnTx.txOutputs.some((output) => Buffer.from(output.script).toString('hex') === ftUtxo.script),
                'burn output must not carry the token script',
            ).to.be.false;
        }
    }
});
