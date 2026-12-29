import * as dotenv from 'dotenv';
dotenv.config();

// eslint-disable-next-line @typescript-eslint/no-unused-vars
import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { bvmVerify, Int32, Ripemd160 } from '@scrypt-inc/scrypt-ts-btc';
import { Psbt } from '@scrypt-inc/bitcoinjs-lib';
import { constructSingleSend, CAT20Covenant, CAT20GuardCovenant, OpenMinterCat20Meta, toTokenAddress, CAT20Utxo } from '@pearl/cat-sdk';
import { testChainProvider, testUtxoProvider } from '../../../../tests/utils/testProvider';
import { loadAllArtifacts, singleSendToken } from '../utils';
import { testSigner } from '../../../../tests/utils/testSigner';
import { TestFTGenerater } from '../../../../tests/utils/testFTGenerater';

use(chaiAsPromised);

describe('Test the feature `send` for `FtCovenant`', () => {
    let address: string;
    let toReceiverAddr: Ripemd160;
    let tokenChangeAddr: Ripemd160;

    let metadata: OpenMinterCat20Meta;
    let ftGenerater: TestFTGenerater;

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();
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
        it('should send one token utxo successfully', async () => {
            const toReceiverAmount = BigInt(metadata.decimals);
            const tokenUtxos = await getTokenUtxos(ftGenerater, address, 1);
            const total = tokenUtxos.reduce((acc, cur) => acc + cur.state.amount, BigInt(0));
            await testSendResult(tokenUtxos, toReceiverAmount, total - toReceiverAmount);
        });

        it('should send multiple token utxos successfully', async () => {
            const toReceiverAmount = BigInt(metadata.decimals);
            const tokenUtxos = await getTokenUtxos(ftGenerater, address, 3);
            const total = tokenUtxos.reduce((acc, cur) => acc + cur.state.amount, BigInt(0));
            await testSendResult(tokenUtxos, toReceiverAmount, total - toReceiverAmount);
        });
    });

    describe('When sending tokens after leading non-token outputs', () => {
        it('places the leading outputs at 1..n, the receiver and the token change after them', async () => {
            const tokenUtxos = await getTokenUtxos(ftGenerater, address, 2);
            const total = tokenUtxos.reduce((acc, cur) => acc + cur.state.amount, 0n);
            const sendAmount = 7n;
            // any stateful covenant stands in for an op contract output
            const leadState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
            leadState.tokenScripts[0] = tokenUtxos[0].script;
            const lead = new CAT20GuardCovenant(leadState);
            const { guardPsbt, sendPsbt, changeTokenOutputIndex } = await constructSingleSend(
                testSigner,
                testUtxoProvider,
                testChainProvider,
                ftGenerater.deployInfo.minterAddr,
                tokenUtxos,
                [{ address: toReceiverAddr, amount: sendAmount }],
                tokenChangeAddr,
                await testChainProvider.getFeeRate(),
                undefined,
                [{ covenant: lead, satoshis: 1000 }],
            );
            const [g, s] = await testSigner.signPsbts([
                { psbtHex: guardPsbt.toHex(), options: guardPsbt.psbtOptions() },
                { psbtHex: sendPsbt.toHex(), options: sendPsbt.psbtOptions() },
            ]);
            guardPsbt.combine(Psbt.fromHex(g)).finalizeAllInputs();
            sendPsbt.combine(Psbt.fromHex(s)).finalizeAllInputs();
            for (let i = 0; i < sendPsbt.txInputs.length; i++) {
                expect(bvmVerify(sendPsbt, i), `send input ${i}`).to.be.true;
            }

            const scriptAt = (i: number) => Buffer.from(sendPsbt.txOutputs[i].script).toString('hex');
            expect(scriptAt(1)).to.eq(lead.lockingScriptHex);
            expect(sendPsbt.txOutputs[1].value).to.eq(1000n);
            expect(sendPsbt.getTxoStateHashes()[0]).to.eq(lead.stateHash);

            const minter = ftGenerater.deployInfo.minterAddr;
            const sent = new CAT20Covenant(minter, { amount: sendAmount, ownerAddr: toReceiverAddr });
            expect(scriptAt(2)).to.eq(sent.lockingScriptHex);
            expect(sendPsbt.getTxoStateHashes()[1]).to.eq(sent.stateHash);

            expect(changeTokenOutputIndex).to.eq(3);
            const change = new CAT20Covenant(minter, { amount: total - sendAmount, ownerAddr: tokenChangeAddr });
            expect(scriptAt(3)).to.eq(change.lockingScriptHex);
            expect(sendPsbt.getTxoStateHashes()[2]).to.eq(change.stateHash);
        });
    });

    describe('When sending with post-receiver outputs', () => {
        for (const withTokenChange of [true, false]) {
            it(`places a plain output after ${withTokenChange ? 'the token change' : 'the receiver'} and verifies every input`, async () => {
                const tokenUtxos = await getTokenUtxos(ftGenerater, address, 2);
                const total = tokenUtxos.reduce((acc, cur) => acc + cur.state.amount, 0n);
                const sendAmount = withTokenChange ? 7n : total;
                const postScript = Buffer.from(`5120${'ab'.repeat(32)}`, 'hex');
                const { guardPsbt, sendPsbt } = await constructSingleSend(
                    testSigner,
                    testUtxoProvider,
                    testChainProvider,
                    ftGenerater.deployInfo.minterAddr,
                    tokenUtxos,
                    [{ address: toReceiverAddr, amount: sendAmount }],
                    tokenChangeAddr,
                    await testChainProvider.getFeeRate(),
                    undefined,
                    [],
                    [{ script: postScript, value: 1234n }],
                );
                const [g, s] = await testSigner.signPsbts([
                    { psbtHex: guardPsbt.toHex(), options: guardPsbt.psbtOptions() },
                    { psbtHex: sendPsbt.toHex(), options: sendPsbt.psbtOptions() },
                ]);
                guardPsbt.combine(Psbt.fromHex(g)).finalizeAllInputs();
                sendPsbt.combine(Psbt.fromHex(s)).finalizeAllInputs();
                for (let i = 0; i < sendPsbt.txInputs.length; i++) {
                    expect(bvmVerify(sendPsbt, i), `send input ${i}`).to.be.true;
                }

                const feeIndex = withTokenChange ? 3 : 2;
                expect(Buffer.from(sendPsbt.txOutputs[feeIndex].script).toString('hex')).to.eq(postScript.toString('hex'));
                expect(sendPsbt.txOutputs[feeIndex].value).to.eq(1234n);
                expect(sendPsbt.getTxoStateHashes()[feeIndex - 1]).to.eq('');

                const minter = ftGenerater.deployInfo.minterAddr;
                const sent = new CAT20Covenant(minter, { amount: sendAmount, ownerAddr: toReceiverAddr });
                expect(Buffer.from(sendPsbt.txOutputs[1].script).toString('hex')).to.eq(sent.lockingScriptHex);
                expect(sendPsbt.getTxoStateHashes()[0]).to.eq(sent.stateHash);
                if (withTokenChange) {
                    const change = new CAT20Covenant(minter, { amount: total - sendAmount, ownerAddr: tokenChangeAddr });
                    expect(Buffer.from(sendPsbt.txOutputs[2].script).toString('hex')).to.eq(change.lockingScriptHex);
                    expect(sendPsbt.getTxoStateHashes()[1]).to.eq(change.stateHash);
                }
            });
        }
    });

    describe('When pinning expectations as literal hex', () => {
        it('matches receiver and change state hashes against literal constants, and output scripts against the spent input script', async () => {
            // the test key is random per run, so the token script cannot be a literal;
            // receiver and change owners are fixed P2WPKH scripts, so their state
            // hashes are true constants computed outside the SDK
            const FIXED_RECEIVER = Ripemd160('0014' + '11'.repeat(20));
            const FIXED_CHANGE = Ripemd160('0014' + '22'.repeat(20));
            const utxos: CAT20Utxo[] = [];
            utxos.push(await ftGenerater.mintTokenToHash160(toReceiverAddr, 100n));
            utxos.push(await ftGenerater.mintTokenToHash160(toReceiverAddr, 23n));
            const { guardPsbt, sendPsbt } = await constructSingleSend(
                testSigner,
                testUtxoProvider,
                testChainProvider,
                ftGenerater.deployInfo.minterAddr,
                utxos,
                [{ address: FIXED_RECEIVER, amount: 7n }],
                FIXED_CHANGE,
                await testChainProvider.getFeeRate(),
            );
            const [g, s] = await testSigner.signPsbts([
                { psbtHex: guardPsbt.toHex(), options: guardPsbt.psbtOptions() },
                { psbtHex: sendPsbt.toHex(), options: sendPsbt.psbtOptions() },
            ]);
            guardPsbt.combine(Psbt.fromHex(g)).finalizeAllInputs();
            sendPsbt.combine(Psbt.fromHex(s)).finalizeAllInputs();

            // hash160(ownerAddr || amount) of the fixed owners, amounts 7 and 116
            const PINNED_SENT_STATE_HASH = '0c5c0cde1aa33bf9e9279c661edfa9fd87ae453e';
            const PINNED_CHANGE_STATE_HASH = 'a73e00ac7f511620be4d2c568112ac4e298a5a43';
            const spentTokenScript = utxos[0].script;

            expect(sendPsbt.txOutputs.length).to.eq(4);
            expect(Buffer.from(sendPsbt.txOutputs[1].script).toString('hex')).to.eq(spentTokenScript);
            expect(Buffer.from(sendPsbt.txOutputs[2].script).toString('hex')).to.eq(spentTokenScript);
            expect(sendPsbt.getTxoStateHashes()[0]).to.eq(PINNED_SENT_STATE_HASH);
            expect(sendPsbt.getTxoStateHashes()[1]).to.eq(PINNED_CHANGE_STATE_HASH);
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
        expect(guardTx.txOutputs[1].value).to.eq(546n);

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
        expect(sendTx.txOutputs[toReceiverOutputIndex].value).to.eq(546n);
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
