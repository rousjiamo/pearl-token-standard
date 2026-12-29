import * as dotenv from 'dotenv';
dotenv.config();

// eslint-disable-next-line @typescript-eslint/no-unused-vars
import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { Psbt } from '@scrypt-inc/bitcoinjs-lib';
import { bvmVerify, ByteString, ExtPsbt, getBackTraceInfo, PubKey, Ripemd160, Sig } from '@scrypt-inc/scrypt-ts-btc';
import {
    addrToP2trLockingScript,
    CAT20Covenant,
    CAT20ClosedMinterCovenant,
    ClosedMinterCat20Meta,
    Postage,
    toTokenAddress,
    CAT20ClosedMinterUtxo,
    CAT20ClosedMinter,
    catToXOnly,
    satoshiToHex,
    getTxId,
    isP2TR,
    pubKeyPrefix,
} from '@pearl/cat-sdk';
import { deployClosedMinterToken, loadAllArtifacts, mintClosedMinterToken } from '../utils';
import { testSigner } from '../../../utils/testSigner';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';

use(chaiAsPromised);

describe('Test the feature `mint` for `CAT20ClosedMinterCovenant`', () => {
    let address: string;
    let tokenReceiverAddr: Ripemd160;

    let tokenId: string;
    let tokenAddr: string;
    let minterAddr: string;
    let metadata: ClosedMinterCat20Meta;

    let spentMinterTx: ExtPsbt;

    before(async () => {
        loadAllArtifacts();
        // await OpenMinter.loadArtifact();
        // await CAT20.loadArtifact();
        // await Guard.loadArtifact();
        address = await testSigner.getAddress();
        tokenReceiverAddr = Ripemd160(toTokenAddress(address));
        metadata = {
            name: 'c',
            symbol: 'C',
            decimals: 2,
            minterMd5: '',
        };

        const {
            revealTx,
            tokenId: deployedTokenId,
            tokenAddr: deployedTokenAddr,
            minterAddr: deployedMinterAddr,
        } = await deployClosedMinterToken(metadata);
        tokenId = deployedTokenId;
        tokenAddr = deployedTokenAddr;
        spentMinterTx = revealTx;
        minterAddr = deployedMinterAddr;
    });

    describe('When minting an deployed token', () => {
        it('should mint the first tokens successfully', async () => {
            const ftMinterUtxo: CAT20ClosedMinterUtxo = {
                txId: spentMinterTx.extractTransaction().getId(),
                outputIndex: 1,
                script: addrToP2trLockingScript(minterAddr),
                satoshis: Postage.MINTER_POSTAGE,
                txHashPreimage: spentMinterTx.txHashPreimage(),
                txoStateHashes: spentMinterTx.getTxoStateHashes(),
                state: {
                    tokenScript: addrToP2trLockingScript(tokenAddr),
                },
            };

            await testMintResult(ftMinterUtxo, minterAddr, 3150000n * 100n);
        });

        it('should mint a new token successfully', async () => {
            // use the second minter in previous outputs
            const minterOutputIndex = 1;

            const ftMinterUtxo: CAT20ClosedMinterUtxo = {
                txId: spentMinterTx.extractTransaction().getId(),
                outputIndex: minterOutputIndex,
                script: addrToP2trLockingScript(minterAddr),
                satoshis: Postage.MINTER_POSTAGE,
                txHashPreimage: spentMinterTx.txHashPreimage(),
                txoStateHashes: spentMinterTx.getTxoStateHashes(),
                state: {
                    tokenScript: addrToP2trLockingScript(tokenAddr),
                },
            };

            await testMintResult(ftMinterUtxo, minterAddr, 1000n * 100n);
        });

        it('should fail to destroy the minter if the unlock still passes full postage', async () => {
            const minterUtxo = currentMinterUtxo();
            expect(
                await accepted(minterUtxo, { nextMinterOutput: false, unlockMinterSats: BigInt(Postage.MINTER_POSTAGE) }),
            ).to.be.false;
        });

        it('should fail to keep the minter if the unlock passes zero postage', async () => {
            const minterUtxo = currentMinterUtxo();
            expect(await accepted(minterUtxo, { nextMinterOutput: true, unlockMinterSats: 0n })).to.be.false;
        });

        it('should destroy the minter on the last mint', async () => {
            const amount = 7n * 100n;
            const { mintTx, ftUtxo } = await mintClosedMinterToken(currentMinterUtxo(), tokenId, metadata, amount, true);
            expect(mintTx.isFinalized).to.be.true;
            expect(bvmVerify(mintTx, 0)).to.be.true;

            const minterScript = addrToP2trLockingScript(minterAddr);
            const scripts = mintTx.txOutputs.map((o) => Buffer.from(o.script).toString('hex'));
            expect(scripts).to.not.include(minterScript);
            // outputs: state root, token, change

            const mintedToken = new CAT20Covenant(minterAddr, { amount, ownerAddr: tokenReceiverAddr });
            expect(scripts[1]).to.eq(mintedToken.lockingScript.toHex());
            expect(mintTx.getTxoStateHashes()[0]).eq(mintedToken.stateHash);
            expect(ftUtxo.outputIndex).to.eq(1);
            expect(ftUtxo.state.amount).to.eq(amount);
        });
    });

    function currentMinterUtxo(): CAT20ClosedMinterUtxo {
        return {
            txId: spentMinterTx.extractTransaction().getId(),
            outputIndex: 1,
            script: addrToP2trLockingScript(minterAddr),
            satoshis: Postage.MINTER_POSTAGE,
            txHashPreimage: spentMinterTx.txHashPreimage(),
            txoStateHashes: spentMinterTx.getTxoStateHashes(),
            state: { tokenScript: addrToP2trLockingScript(tokenAddr) },
        };
    }

    // Positive control first (matching flags must build and verify), then the
    // requested mismatch. The contract's mint() asserts the outputs while the
    // input is finalized, so a mismatch is rejected there or by bvmVerify.
    async function accepted(
        minterUtxo: CAT20ClosedMinterUtxo,
        opts: { nextMinterOutput: boolean; unlockMinterSats: bigint },
    ): Promise<boolean> {
        const control = await buildMintTxWith(minterUtxo, 1n, {
            nextMinterOutput: opts.nextMinterOutput,
            unlockMinterSats: opts.nextMinterOutput ? BigInt(Postage.MINTER_POSTAGE) : 0n,
        });
        expect(bvmVerify(control, 0)).to.be.true;
        try {
            return bvmVerify(await buildMintTxWith(minterUtxo, 1n, opts), 0) === true;
        } catch {
            return false;
        }
    }

    // Mirrors CAT20ClosedMinterCovenant.buildMintTx with the next-minter output and
    // the minterSatoshis unlock argument set independently, to show the contract
    // ties them together.
    async function buildMintTxWith(
        minterUtxo: CAT20ClosedMinterUtxo,
        amount: bigint,
        opts: { nextMinterOutput: boolean; unlockMinterSats: bigint },
    ): Promise<ExtPsbt> {
        const pubkey = await testSigner.getPublicKey();
        const spentMinterTxHex = spentMinterTx.extractTransaction().toHex();
        const preTxHex = await testChainProvider.getRawTransaction(getTxId(spentMinterTx.extractTransaction().ins[0]));
        const minter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, minterUtxo.state).bindToUtxo(minterUtxo);
        const psbt = new ExtPsbt();
        if (opts.nextMinterOutput) {
            const nextMinter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, minterUtxo.state);
            psbt.addCovenantOutput(nextMinter, Postage.MINTER_POSTAGE);
        }
        const token = new CAT20Covenant(minterAddr, { amount, ownerAddr: tokenReceiverAddr });
        const backtrace = getBackTraceInfo(spentMinterTxHex, preTxHex, 0);
        psbt.addCovenantOutput(token, Postage.TOKEN_POSTAGE)
            .addCovenantInput(minter)
            .spendUTXO(await testUtxoProvider.getUtxos(address))
            .change(address, await testChainProvider.getFeeRate());
        psbt.updateCovenantInput(0, minter, {
            invokeMethod: (contract: CAT20ClosedMinter, cur: ExtPsbt) => {
                contract.mint(
                    token.state,
                    (isP2TR(address) ? '' : pubKeyPrefix(pubkey)) as ByteString,
                    catToXOnly(pubkey, isP2TR(address)) as PubKey,
                    cur.getSig(0, { publicKey: pubkey }) as Sig,
                    satoshiToHex(opts.unlockMinterSats),
                    satoshiToHex(BigInt(Postage.TOKEN_POSTAGE)),
                    backtrace,
                );
            },
        }).seal();
        const signed = await testSigner.signPsbt(psbt.toHex(), psbt.psbtOptions());
        await psbt.combine(Psbt.fromHex(signed)).finalizeAllInputs();
        return psbt;
    }

    async function testMintResult(
        ftMinterUtxo: CAT20ClosedMinterUtxo,
        minterAddr: string,
        expectedMintedAmount: bigint,
    ) {
        const { mintTx } = await mintClosedMinterToken(ftMinterUtxo, tokenId, metadata, expectedMintedAmount);

        expect(mintTx).to.not.be.null;
        expect(mintTx.isFinalized).to.be.true;

        // ensure the spentMinter is spent
        expect(bvmVerify(mintTx, 0)).to.be.true;

        let outputIndex = 1;
        // ensure a new minter is created
        const nextMinterOutputIndex = outputIndex++;
        const nextMinter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, {
            tokenScript: ftMinterUtxo.state.tokenScript,
        });
        expect(Buffer.from(mintTx.txOutputs[nextMinterOutputIndex].script).toString('hex')).to.eq(
            nextMinter.lockingScript.toHex(),
        );
        expect(mintTx.txOutputs[nextMinterOutputIndex].value).to.eq(546n);
        expect(
            mintTx.getTxoStateHashes()[nextMinterOutputIndex - 1],
            `incorrect minter state on outputs[${nextMinterOutputIndex}]`,
        ).eq(nextMinter.stateHash);

        // ensure the minted token is sent to the receiver
        const tokenOutputIndex = outputIndex;
        const mintedToken = new CAT20Covenant(minterAddr, {
            amount: expectedMintedAmount,
            ownerAddr: tokenReceiverAddr,
        });
        expect(Buffer.from(mintTx.txOutputs[tokenOutputIndex].script).toString('hex')).to.eq(
            mintedToken.lockingScript.toHex(),
        );
        expect(mintTx.txOutputs[tokenOutputIndex].value).to.eq(546n);
        expect(mintTx.getTxoStateHashes()[tokenOutputIndex - 1]).eq(mintedToken.stateHash);

        // update the references
        spentMinterTx = mintTx;
    }
});
