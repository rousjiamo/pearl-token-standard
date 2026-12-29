/**
 * Closed-minter issuer rules: the honest mint passes; a missing
 * issuer signature, another key's signature, and a changed next-minter state
 * must be rejected by the VM.
 */
import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    DefaultSigner,
    ExtPsbt,
    PubKey,
    Ripemd160,
    Sig,
    Witness,
    getBackTraceInfo,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    addrToP2trLockingScript,
    CAT20,
    CAT20Covenant,
    CAT20ClosedMinter,
    CAT20ClosedMinterCovenant,
    CAT20ClosedMinterUtxo,
    ClosedMinterCat20Meta,
    Postage,
    catToXOnly,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
    toTokenAddress,
} from '../src';
import { deployClosedMinterToken, loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { testChainProvider, testUtxoProvider } from './utils/testProvider';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;
const otherSigner = new DefaultSigner();

type MintCase = {
    missingSignature?: boolean;
    otherSigner?: boolean;
    tamperedTokenScript?: string;
};

describe('CAT20 closed-minter issuer rules', () => {
    let address: string;
    let pubkey: string;
    let receiver: Ripemd160;
    let otherPubkey: string;
    let metadata: ClosedMinterCat20Meta;
    let tokenId: string;
    let tokenAddr: string;
    let minterAddr: string;
    let genesisTxHex: string;
    let revealTxHex: string;
    let initialMinterUtxo: CAT20ClosedMinterUtxo;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        receiver = Ripemd160(toTokenAddress(address));
        otherPubkey = await otherSigner.getPublicKey();
        metadata = { name: 't5', symbol: 'T5', decimals: 0, minterMd5: '' };
        const deploy = await deployClosedMinterToken(metadata);
        tokenId = deploy.tokenId;
        tokenAddr = deploy.tokenAddr;
        minterAddr = deploy.minterAddr;
        genesisTxHex = deploy.genesisTx.extractTransaction().toHex();
        revealTxHex = deploy.revealTx.extractTransaction().toHex();
        initialMinterUtxo = {
            txId: deploy.revealTx.extractTransaction().getId(),
            outputIndex: 1,
            script: addrToP2trLockingScript(minterAddr),
            satoshis: Postage.MINTER_POSTAGE,
            txHashPreimage: deploy.revealTx.txHashPreimage(),
            txoStateHashes: deploy.revealTx.getTxoStateHashes(),
            state: { tokenScript: addrToP2trLockingScript(tokenAddr) },
        };
    });

    async function buildMint(input: MintCase): Promise<ExtPsbt> {
        const minter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, initialMinterUtxo.state).bindToUtxo(initialMinterUtxo);
        const nextState = input.tamperedTokenScript
            ? { tokenScript: input.tamperedTokenScript }
            : initialMinterUtxo.state;
        const nextMinter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, nextState);
        const token = new CAT20Covenant(minterAddr, { ownerAddr: receiver, amount: 100n });
        const psbt = new ExtPsbt()
            .addCovenantOutput(nextMinter, Postage.MINTER_POSTAGE)
            .addCovenantOutput(token, Postage.TOKEN_POSTAGE)
            .addCovenantInput(minter);
        psbt.spendUTXO((await testUtxoProvider.getUtxos(address)).slice(0, 3)).change(address, 1);

        let minterContract: CAT20ClosedMinter;
        let witness: Witness;
        const invoke = (contract: CAT20ClosedMinter, curPsbt: ExtPsbt): void => {
            const signaturePubkey = input.otherSigner === true ? otherPubkey : pubkey;
            const signature = input.missingSignature === true
                ? ('' as Sig)
                : (curPsbt.getSig(0, { publicKey: signaturePubkey }) as Sig);
            contract.mint(
                token.state,
                isP2TR(address) ? '' : pubKeyPrefix(signaturePubkey),
                catToXOnly(signaturePubkey, isP2TR(address)) as PubKey,
                signature,
                satoshiToHex(BigInt(Postage.MINTER_POSTAGE)),
                satoshiToHex(BigInt(Postage.TOKEN_POSTAGE)),
                getBackTraceInfo(revealTxHex, genesisTxHex, 0),
            );
            minterContract = contract;
            witness = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, minter, { invokeMethod: invoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        invoke(minterContract!, psbt);
        for (let i = 1; i < psbt.txInputs.length; i += 1) psbt.finalizeInput(i);
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
        return psbt;
    }

    function expectRootBytes(psbt: ExtPsbt): void {
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
    }

    it('control: the issuer signature verifies with independent output state hashes', async function () {
        this.timeout(120_000);
        const mint = await buildMint({});
        expectAllInputsVerify(mint);
        expectRootBytes(mint);
        expect(mint.getTxoStateHashes()[0]).to.equal(
            new CAT20ClosedMinterCovenant(tokenId, address, metadata, initialMinterUtxo.state).stateHash,
        );
        expect(mint.getTxoStateHashes()[1]).to.equal(CAT20.stateHash({ ownerAddr: receiver, amount: 100n }));
    });

    it('rejects a missing issuer signature', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ missingSignature: true });
        expectRootBytes(mint);
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_CHECKSIGVERIFY');
    });

    it('rejects a signature from another issuer key', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ otherSigner: true });
        expectRootBytes(mint);
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_EQUALVERIFY');
    });

    it('rejects a changed next-minter token script', async function () {
        this.timeout(120_000);
        const otherAddress = await otherSigner.getAddress();
        const mint = await buildMint({ tamperedTokenScript: addrToP2trLockingScript(otherAddress) });
        expectRootBytes(mint);
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_EQUALVERIFY');
    });
});
