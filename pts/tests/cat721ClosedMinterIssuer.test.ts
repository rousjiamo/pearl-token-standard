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
    CAT721,
    CAT721ClosedMinter,
    CAT721Covenant,
    ClosedMinterCat721Meta,
    Postage,
    catToXOnly,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
    toTokenAddress,
} from '../src';
import { NFTClosedMinterCovenant, NFTClosedMinterUtxo } from './utils/testNFT/nftClosedMinterCovenant';
import { TestNFTGenerater } from './utils/testNFTGenerater';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { testUtxoProvider } from './utils/testProvider';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;
const otherSigner = new DefaultSigner();

type MintCase = {
    otherIssuer?: boolean;
    wrongSignature?: boolean;
};

describe('CAT721 closed-minter issuer rules', () => {
    let address: string;
    let pubkey: string;
    let receiver: Ripemd160;
    let otherPubkey: string;
    let metadata: ClosedMinterCat721Meta;
    let collectionId: string;
    let minterAddr: string;
    let genesisTxHex: string;
    let revealTxHex: string;
    let initialMinterUtxo: NFTClosedMinterUtxo;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        receiver = Ripemd160(toTokenAddress(address));
        otherPubkey = await otherSigner.getPublicKey();
        metadata = { name: 't7', symbol: 'T7', max: 10n, minterMd5: '', description: '' };
        const generator = await TestNFTGenerater.init(metadata);
        collectionId = generator.deployInfo.collectionId;
        minterAddr = generator.deployInfo.minterAddr;
        genesisTxHex = generator.deployInfo.genesisTx.extractTransaction().toHex();
        revealTxHex = generator.deployInfo.revealTx.extractTransaction().toHex();
        initialMinterUtxo = generator.minterUtxo;
    });

    async function buildMint(input: MintCase): Promise<ExtPsbt> {
        const minter = new NFTClosedMinterCovenant(
            address,
            collectionId,
            metadata.max,
            initialMinterUtxo.state,
        ).bindToUtxo(initialMinterUtxo);
        const nextState = { ...initialMinterUtxo.state, nextLocalId: initialMinterUtxo.state.nextLocalId + 1n };
        const nextMinter = new NFTClosedMinterCovenant(address, collectionId, metadata.max, nextState);
        const nft = new CAT721Covenant(minterAddr, {
            ownerAddr: receiver,
            localId: initialMinterUtxo.state.nextLocalId,
        });
        const psbt = new ExtPsbt()
            .addCovenantOutput(nextMinter, Postage.MINTER_POSTAGE)
            .addCovenantOutput(nft, Postage.TOKEN_POSTAGE)
            .addCovenantInput(minter);
        psbt.spendUTXO((await testUtxoProvider.getUtxos(address)).slice(0, 3)).change(address, 1);

        let minterContract: CAT721ClosedMinter;
        let witness: Witness;
        const invoke = (contract: CAT721ClosedMinter, curPsbt: ExtPsbt): void => {
            const ownerPubkey = input.otherIssuer === true ? otherPubkey : pubkey;
            const signaturePubkey = input.wrongSignature === true ? otherPubkey : ownerPubkey;
            const signature = curPsbt.getSig(0, { publicKey: signaturePubkey }) as Sig;
            contract.mint(
                nft.state,
                isP2TR(address) ? '' : pubKeyPrefix(ownerPubkey),
                catToXOnly(ownerPubkey, isP2TR(address)) as PubKey,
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

    it('control: issuer mint verifies with the expected next-minter and NFT outputs', async function () {
        this.timeout(120_000);
        const mint = await buildMint({});
        expectAllInputsVerify(mint);
        expectRootBytes(mint);
        const nextMinter = new NFTClosedMinterCovenant(address, collectionId, metadata.max, {
            ...initialMinterUtxo.state,
            nextLocalId: 1n,
        });
        const nft = new CAT721Covenant(minterAddr, { ownerAddr: receiver, localId: 0n });
        expect(uint8ArrayToHex(mint.txOutputs[1].script)).to.equal(nextMinter.lockingScript.toHex());
        expect(uint8ArrayToHex(mint.txOutputs[2].script)).to.equal(nft.lockingScript.toHex());
        expect(mint.txOutputs[1].value).to.equal(BigInt(Postage.MINTER_POSTAGE));
        expect(mint.txOutputs[2].value).to.equal(BigInt(Postage.TOKEN_POSTAGE));
        expect(mint.getTxoStateHashes()[0]).to.equal(nextMinter.stateHash);
        expect(mint.getTxoStateHashes()[1]).to.equal(CAT721.stateHash({ ownerAddr: receiver, localId: 0n }));
    });

    it('rejects minting with another issuer key', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ otherIssuer: true });
        expectRootBytes(mint);
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_EQUALVERIFY');
    });

    it('rejects a wrong signature under the issuer pubkey', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ wrongSignature: true });
        expectRootBytes(mint);
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_SCHNORR_SIG');
    });
});
