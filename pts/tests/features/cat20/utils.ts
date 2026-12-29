import { readArtifact } from '../../utils/index';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes,
    CAT20ClosedMinter,
    CAT20,
    CAT20StateLib,
    CAT20GuardStateLib,
    CAT20OpenMinter,
    OpenMinterCat20Meta,
    toTokenAddress,
    ClosedMinterCat20Meta,
    deployClosedMinter,
    closedMint,
    deploy,
    CAT20ClosedMinterUtxo,
    CAT20OpenMinterUtxo,
    CAT20Utxo,
    mint,
    singleSend
} from '@pearl/cat-sdk';
import { testSigner } from '../../utils/testSigner';
import { testChainProvider, testUtxoProvider } from '../../utils/testProvider';
import { Int32, Ripemd160 } from '@scrypt-inc/scrypt-ts-btc';

export const loadAllArtifacts = function () {
    //
    CAT20ClosedMinter.loadArtifact(readArtifact('artifacts/cat20/minters/cat20ClosedMinter.json'));
    CAT20OpenMinter.loadArtifact(readArtifact('artifacts/cat20/minters/cat20OpenMinter.json'));
    //
    CAT20.loadArtifact(readArtifact('artifacts/cat20/cat20.json'));
    CAT20StateLib.loadArtifact(readArtifact('artifacts/cat20/cat20State.json'));
    //
    CAT20Guard1TokenType.loadArtifact(readArtifact('artifacts/cat20/cat20Guard1TokenType.json'));
    CAT20Guard2TokenTypes.loadArtifact(readArtifact('artifacts/cat20/cat20Guard2TokenTypes.json'));
    CAT20GuardStateLib.loadArtifact(readArtifact('artifacts/cat20/cat20GuardState.json'));
};

export async function deployToken(info: OpenMinterCat20Meta) {
    return deploy(testSigner, testUtxoProvider, testChainProvider, info, await testChainProvider.getFeeRate());
}

export async function deployClosedMinterToken(info: ClosedMinterCat20Meta) {
    return deployClosedMinter(testSigner, testUtxoProvider, testChainProvider, info, await testChainProvider.getFeeRate());
}

export async function mintToken(ftMinterUtxo: CAT20OpenMinterUtxo, tokenId: string, info: OpenMinterCat20Meta) {
    const changeAddress = await testSigner.getAddress();
    const tokenReceiverAddr = Ripemd160(toTokenAddress(changeAddress));
    return mint(
        testSigner,
        testUtxoProvider,
        testChainProvider,
        ftMinterUtxo,
        tokenId,
        info,
        tokenReceiverAddr,
        changeAddress,
        await testChainProvider.getFeeRate(),
    );
}

export async function mintClosedMinterToken(ftMinterUtxo: CAT20ClosedMinterUtxo, tokenId: string, info: ClosedMinterCat20Meta, amount: Int32, destroyMinter = false) {
    return closedMint(
        testSigner,
        testUtxoProvider,
        testChainProvider,
        ftMinterUtxo,
        tokenId,
        info,
        amount,
        await testChainProvider.getFeeRate(),
        destroyMinter,
    );
}

export async function singleSendToken(
    minterAddr: string,
    amount: Int32,
    inputTokenUtxos: CAT20Utxo[],
    tokenReceiverAddr: Ripemd160,
) {
    const address = await testSigner.getAddress();
    const tokenChangeAddr = toTokenAddress(address);
    return singleSend(
        testSigner,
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
