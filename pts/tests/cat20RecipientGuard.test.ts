import { expect } from 'chai';
import {
    CAT20ClosedMinterCovenant,
    CAT20Covenant,
    CAT20OpenMinterCovenant,
    OwnerUtils,
    assertSpendableCat20Owner,
    toTokenAddress,
} from '@pearl/cat-sdk';
import { Ripemd160, sha256 } from '@scrypt-inc/scrypt-ts-btc';
import { testSigner } from './utils/testSigner';
import { loadAllArtifacts } from './features/cat20/utils';

const V2_ERROR = 'Pearl v2 addresses (5220...) cannot be spent';

describe('risk 9: reject unspendable v2 CAT20 recipients off-chain', () => {
    let address: string;
    let p2trOwner: Ripemd160;
    let v2Owner: Ripemd160;

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();
        p2trOwner = Ripemd160(toTokenAddress(address));
        v2Owner = Ripemd160(`5220${'11'.repeat(32)}`);
    });

    it('passes the contract length gate but is rejected by the explicit SDK guard', () => {
        expect(() => OwnerUtils.checkOwnerAddr(v2Owner)).to.not.throw();
        expect(() => assertSpendableCat20Owner(v2Owner)).to.throw(V2_ERROR);
        expect(() => assertSpendableCat20Owner(p2trOwner)).to.not.throw();
    });

    it('rejects v2 receivers and v2 token change while allowing P2TR', () => {
        const token = new CAT20Covenant(address, { ownerAddr: p2trOwner, amount: 100n });
        const inputInfos = [{ token, inputIndex: 0 }];
        expect(() =>
            CAT20Covenant.createTransferGuard(
                inputInfos,
                [{ address: v2Owner, amount: 100n, outputIndex: 1 }],
                undefined,
                p2trOwner,
            ),
        ).to.throw(V2_ERROR);
        expect(() =>
            CAT20Covenant.createTransferGuard(
                inputInfos,
                [{ address: p2trOwner, amount: 50n, outputIndex: 1 }],
                { address: v2Owner },
                p2trOwner,
            ),
        ).to.throw(V2_ERROR);
        expect(() =>
            CAT20Covenant.createTransferGuard(
                inputInfos,
                [{ address: p2trOwner, amount: 50n, outputIndex: 1 }],
                { address: p2trOwner },
                p2trOwner,
            ),
        ).to.not.throw();
    });

    it('rejects v2 in the closed-minter constructor', () => {
        expect(() =>
            CAT20ClosedMinterCovenant.buildMintTx(
                '',
                '',
                {} as CAT20ClosedMinterCovenant,
                v2Owner,
                address,
                '02' + '11'.repeat(32),
                1n,
                [],
                1,
                address,
            ),
        ).to.throw(V2_ERROR);
    });

    it('rejects v2 in the open-minter constructor, including the actual premine recipient', () => {
        const ordinary = {
            state: { hasMintedBefore: true },
            getSubContract: () => ({ premine: 0n }),
        } as unknown as CAT20OpenMinterCovenant;
        expect(() => CAT20OpenMinterCovenant.buildMintTx('', '', ordinary, v2Owner, [], 1, address)).to.throw(V2_ERROR);

        const premining = {
            state: { hasMintedBefore: false },
            getSubContract: () => ({ premine: 1n, preminerAddr: v2Owner }),
        } as unknown as CAT20OpenMinterCovenant;
        expect(() => CAT20OpenMinterCovenant.buildMintTx('', '', premining, p2trOwner, [], 1, address)).to.throw(V2_ERROR);
    });
});

describe('risk 10: reject a token covenant as its own owner off-chain', () => {
    const SELF_ERROR = 'a token covenant cannot own its own token';
    let address: string;
    let p2trOwner: Ripemd160;

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();
        p2trOwner = Ripemd160(toTokenAddress(address));
    });

    it('rejects same-token receivers and change', () => {
        const token = new CAT20Covenant(address, { ownerAddr: p2trOwner, amount: 100n });
        const selfOwner = Ripemd160(sha256(token.lockingScriptHex));
        const inputInfos = [{ token, inputIndex: 0 }];
        expect(() =>
            CAT20Covenant.createTransferGuard(
                inputInfos,
                [{ address: selfOwner, amount: 100n, outputIndex: 1 }],
                undefined,
                p2trOwner,
            ),
        ).to.throw(SELF_ERROR);
        expect(() =>
            CAT20Covenant.createTransferGuard(
                inputInfos,
                [{ address: p2trOwner, amount: 50n, outputIndex: 1 }],
                { address: selfOwner },
                p2trOwner,
            ),
        ).to.throw(SELF_ERROR);
    });

    it('rejects same-token owners in closed and open minter constructors', () => {
        const tokenScript = `5120${'22'.repeat(32)}`;
        const selfOwner = Ripemd160(sha256(tokenScript));
        expect(() =>
            CAT20ClosedMinterCovenant.buildMintTx(
                '',
                '',
                { tokenScript } as CAT20ClosedMinterCovenant,
                selfOwner,
                address,
                '02' + '11'.repeat(32),
                1n,
                [],
                1,
                address,
            ),
        ).to.throw(SELF_ERROR);

        const openMinter = {
            state: { hasMintedBefore: true },
            tokenScript,
            getSubContract: () => ({ premine: 0n }),
        } as unknown as CAT20OpenMinterCovenant;
        expect(() => CAT20OpenMinterCovenant.buildMintTx('', '', openMinter, selfOwner, [], 1, address)).to.throw(
            SELF_ERROR,
        );
    });
});
