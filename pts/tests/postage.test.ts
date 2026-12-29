import { expect } from 'chai';
import { Postage } from '@pearl/cat-sdk';

describe('Postage', () => {
    it('uses 546 satoshis for all five postage constants', () => {
        expect({
            metadata: Postage.METADATA_POSTAGE,
            guard: Postage.GUARD_POSTAGE,
            minter: Postage.MINTER_POSTAGE,
            token: Postage.TOKEN_POSTAGE,
            nft: Postage.NFT_POSTAGE,
        }).to.deep.equal({
            metadata: 546,
            guard: 546,
            minter: 546,
            token: 546,
            nft: 546,
        });
    });
});
