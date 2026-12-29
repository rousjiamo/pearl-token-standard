import { expect } from 'chai';
import { loadAllArtifacts } from './features/cat20/utils';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes, CAT20GuardCovenant } from '@pearl/cat-sdk';
import { GUARD_TOKEN_TYPE_MAX } from '@scrypt-inc/scrypt-ts-btc';

/**
 * CAT20 guard capacity — public API assertions (2 type slots after the C-shrink,
 * plan v0.8 §1 C1; input side unchanged at 6) and chain-side precheck
 * negatives (capacity-agnostic token-class-loss fix, kept from bca34f8).
 */
describe('CAT20 guard 6/2 capacity (post C-shrink)', () => {
    before(async () => {
        loadAllArtifacts();
    });

    it('public capacity constant GUARD_TOKEN_TYPE_MAX === 2', () => {
        expect(GUARD_TOKEN_TYPE_MAX).to.equal(2);
    });

    it('CAT20GuardCovenant.createEmptyState() builds exact-capacity arrays (2 type slots / 6 input slots)', () => {
        const s = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        expect(s.tokenScripts.length).to.equal(GUARD_TOKEN_TYPE_MAX);
        expect(s.tokenAmounts.length).to.equal(GUARD_TOKEN_TYPE_MAX);
        expect(s.tokenBurnAmounts.length).to.equal(GUARD_TOKEN_TYPE_MAX);
        expect(s.inputStateHashes.length).to.equal(6);
        expect(s.tokenScriptIndexes.length).to.equal(6);
        // default placeholders occupy exactly the two type slots
        expect(s.tokenScripts[0]).to.equal('ff');
        expect(s.tokenScripts[1]).to.equal('fe');
    });

    it('requires deployerAddr and accepts the explicit zero placeholder', () => {
        const createEmptyState = CAT20GuardCovenant.createEmptyState as unknown as () => void;
        expect(() => createEmptyState()).to.throw('deployerAddr is required');
        expect(CAT20GuardCovenant.createEmptyState('00'.repeat(34)).deployerAddr).to.equal('00'.repeat(34));
    });

    it('CAT20GuardCovenant rejects a 3-slot over-extended state (plain JS Array bypass)', () => {
        const s = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        // plain JS Arrays can be over-extended beyond the FixedArray type;
        // on-chain loop bounds would silently ignore the third slot —
        // the covenant precheck must throw instead (any capacity).
        (s.tokenScripts as string[])[2] = '00'.repeat(34);
        (s.tokenAmounts as bigint[])[2] = 1n;
        (s.tokenBurnAmounts as bigint[])[2] = 0n;
        expect(() => new CAT20GuardCovenant(s)).to.throw(/exactly 2 slots/);
    });

    it('CAT20GuardCovenant rejects wrong input-array lengths (must be exactly 6)', () => {
        const s = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        const short = { ...s, inputStateHashes: new Array(5).fill('') } as unknown as typeof s;
        expect(() => new CAT20GuardCovenant(short)).to.throw(/exactly 6 slots/);
        const shortIdx = { ...s, tokenScriptIndexes: new Array(7).fill(-1n) } as unknown as typeof s;
        expect(() => new CAT20GuardCovenant(shortIdx)).to.throw(/exactly 6 slots/);
    });
});
