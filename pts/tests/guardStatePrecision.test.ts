import { expect } from 'chai';
import { bn, scriptNumber } from '@scrypt-inc/bitcoinjs-lib';
import { byteStringToInt32, int32ToByteString } from '@scrypt-inc/scrypt-ts-btc';
import { CAT20GuardCovenant, CAT20GuardStateLib, CAT20StateLib } from '@pearl/cat-sdk';
import { loadAllArtifacts } from './features/cat20/utils';

const toHex = (value: Uint8Array) => Buffer.from(value).toString('hex');

const ftCases: Array<[bigint, string, string]> = [
    [0n, '', 'e7c3c24308ed4149070ef5e1049525439618e5ce'],
    [1n, '01', 'a1dfba370e8c1821eb15e10fe9125672e4e2986c'],
    [255n, 'ff00', 'ec5419ff0f7c8fc5eba91c5334f96a4c20553c2c'],
    [256n, '0001', '9152a27d10d5f19ccc89f180a01661b910070f32'],
    [(1n << 31n) - 1n, 'ffffff7f', '354abb7429835a23892fdcf076e482b2754a71bf'],
];

// re-pinned for the deployerAddr state layout; values independently recomputed
// from the compiled SDK on the P1 base compiler
const guardCases: Array<[bigint, string]> = [
    [0n, 'de23627481daa32b80ec7aca7801357e48249d4d'],
    [1n, '85c7bb5e80186a788a32ec70615dca37c4b6eac2'],
];

const outOfDomain = [
    1n << 31n,
    -(1n << 31n),
    (1n << 31n) + 1n,
    -(1n << 31n) - 1n,
    (1n << 32n) - 1n,
    1n << 32n,
    (1n << 32n) + 1n,
    (1n << 33n) + 1n,
    1n << 53n,
    (1n << 53n) + 1n,
];

describe('stateHash full-precision ScriptNum encoding', () => {
    before(() => {
        loadAllArtifacts();
    });

    it('preserves legacy serialization bytes for integers with absolute value below 2^32', () => {
        for (let value = 0; value <= 2 ** 20; value++) {
            expect(toHex(bn.bn2Buf(BigInt(value)))).to.equal(toHex(scriptNumber.encode(value)));
        }
        for (const value of [-1, -127, -128, -129, -255, -256, -65535, -(2 ** 31), -(2 ** 32) + 1]) {
            expect(toHex(bn.bn2Buf(BigInt(value)))).to.equal(toHex(scriptNumber.encode(value)));
        }
    });

    it('matches full-precision pack bytes and CAT20State golden hashes inside the VM domain', () => {
        for (const [amount, pack, expectedHash] of ftCases) {
            expect(toHex(bn.bn2Buf(amount))).to.equal(pack);
            expect(CAT20StateLib.stateHash({ ownerAddr: '11', amount })).to.equal(expectedHash);
        }
    });

    it('matches complete CAT20GuardConstState golden hashes including zero slots and -1 sentinels', () => {
        for (const [amount, expectedHash] of guardCases) {
            const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
            state.tokenAmounts[0] = amount;
            expect(CAT20GuardStateLib.stateHash(state)).to.equal(expectedHash);
        }
    });

    it('rejects every state value outside the VM ScriptNum domain', () => {
        for (const amount of outOfDomain) {
            expect(() => CAT20StateLib.stateHash({ ownerAddr: '11', amount })).to.throw('int32 out of range');
            const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
            state.tokenAmounts[0] = amount;
            expect(() => CAT20GuardStateLib.stateHash(state)).to.throw('int32 out of range');
        }
    });

    it('enforces the same boundaries in scalar codecs', () => {
        expect(int32ToByteString(0n)).to.equal('');
        expect(int32ToByteString(-1n)).to.equal('81');
        expect(int32ToByteString(2147483647n)).to.equal('ffffff7f');
        expect(int32ToByteString(-2147483647n)).to.equal('ffffffff');
        expect(byteStringToInt32('ffffff7f')).to.equal(2147483647n);
        expect(byteStringToInt32('ffffffff')).to.equal(-2147483647n);
        for (const amount of [1n << 31n, -(1n << 31n), (1n << 31n) + 1n, -(1n << 31n) - 1n]) {
            expect(() => int32ToByteString(amount)).to.throw('int32 out of range');
        }
        for (const encoded of ['0000008000', '0000008080']) {
            expect(() => byteStringToInt32(encoded)).to.throw();
        }
    });

    it('accepts safe integer numbers exactly and rejects unsafe numbers', () => {
        expect(CAT20StateLib.stateHash({ ownerAddr: '11', amount: 256 as unknown as bigint })).to.equal(
            CAT20StateLib.stateHash({ ownerAddr: '11', amount: 256n }),
        );
        for (const amount of [1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, -(2 ** 53)]) {
            expect(() => CAT20StateLib.stateHash({ ownerAddr: '11', amount: amount as unknown as bigint })).to.throw(
                'safe integer number or bigint',
            );
        }
    });
});
