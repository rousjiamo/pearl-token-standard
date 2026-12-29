/**
 * Shared interpreter assertions. Interpreter-based tests build on these
 * two — a tx only counts as "good" when the on-chain script VM accepts every
 * input, and a rejection must come from the VM itself with the EXPECTED
 * reason, never from a broken test setup.
 *
 * Setup guards (why the rejected-helper prechecks): bvmVerify throws
 * 'ExtPsbt is not finalized' on an unfinalized psbt and a TypeError on an
 * out-of-range index (prevOuts[i] undefined), and a missing witness falls
 * back to an empty stack — all three would otherwise masquerade as
 * "rejected by the contract". The guards turn them into loud setup errors
 * instead; only the interpreter's returned error string counts as a
 * rejection, and it must match the caller's expected reason.
 */
import { bvmVerify, type ExtPsbt } from '@scrypt-inc/scrypt-ts-btc';

function assertVerifiable(psbt: ExtPsbt, index: number): void {
    if (!psbt.isFinalized) {
        throw new Error('setup error: the psbt is not finalized — sign and finalize before asserting');
    }
    if (!Number.isInteger(index) || index < 0 || index >= psbt.txInputs.length) {
        throw new Error(`setup error: input index ${index} is out of range (the psbt has ${psbt.txInputs.length} input(s))`);
    }
}

/**
 * Every input of the psbt must pass the script VM. Throws with the
 * per-input VM error on the first failure (so a test failure names the exact
 * input and interpreter reason).
 */
export function expectAllInputsVerify(psbt: ExtPsbt): void {
    for (let index = 0; index < psbt.txInputs.length; index++) {
        assertVerifiable(psbt, index);
        const result = bvmVerify(psbt, index);
        if (result !== true) {
            throw new Error(`input ${index} fails the interpreter: ${result}`);
        }
    }
}

/**
 * Input `index` must be REJECTED by the script VM with the expected reason
 * (a substring or RegExp matched against the interpreter's own error
 * string — each T1+ case thereby shows WHICH contract check rejected it).
 *
 * Throws when the input verifies (the "contract accepted a forged tx" case —
 * a stop-the-line finding, never a green test), when the psbt/index is a
 * broken setup, or when the VM's reason does not match. Returns the
 * interpreter's rejection string.
 */
export function expectInputRejectedByVm(psbt: ExtPsbt, index: number, expectedReason: string | RegExp): string {
    assertVerifiable(psbt, index);
    // No try/catch by design: a throw here is a setup/implementation error
    // (the guards above already caught the known shapes), not a rejection.
    const result = bvmVerify(psbt, index);
    if (result === true) {
        throw new Error(`input ${index} was expected to fail the interpreter but verified`);
    }
    const reason = String(result);
    const matched = typeof expectedReason === 'string' ? reason.includes(expectedReason) : expectedReason.test(reason);
    if (!matched) {
        throw new Error(`input ${index} rejected with an UNEXPECTED reason: ${reason} (wanted ${expectedReason})`);
    }
    return reason;
}
