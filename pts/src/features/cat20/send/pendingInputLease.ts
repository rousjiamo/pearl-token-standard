export interface PendingInputLeaseRecord {
    readonly operationId: string;
    readonly network: string;
    readonly constructionDigest: string;
    readonly inputOutpoints: readonly string[];
    readonly prepared?: object;
}

export interface RetiredOperationRecord {
    readonly operationId: string;
    readonly network: string;
    readonly constructionDigest: string;
}

export interface PendingInputLeaseRegistry {
    assertReconciled(): void;
    assertAvailable(network: string, outpoints: readonly string[], operationId: string): void;
    get(operationId: string): PendingInputLeaseRecord | undefined;
    acquire(record: PendingInputLeaseRecord): void;
    release(operationId: string): void;
}

function leaseError(code: string, message: string): Error {
    const error = new Error(`${code}: ${message}`) as Error & { code: string };
    error.code = code;
    return error;
}

function ownerKey(network: string, outpoint: string): string {
    return `${network}:${outpoint.toLowerCase()}`;
}

function allOutpoints(record: PendingInputLeaseRecord): string[] {
    return [...record.inputOutpoints];
}

/**
 * Process-local reference implementation. A restored registry starts unreconciled even when
 * its maps are empty; the wallet must restore persistent leases and explicitly mark reconciliation.
 */
export class InMemoryPendingInputLeaseRegistry implements PendingInputLeaseRegistry {
    private readonly operations = new Map<string, PendingInputLeaseRecord>();
    private readonly owners = new Map<string, string>();
    private readonly retired = new Map<string, RetiredOperationRecord>();
    private reconciled = false;

    assertReconciled(): void {
        if (!this.reconciled) {
            throw leaseError(
                'LEASE_REGISTRY_NOT_RECONCILED',
                'persistent leases and journals must be reconciled before a new prepare',
            );
        }
    }

    markReconciled(): void {
        this.reconciled = true;
    }

    isReconciled(): boolean {
        return this.reconciled;
    }

    get(operationId: string): PendingInputLeaseRecord | undefined {
        return this.operations.get(operationId);
    }

    private assertNotRetired(operationId: string): void {
        const retired = this.retired.get(operationId);
        if (retired) {
            throw leaseError(
                'OPERATION_ID_RETIRED',
                `${operationId} was retired on ${retired.network} with construction ${retired.constructionDigest}`,
            );
        }
    }

    assertAvailable(network: string, outpoints: readonly string[], operationId: string): void {
        this.assertReconciled();
        this.assertNotRetired(operationId);
        for (const outpoint of outpoints) {
            const owner = this.owners.get(ownerKey(network, outpoint));
            if (owner !== undefined && owner !== operationId) {
                throw leaseError('INPUT_LEASE_CONFLICT', `${network}:${outpoint} is leased by ${owner}`);
            }
            if (owner === operationId && this.operations.get(operationId)?.prepared !== undefined) {
                throw leaseError('OPERATION_ID_CONFLICT', `operation ${operationId} already has a prepared context`);
            }
        }
    }

    acquire(record: PendingInputLeaseRecord): void {
        this.assertReconciled();
        this.assertNotRetired(record.operationId);
        if (!record.operationId || !record.network || !record.constructionDigest || !record.prepared) {
            throw leaseError(
                'INVALID_INPUT_LEASE',
                'operationId, network, constructionDigest and prepared are required',
            );
        }
        const existing = this.operations.get(record.operationId);
        if (existing) {
            if (existing.prepared === record.prepared) {
                return;
            }
            throw leaseError('OPERATION_ID_CONFLICT', `operation ${record.operationId} is already registered`);
        }

        const outpoints = allOutpoints(record);
        if (new Set(outpoints.map((outpoint) => outpoint.toLowerCase())).size !== outpoints.length) {
            throw leaseError('DUPLICATE_INPUT', 'an operation cannot lease the same outpoint more than once');
        }
        for (const outpoint of outpoints) {
            const owner = this.owners.get(ownerKey(record.network, outpoint));
            if (owner !== undefined) {
                throw leaseError('INPUT_LEASE_CONFLICT', `${record.network}:${outpoint} is leased by ${owner}`);
            }
        }

        const stored: PendingInputLeaseRecord = Object.freeze({
            operationId: record.operationId,
            network: record.network,
            constructionDigest: record.constructionDigest,
            inputOutpoints: Object.freeze([...record.inputOutpoints]),
            prepared: record.prepared,
        });
        for (const outpoint of outpoints) {
            this.owners.set(ownerKey(record.network, outpoint), record.operationId);
        }
        this.operations.set(record.operationId, stored);
    }

    release(operationId: string): void {
        const record = this.operations.get(operationId);
        if (!record) {
            return;
        }
        for (const outpoint of allOutpoints(record)) {
            const key = ownerKey(record.network, outpoint);
            if (this.owners.get(key) === operationId) {
                this.owners.delete(key);
            }
        }
        this.retired.set(
            operationId,
            Object.freeze({
                operationId,
                network: record.network,
                constructionDigest: record.constructionDigest,
            }),
        );
        this.operations.delete(operationId);
    }

    restore(
        records: Array<Omit<PendingInputLeaseRecord, 'prepared'>>,
        retiredRecords: RetiredOperationRecord[] = [],
    ): void {
        if (this.reconciled || this.operations.size !== 0) {
            throw leaseError('INVALID_LEASE_RESTORE', 'restore is only allowed on an empty unreconciled registry');
        }
        for (const record of records) {
            if (!record.operationId || !record.network || !record.constructionDigest) {
                throw leaseError('INVALID_LEASE_RESTORE', 'restored leases require id, network and constructionDigest');
            }
            if (this.operations.has(record.operationId)) {
                throw leaseError('OPERATION_ID_CONFLICT', `duplicate restored operation ${record.operationId}`);
            }
            this.assertNotRetired(record.operationId);
            const restored = Object.freeze({
                operationId: record.operationId,
                network: record.network,
                constructionDigest: record.constructionDigest,
                inputOutpoints: Object.freeze([...record.inputOutpoints]),
            });
            for (const outpoint of allOutpoints(restored)) {
                const key = ownerKey(restored.network, outpoint);
                const owner = this.owners.get(key);
                if (owner !== undefined) {
                    throw leaseError('INPUT_LEASE_CONFLICT', `restored ${key} is leased by ${owner}`);
                }
                this.owners.set(key, restored.operationId);
            }
            this.operations.set(restored.operationId, restored);
        }
        this.restoreRetired(retiredRecords);
    }

    restoreRetired(records: RetiredOperationRecord[]): void {
        if (this.reconciled) {
            throw leaseError('INVALID_LEASE_RESTORE', 'retired records must be restored before reconciliation');
        }
        for (const record of records) {
            if (!record.operationId || !record.network || !record.constructionDigest) {
                throw leaseError('INVALID_LEASE_RESTORE', 'retired records require id, network and constructionDigest');
            }
            if (this.operations.has(record.operationId)) {
                throw leaseError('OPERATION_ID_CONFLICT', `${record.operationId} is both active and retired`);
            }
            const existing = this.retired.get(record.operationId);
            if (
                existing &&
                (existing.network !== record.network || existing.constructionDigest !== record.constructionDigest)
            ) {
                throw leaseError('OPERATION_ID_CONFLICT', `${record.operationId} has conflicting retired bindings`);
            }
            this.retired.set(
                record.operationId,
                Object.freeze({
                    operationId: record.operationId,
                    network: record.network,
                    constructionDigest: record.constructionDigest,
                }),
            );
        }
    }

    isRetired(operationId: string): boolean {
        return this.retired.has(operationId);
    }

    retiredSnapshot(): RetiredOperationRecord[] {
        return Array.from(this.retired.values());
    }

    snapshot(): PendingInputLeaseRecord[] {
        return Array.from(this.operations.values());
    }
}
