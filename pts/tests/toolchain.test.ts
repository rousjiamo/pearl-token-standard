import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import {
    appendFileSync,
    chmodSync,
    existsSync,
    mkdirSync,
    mkdtempSync,
    readFileSync,
    realpathSync,
    rmSync,
    writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'mocha';
import { expect } from 'chai';
import {
    compilerArtifact,
    ensureCli,
    ensureScryptc,
    hashPackageTree,
    INTEGRITY,
    isolatedCliRoot,
    normalizeRelativePath,
    verifyCli,
    verifyScryptc,
} from '../scripts/toolchain.mjs';

const root = mkdtempSync(join(tmpdir(), 'pts-toolchain-'));
const cliDir = join(root, 'node_modules', INTEGRITY.cli.name);
const compiler = join(root, 'scryptc-test');
const compilerSource = '#!/usr/bin/env node\nconsole.log("Version: 1.20.0+commit.693498a");\n';

function seedCli() {
    mkdirSync(join(cliDir, 'bin'), { recursive: true });
    writeFileSync(join(cliDir, 'package.json'), JSON.stringify({ version: INTEGRITY.cli.version }));
    writeFileSync(join(cliDir, 'bin', 'main.js'), '');
    const nested = join(cliDir, 'node_modules', '@scrypt-inc', 'scrypt-ts-transpiler-btc', 'dist');
    mkdirSync(nested, { recursive: true });
    writeFileSync(join(nested, '..', 'package.json'), JSON.stringify({ name: '@scrypt-inc/scrypt-ts-transpiler-btc', main: 'dist/index.js' }));
    writeFileSync(join(nested, 'index.js'), '// honest\n');
    const commander = join(cliDir, 'node_modules', 'nest-commander', 'src');
    mkdirSync(commander, { recursive: true });
    writeFileSync(join(commander, '..', 'package.json'), JSON.stringify({ name: 'nest-commander', main: 'src/index.js' }));
    writeFileSync(join(commander, 'index.js'), '// honest\n');
    const lock = {
        packages: {
            'pts': { devDependencies: { [INTEGRITY.cli.name]: INTEGRITY.cli.version } },
            'node_modules/@scrypt-inc/cli-btc': {
                version: INTEGRITY.cli.version,
                resolved: INTEGRITY.cli.resolved,
                integrity: INTEGRITY.cli.integrity,
            },
        },
    };
    writeFileSync(join(root, 'package-lock.json'), JSON.stringify(lock));
}

before(() => {
    seedCli();
    writeFileSync(compiler, compilerSource);
    chmodSync(compiler, 0o755);
});

after(() => rmSync(root, { recursive: true, force: true }));

describe('compiler supply chain', () => {
    it('accepts the exact CLI version and lock integrity', () => {
        expect(verifyCli({ root, packageRoot: root, packageSha256: hashPackageTree(root) }).version).to.equal('1.0.4');
    });

    it('refuses a CLI lock integrity change', () => {
        const path = join(root, 'package-lock.json');
        const lock = JSON.parse(readFileSync(path, 'utf8'));
        lock.packages['node_modules/@scrypt-inc/cli-btc'].integrity = 'sha512-wrong';
        writeFileSync(path, JSON.stringify(lock));
        expect(() => verifyCli({ root })).to.throw(/CLI lock integrity/);
        seedCli();
    });

    it('refuses an executed bin whose content changed after installation', () => {
        const packageSha256 = hashPackageTree(cliDir);
        appendFileSync(join(cliDir, 'bin', 'main.js'), '// unverified code\n');
        expect(() => verifyCli({ root, packageRoot: root, packageSha256 })).to.throw(/package content sha256 mismatch/);
        seedCli();
    });

    it('refuses a tampered nested transpiler in the actual require closure', () => {
        const nested = join(cliDir, 'node_modules', '@scrypt-inc', 'scrypt-ts-transpiler-btc');
        mkdirSync(join(nested, 'dist'), { recursive: true });
        writeFileSync(
            join(nested, 'package.json'),
            JSON.stringify({ name: '@scrypt-inc/scrypt-ts-transpiler-btc', main: 'dist/index.js' }),
        );
        writeFileSync(join(nested, 'dist', 'index.js'), '// honest\n');
        const requireFromBin = createRequire(join(cliDir, 'bin', 'main.js'));
        expect(requireFromBin.resolve('@scrypt-inc/scrypt-ts-transpiler-btc')).to.equal(
            realpathSync(join(nested, 'dist', 'index.js')),
        );
        const packageSha256 = hashPackageTree(cliDir);
        appendFileSync(join(nested, 'dist', 'index.js'), '// nested tamper\n');
        expect(() => verifyCli({ root, packageRoot: root, packageSha256 })).to.throw(/package content sha256 mismatch/);
        rmSync(join(cliDir, 'node_modules'), { recursive: true, force: true });
        seedCli();
    });

    it('refuses a hoisted nest-commander whose content changed', () => {
        const hoisted = join(root, 'hoisted', 'node_modules', 'nest-commander', 'src');
        mkdirSync(hoisted, { recursive: true });
        writeFileSync(join(hoisted, 'index.js'), '// honest\n');
        const packageRoot = root;
        const packageSha256 = hashPackageTree(packageRoot);
        appendFileSync(join(hoisted, 'index.js'), '// hoisted tamper\n');
        expect(() => verifyCli({ root, packageRoot, packageSha256 })).to.throw(/package content sha256 mismatch/);
        rmSync(join(root, 'hoisted'), { recursive: true, force: true });
        seedCli();
    });

    it('refuses a runtime dependency resolved outside the isolated install', () => {
        const packageRoot = join(root, 'isolated');
        const isolatedCli = join(packageRoot, 'node_modules', INTEGRITY.cli.name);
        mkdirSync(join(isolatedCli, 'bin'), { recursive: true });
        writeFileSync(join(isolatedCli, 'package.json'), JSON.stringify({ version: INTEGRITY.cli.version }));
        writeFileSync(join(isolatedCli, 'bin', 'main.js'), '');
        const transpiler = join(isolatedCli, 'node_modules', '@scrypt-inc', 'scrypt-ts-transpiler-btc', 'dist');
        mkdirSync(transpiler, { recursive: true });
        writeFileSync(join(transpiler, '..', 'package.json'), JSON.stringify({ name: '@scrypt-inc/scrypt-ts-transpiler-btc', main: 'dist/index.js' }));
        writeFileSync(join(transpiler, 'index.js'), '// honest\n');
        const external = join(root, 'node_modules', 'nest-commander', 'src');
        mkdirSync(external, { recursive: true });
        writeFileSync(join(external, '..', 'package.json'), JSON.stringify({ name: 'nest-commander', main: 'src/index.js' }));
        writeFileSync(join(external, 'index.js'), '// external\n');
        const requireFromBin = createRequire(join(isolatedCli, 'bin', 'main.js'));
        expect(requireFromBin.resolve('nest-commander')).to.equal(realpathSync(join(external, 'index.js')));
        expect(() => verifyCli({ root, packageRoot, packageSha256: hashPackageTree(packageRoot) })).to.throw(/dependency escapes the isolated install/);
        rmSync(packageRoot, { recursive: true, force: true });
        rmSync(join(root, 'node_modules', 'nest-commander'), { recursive: true, force: true });
    });

    it('times out a stalled first CLI install, disables scripts, and cleans up', () => {
        const installRoot = join(root, 'stalled-install');
        const fakeBin = join(installRoot, 'fake-bin');
        const argsLog = join(installRoot, 'npm-args.txt');
        mkdirSync(fakeBin, { recursive: true });
        const fakeNpm = join(fakeBin, 'npm');
        writeFileSync(
            fakeNpm,
            `#!/bin/sh\nprintf '%s' "$*" > ${JSON.stringify(argsLog)}\nexec sleep 1000\n`,
        );
        chmodSync(fakeNpm, 0o755);
        const previousPath = process.env.PATH || '';
        process.env.PATH = `${fakeBin}:${previousPath}`;
        const started = Date.now();
        let error: unknown;
        try {
            ensureCli({ root: installRoot, installTimeoutMs: 3000 });
        } catch (err) {
            error = err;
        } finally {
            process.env.PATH = previousPath;
        }
        expect(error).to.be.instanceOf(Error);
        expect(String(error)).to.match(/ETIMEDOUT|timed out/i);
        expect(Date.now() - started).to.be.lessThan(5000);
        expect(readFileSync(argsLog, 'utf8')).to.equal('ci --ignore-scripts --no-audit --no-fund');
        expect(existsSync(isolatedCliRoot(installRoot))).to.equal(false);
    });

    it('accepts the pinned compiler hash and version', () => {
        const artifact = {
            ...compilerArtifact(),
            sha256: createHash('sha256').update(compilerSource).digest('hex'),
        };
        expect(verifyScryptc({ filePath: compiler, artifact })).to.equal(compiler);
    });

    it('refuses a changed compiler before executing it', () => {
        writeFileSync(compiler, `${compilerSource}// tampered\n`);
        expect(() => verifyScryptc({ filePath: compiler })).to.throw(/sha256 mismatch/);
        writeFileSync(compiler, compilerSource);
        chmodSync(compiler, 0o755);
    });

    it('refuses the wrong compiler version even with a matching test hash', () => {
        const wrong = '#!/usr/bin/env node\nconsole.log("Version: 0.0.0");\n';
        writeFileSync(compiler, wrong);
        chmodSync(compiler, 0o755);
        const artifact = {
            ...compilerArtifact(),
            sha256: createHash('sha256').update(wrong).digest('hex'),
        };
        expect(() => verifyScryptc({ filePath: compiler, artifact })).to.throw(/version check failed/);
    });

    it('times out a compiler that never answers version', () => {
        const hanging = '#!/usr/bin/env node\nsetInterval(() => {}, 1000);\n';
        writeFileSync(compiler, hanging);
        chmodSync(compiler, 0o755);
        const artifact = {
            ...compilerArtifact(),
            sha256: createHash('sha256').update(hanging).digest('hex'),
        };
        expect(() => verifyScryptc({ filePath: compiler, artifact, timeoutMs: 50 })).to.throw(/version check failed/);
    });

    it('times out a stalled compiler download', async () => {
        const server = createServer(() => {});
        await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
        const address = server.address();
        if (!address || typeof address === 'string') throw new Error('no test port');
        const artifact = {
            ...compilerArtifact(),
            url: `http://127.0.0.1:${address.port}/scryptc`,
        };
        let error: unknown;
        try {
            await ensureScryptc({ filePath: join(root, 'missing-scryptc'), artifact, timeoutMs: 100 });
        } catch (err) {
            error = err;
        } finally {
            server.close();
        }
        expect(error).to.be.instanceOf(Error);
        expect(String(error)).to.match(/abort|timeout/i);
    });

    it('distinguishes byte sequences that UTF-8 decoding would collapse', () => {
        const a = join(root, 'bytes-a');
        const b = join(root, 'bytes-b');
        mkdirSync(a);
        mkdirSync(b);
        writeFileSync(join(a, 'x.bin'), Buffer.from([0x66, 0xc0, 0xaf, 0x67]));
        writeFileSync(join(b, 'x.bin'), Buffer.from([0x66, 0x80, 0x80, 0x67]));
        expect(hashPackageTree(a)).not.to.equal(hashPackageTree(b));
    });

    it('normalizes Windows path separators before hashing', () => {
        expect(normalizeRelativePath('bin\\main.js')).to.equal('bin/main.js');
    });

    it('pins all four release artifact hashes', () => {
        expect(Object.keys(INTEGRITY.scryptc.artifacts).sort()).to.deep.equal([
            'Linux-aarch64',
            'Linux-x86_64',
            'Windows-AMD64.exe',
            'macOS-x86_64',
        ]);
        for (const hash of Object.values(INTEGRITY.scryptc.artifacts)) {
            expect(hash).to.match(/^[0-9a-f]{64}$/);
        }
    });
});
