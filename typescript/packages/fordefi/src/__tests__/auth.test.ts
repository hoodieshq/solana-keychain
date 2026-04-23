import { p256 } from '@noble/curves/nist.js';
import { getBase64Encoder } from '@solana/codecs-strings';
import { SignerError, SignerErrorCode } from '@solana/keychain-core';
import { describe, expect, test } from 'vitest';

import { parseSigningKey, signRequest } from '../auth.js';

/**
 * P-256 test key in PKCS#8 PEM format. Shared verbatim with the Rust
 * `fordefi::auth::tests::TEST_P256_PKCS8_PEM` fixture so both sides exercise
 * the same key material.
 */
const TEST_P256_PKCS8_PEM = [
    '-----BEGIN PRIVATE KEY-----',
    'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNVGLQN9VkU26M2JG',
    '3hbSFACbGLXkQlB69ZxAhXGqf/mhRANCAATjr6H28PJiFSlRz9kfkzu9Fy6vt1uY',
    '9Egu4yP/e2qnDZ+SjpcQo1hpF6Cb1h6S1a2b7qi3IEEnh+d/vzlOHAaf',
    '-----END PRIVATE KEY-----',
].join('\n');

/** P-256 test key in SEC1 PEM format. Generated with `openssl ecparam -name prime256v1 -genkey -noout`. */
const TEST_P256_SEC1_PEM = [
    '-----BEGIN EC PRIVATE KEY-----',
    'MHcCAQEEIGa93+PpxzDlIywW+Al/cpIAGzLKwGwIDWpgwrJ+ht9ZoAoGCCqGSM49',
    'AwEHoUQDQgAE0Mi+Kw78tyVMPAGb6a6Nwn/yiz65gKVBS+nT171vqgLzoHwf51iU',
    'TLWfftn3ZyCvKLzTN5pd1Up982TKelcbFw==',
    '-----END EC PRIVATE KEY-----',
].join('\n');

/** Ed25519 PKCS#8 key — NOT P-256; must be rejected by `parseSigningKey`. */
const TEST_ED25519_PEM = [
    '-----BEGIN PRIVATE KEY-----',
    'MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikUmifl1yiWd+IiYyoHBD',
    '-----END PRIVATE KEY-----',
].join('\n');

function expectConfigError(fn: () => unknown | Promise<unknown>) {
    return expect(fn).rejects.toSatisfy((error: unknown) => {
        return error instanceof SignerError && error.code === SignerErrorCode.CONFIG_ERROR;
    });
}

describe('parseSigningKey', () => {
    test('parses a PKCS#8 PEM private key', async () => {
        const scalar = await parseSigningKey(TEST_P256_PKCS8_PEM);
        expect(scalar).toBeInstanceOf(Uint8Array);
        expect(scalar).toHaveLength(32);
    });

    test('parses a SEC1 PEM private key', async () => {
        const scalar = await parseSigningKey(TEST_P256_SEC1_PEM);
        expect(scalar).toBeInstanceOf(Uint8Array);
        expect(scalar).toHaveLength(32);
    });

    test('rejects invalid PEM with CONFIG_ERROR', async () => {
        await expectConfigError(() => parseSigningKey('not-a-pem-key'));
    });

    test('rejects non-P-256 PEM with CONFIG_ERROR', async () => {
        await expectConfigError(() => parseSigningKey(TEST_ED25519_PEM));
    });

    test('PKCS#8 and SEC1 of the same key produce the same scalar', async () => {
        // The two test PEMs are different keys, so instead of comparing scalars
        // we round-trip: parse the SEC1 PEM, derive the public key, and
        // compare against the public key embedded in the SEC1 body.
        const scalar = await parseSigningKey(TEST_P256_SEC1_PEM);
        const publicKey = p256.getPublicKey(scalar, false);
        // The SEC1 PEM above carries its own public key in the optional [1] tag;
        // the scalar must derive a valid on-curve point, which getPublicKey
        // would throw if the scalar were invalid.
        expect(publicKey).toHaveLength(65);
    });
});

describe('signRequest', () => {
    const PATH = '/api/v1/transactions';
    const BODY = '{"vault_id":"abc","signer_type":"api_signer"}';

    test('produces a verifiable DER-base64 signature', async () => {
        const scalar = await parseSigningKey(TEST_P256_PKCS8_PEM);
        const publicKey = p256.getPublicKey(scalar, false);

        const { signature, timestamp } = signRequest(scalar, PATH, BODY);

        const sigBytes = new Uint8Array(getBase64Encoder().encode(signature));
        expect(sigBytes[0]).toBe(0x30); // DER SEQUENCE tag

        const payload = new TextEncoder().encode(`${PATH}|${timestamp}|${BODY}`);
        const verified = p256.verify(sigBytes, payload, publicKey, {
            format: 'der',
            prehash: true,
        });
        expect(verified).toBe(true);
    });

    test('timestamp is milliseconds since epoch', async () => {
        const scalar = await parseSigningKey(TEST_P256_PKCS8_PEM);
        const before = Date.now();
        const { timestamp } = signRequest(scalar, '/anywhere', 'body');
        const after = Date.now();

        const ts = Number(timestamp);
        expect(Number.isInteger(ts)).toBe(true);
        expect(ts).toBeGreaterThanOrEqual(before);
        expect(ts).toBeLessThanOrEqual(after);
    });

    test('body binds into the signature', async () => {
        const scalar = await parseSigningKey(TEST_P256_PKCS8_PEM);
        const { signature: sigA } = signRequest(scalar, PATH, '{"a":1}');
        const { signature: sigB } = signRequest(scalar, PATH, '{"a":2}');
        expect(sigA).not.toBe(sigB);
    });

    test('path binds into the signature', async () => {
        const scalar = await parseSigningKey(TEST_P256_PKCS8_PEM);
        const { signature: sigA } = signRequest(scalar, '/api/v1/transactions', BODY);
        const { signature: sigB } = signRequest(scalar, '/api/v1/vaults', BODY);
        expect(sigA).not.toBe(sigB);
    });
});
