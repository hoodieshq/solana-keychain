/**
 * P-256 request signing for the Fordefi API.
 *
 * Fordefi requires a DER-encoded ECDSA P-256 signature over the payload
 * `"{path}|{timestamp_ms}|{body}"` on all mutating (POST/PUT/DELETE) requests.
 * The signature is conveyed as the `X-Signature` header (standard base64) and
 * the timestamp as `X-Timestamp` (ASCII-decimal milliseconds). GET requests
 * authenticate with the Bearer access token only and do not carry these headers.
 */

import { p256 } from '@noble/curves/nist.js';
import { getBase64Decoder } from '@solana/codecs-strings';
import { base64UrlEncoder, SignerErrorCode, throwSignerError } from '@solana/keychain-core';

const INVALID_PEM_MESSAGE = 'Invalid Fordefi API Signer PEM';
const PEM_REGEX = /-----BEGIN ([A-Z0-9 ]+)-----\r?\n([A-Za-z0-9+/=\s]+?)-----END \1-----/;

/**
 * Parse a Fordefi API Signer private key from PEM.
 *
 * Accepts either PKCS#8 (`-----BEGIN PRIVATE KEY-----`) or SEC1
 * (`-----BEGIN EC PRIVATE KEY-----`) encodings. Returns the raw 32-byte P-256
 * private scalar, suitable for passing to {@link signRequest}.
 *
 * Throws `CONFIG_ERROR` with a generic message on any parse failure. The
 * message intentionally does not identify which format was attempted nor the
 * underlying cause, to avoid leaking format-specific diagnostics that could
 * aid an attacker holding a malformed key file.
 */
export async function parseSigningKey(pem: string): Promise<Uint8Array> {
    const match = PEM_REGEX.exec(pem);
    if (!match) throwInvalidPem();
    const label = match[1]!;
    const body = match[2]!.replace(/\s+/g, '');

    try {
        const der = pemBodyToBytes(body);
        const pkcs8 =
            label === 'PRIVATE KEY' ? der : label === 'EC PRIVATE KEY' ? wrapSec1InPkcs8(der) : throwInvalidPem();

        // importKey validates the PKCS#8 structure and the P-256 algorithm OIDs;
        // anything that isn't a valid P-256 PKCS#8 blob throws.
        const key = await crypto.subtle.importKey(
            'pkcs8',
            pkcs8 as BufferSource,
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['sign'],
        );
        const jwk = await crypto.subtle.exportKey('jwk', key);
        if (!jwk.d) throwInvalidPem();
        const scalar = base64UrlEncoder(jwk.d);
        if (scalar.length !== 32) throwInvalidPem();
        return scalar;
    } catch (error) {
        if (error instanceof Error && error.name === 'SignerError') throw error;
        throwInvalidPem();
    }
}

/**
 * Sign a Fordefi API request payload.
 *
 * Returns the `X-Signature` (standard base64 of the DER-encoded ECDSA P-256
 * signature) and `X-Timestamp` (ASCII-decimal milliseconds) values; both must
 * appear in the headers and the timestamp must match the one embedded in the
 * signed payload, so the helper returns it rather than having the caller
 * recompute `Date.now()` twice.
 */
export function signRequest(
    signingKey: Uint8Array,
    path: string,
    body: string,
): { signature: string; timestamp: string } {
    const timestamp = Date.now().toString();
    const payload = `${path}|${timestamp}|${body}`;
    const derSignature = p256.sign(new TextEncoder().encode(payload), signingKey, {
        format: 'der',
        prehash: true,
    });
    return { signature: getBase64Decoder().decode(derSignature), timestamp };
}

// ---------------------------------------------------------------------------
// Internal helpers

function pemBodyToBytes(body: string): Uint8Array {
    const binary = atob(body);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

/**
 * Fixed P-256 AlgorithmIdentifier bytes: SEQUENCE containing
 * OID 1.2.840.10045.2.1 (ecPublicKey) + OID 1.2.840.10045.3.1.7 (secp256r1).
 */
// prettier-ignore
const P256_ALGORITHM_DER = new Uint8Array([
    0x30, 0x13,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
]);

/**
 * Wrap a SEC1 ECPrivateKey DER blob in a PKCS#8 PrivateKeyInfo envelope so
 * Web Crypto's `importKey('pkcs8', ...)` can parse it. The wrapper is purely
 * structural — `importKey` still validates the inner key is a valid P-256
 * scalar against the algorithm identifier we inject here.
 */
function wrapSec1InPkcs8(sec1: Uint8Array): Uint8Array {
    const octetString = concatBytes(derHeader(0x04, sec1.length), sec1);
    const body = concatBytes(new Uint8Array([0x02, 0x01, 0x00]), P256_ALGORITHM_DER, octetString);
    return concatBytes(derHeader(0x30, body.length), body);
}

function derHeader(tag: number, length: number): Uint8Array {
    if (length < 0x80) return new Uint8Array([tag, length]);
    if (length < 0x100) return new Uint8Array([tag, 0x81, length]);
    if (length < 0x10000) return new Uint8Array([tag, 0x82, length >> 8, length & 0xff]);
    throw new Error('DER length too large for Fordefi key');
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
    const total = chunks.reduce((n, c) => n + c.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.length;
    }
    return out;
}

function throwInvalidPem(): never {
    throwSignerError(SignerErrorCode.CONFIG_ERROR, { message: INVALID_PEM_MESSAGE });
}
