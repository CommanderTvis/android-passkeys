import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ab, b64urlEncode, check, fail } from "./bytes.ts";
import { type Cbor, asBytes, asInt, asMap } from "./cbor.ts";
import { children, parse } from "./der.ts";

export type Kind = "CLASSIC" | "POST_QUANTUM";
export const KIND_LABEL: Record<Kind, string> = { CLASSIC: "Classic", POST_QUANTUM: "Post-quantum" };

/** Mirrors webauthn-core's CredentialKind: credential-ID prefix byte and AAGUID per kind. */
export const KINDS: Record<Kind, { prefix: number; aaguid: string }> = {
  CLASSIC: { prefix: 0x01, aaguid: "d5fba311-0327-445f-be72-a1a4c792b2a8" },
  POST_QUANTUM: { prefix: 0x02, aaguid: "e43e7119-8fa9-4a1b-b5ce-f9aa6b67ba11" },
};

export const KTY = { OKP: 1, EC2: 2, RSA: 3, AKP: 7 } as const;

/** The COSE algorithms this system offers (IANA COSE registry, checked 2026-12-03). */
export const ALGS = {
  [-7]: { name: "ES256", kind: "CLASSIC", kty: KTY.EC2 },
  [-9]: { name: "ESP256", kind: "CLASSIC", kty: KTY.EC2 },
  [-37]: { name: "PS256", kind: "CLASSIC", kty: KTY.RSA },
  [-257]: { name: "RS256", kind: "CLASSIC", kty: KTY.RSA },
  [-49]: { name: "ML-DSA-65", kind: "POST_QUANTUM", kty: KTY.AKP },
  [-50]: { name: "ML-DSA-87", kind: "POST_QUANTUM", kty: KTY.AKP },
} as const satisfies Record<number, { name: string; kind: Kind; kty: number }>;
export type AlgId = keyof typeof ALGS;
export const ALG_IDS = Object.keys(ALGS).map(Number) as AlgId[];

export function algInfo(id: number) {
  return (ALGS as Record<number, { name: string; kind: Kind; kty: number } | undefined>)[id];
}

export interface CoseKey {
  alg: number;
  algName: string;
  kind: Kind;
  /** The raw key material used to compare with the attestation leaf: EC point, RSA n, or ML-DSA public key. */
  raw: Uint8Array;
  verify(data: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

/** Converts a DER ECDSA signature to the raw r||s form WebCrypto expects. */
export function ecdsaDerToRaw(sig: Uint8Array, size: number): Uint8Array {
  const parts = children(parse(sig));
  check(parts.length === 2, () => "malformed ECDSA signature");
  const out = new Uint8Array(size * 2);
  parts.forEach((p, i) => {
    let v = p.content;
    while (v.length > size && v[0] === 0) v = v.subarray(1);
    check(v.length <= size, () => "ECDSA integer too long");
    out.set(v, i * size + (size - v.length));
  });
  return out;
}

export function decodeCoseKey(v: Cbor): CoseKey {
  const m = asMap(v, "COSE key");
  const kty = asInt(m.get(1), "COSE kty");
  const alg = asInt(m.get(3), "COSE alg");
  const info = algInfo(alg) ?? fail("unsupported COSE alg " + alg);
  check(info.kty === kty, () => "COSE kty " + kty + " does not match alg " + info.name);
  const base = { alg, algName: info.name, kind: info.kind };
  if (kty === KTY.EC2) {
    check(asInt(m.get(-1), "COSE crv") === 1, () => "only P-256 (crv 1) is supported");
    const x = asBytes(m.get(-2), "COSE x");
    const y = asBytes(m.get(-3), "COSE y");
    check(x.length === 32 && y.length === 32, () => "P-256 coordinates must be 32 bytes");
    const point = new Uint8Array(65);
    point[0] = 4; point.set(x, 1); point.set(y, 33);
    return {
      ...base, raw: point,
      async verify(data, sig) {
        const k = await crypto.subtle.importKey("raw", ab(point), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        let rawSig: Uint8Array;
        try { rawSig = ecdsaDerToRaw(sig, 32); } catch { return false; }
        return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, ab(rawSig), ab(data));
      },
    };
  }
  if (kty === KTY.RSA) {
    const n = asBytes(m.get(-1), "COSE n");
    const e = asBytes(m.get(-2), "COSE e");
    check(n.length >= 256, () => "RSA modulus shorter than 2048 bits");
    const pss = alg === -37;
    return {
      ...base, raw: n,
      async verify(data, sig) {
        const algo = pss ? { name: "RSA-PSS", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
        const k = await crypto.subtle.importKey("jwk", { kty: "RSA", n: b64urlEncode(n), e: b64urlEncode(e), ext: true }, algo, false, ["verify"]);
        return crypto.subtle.verify(pss ? { name: "RSA-PSS", saltLength: 32 } : { name: "RSASSA-PKCS1-v1_5" }, k, ab(sig), ab(data));
      },
    };
  }
  if (kty === KTY.AKP) {
    const pub = asBytes(m.get(-1), "COSE pub");
    const dsa = alg === -49 ? ml_dsa65 : ml_dsa87;
    const size = alg === -49 ? 1952 : 2592;
    check(pub.length === size, () => info.name + " public key must be " + size + " bytes, got " + pub.length);
    return {
      ...base, raw: pub,
      async verify(data, sig) {
        try { return dsa.verify(sig, data, pub); } catch { return false; }
      },
    };
  }
  return fail("unsupported COSE kty " + kty);
}
