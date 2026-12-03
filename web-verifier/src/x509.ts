import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ab, check, equal, fail } from "./bytes.ts";
import { ecdsaDerToRaw } from "./cose.ts";
import { type Der, children, oidString, parse } from "./der.ts";

export const OID = {
  ecPublicKey: "1.2.840.10045.2.1",
  p256: "1.2.840.10045.3.1.7",
  p384: "1.3.132.0.34",
  rsaEncryption: "1.2.840.113549.1.1.1",
  ecdsaSha256: "1.2.840.10045.4.3.2",
  ecdsaSha384: "1.2.840.10045.4.3.3",
  rsaSha256: "1.2.840.113549.1.1.11",
  rsaSha384: "1.2.840.113549.1.1.12",
  rsaSha512: "1.2.840.113549.1.1.13",
  mlDsa44: "2.16.840.1.101.3.4.3.17",
  mlDsa65: "2.16.840.1.101.3.4.3.18",
  mlDsa87: "2.16.840.1.101.3.4.3.19",
  keyDescription: "1.3.6.1.4.1.11129.2.1.17",
} as const;

export interface Spki {
  tlv: Uint8Array;
  algOid: string;
  paramOid: string | undefined;
  /** BIT STRING contents without the unused-bits byte. */
  bits: Uint8Array;
}

export interface Certificate {
  der: Uint8Array;
  tbs: Uint8Array;
  sigAlg: string;
  signature: Uint8Array;
  spki: Spki;
  extensions: Map<string, Uint8Array>;
}

export function parseSpki(d: Der): Spki {
  const [alg, bits] = children(d);
  check(alg !== undefined && bits !== undefined && bits.tag === 0x03, () => "malformed SubjectPublicKeyInfo");
  const algParts = children(alg);
  const param = algParts[1];
  return {
    tlv: d.tlv,
    algOid: oidString(algParts[0]!),
    paramOid: param && param.tag === 0x06 ? oidString(param) : undefined,
    bits: bits.content.subarray(1),
  };
}

export function parseCertificate(der: Uint8Array): Certificate {
  const [tbs, sigAlg, sig] = children(parse(der));
  check(tbs !== undefined && sigAlg !== undefined && sig !== undefined, () => "malformed certificate");
  const fields = children(tbs);
  // [0] version is present in v3 certificates; the SPKI is the 7th field counting it.
  const offset = fields[0]!.tag === 0xa0 ? 1 : 0;
  const spki = parseSpki(fields[5 + offset]!);
  const extensions = new Map<string, Uint8Array>();
  const extWrapper = fields.find((f) => f.tag === 0xa3);
  if (extWrapper) {
    for (const ext of children(children(extWrapper)[0]!)) {
      const parts = children(ext);
      extensions.set(oidString(parts[0]!), parts[parts.length - 1]!.content);
    }
  }
  return { der, tbs: tbs.tlv, sigAlg: oidString(children(sigAlg)[0]!), signature: sig.content.subarray(1), spki, extensions };
}

async function verifyWith(spki: Spki, sigAlg: string, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (spki.algOid === OID.ecPublicKey) {
    const curve = spki.paramOid === OID.p256 ? "P-256" : spki.paramOid === OID.p384 ? "P-384" : fail("unsupported issuer curve");
    const hash = sigAlg === OID.ecdsaSha256 ? "SHA-256" : sigAlg === OID.ecdsaSha384 ? "SHA-384" : fail("unsupported ECDSA certificate signature " + sigAlg);
    const k = await crypto.subtle.importKey("spki", ab(spki.tlv), { name: "ECDSA", namedCurve: curve }, false, ["verify"]);
    let raw: Uint8Array;
    try { raw = ecdsaDerToRaw(signature, curve === "P-256" ? 32 : 48); } catch { return false; }
    return crypto.subtle.verify({ name: "ECDSA", hash }, k, ab(raw), ab(data));
  }
  if (spki.algOid === OID.rsaEncryption) {
    const hash = sigAlg === OID.rsaSha256 ? "SHA-256" : sigAlg === OID.rsaSha384 ? "SHA-384" : sigAlg === OID.rsaSha512 ? "SHA-512" : fail("unsupported RSA certificate signature " + sigAlg);
    const k = await crypto.subtle.importKey("spki", ab(spki.tlv), { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
    return crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, k, ab(signature), ab(data));
  }
  const dsa = spki.algOid === OID.mlDsa44 ? ml_dsa44 : spki.algOid === OID.mlDsa65 ? ml_dsa65 : spki.algOid === OID.mlDsa87 ? ml_dsa87 : undefined;
  if (dsa) {
    check(sigAlg === spki.algOid, () => "ML-DSA certificate signature algorithm differs from the issuer key");
    try { return dsa.verify(signature, data, spki.bits); } catch { return false; }
  }
  return fail("unsupported issuer key algorithm " + spki.algOid);
}

export function verifyIssuedBy(cert: Certificate, issuer: Spki): Promise<boolean> {
  return verifyWith(issuer, cert.sigAlg, cert.tbs, cert.signature);
}

export function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(body);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/** Checks each certificate against the next and the last against a trusted root. */
export async function verifyChain(chain: Certificate[], roots: Certificate[]): Promise<void> {
  check(chain.length > 0, () => "empty attestation chain");
  for (let i = 0; i < chain.length - 1; i++) {
    check(await verifyIssuedBy(chain[i]!, chain[i + 1]!.spki), () => "attestation certificate " + i + " is not signed by certificate " + (i + 1));
  }
  const top = chain[chain.length - 1]!;
  for (const root of roots) {
    if (equal(root.spki.tlv, top.spki.tlv)) return;
    try { if (await verifyIssuedBy(top, root.spki)) return; } catch { /* try the next root */ }
  }
  fail("attestation chain does not end at a trusted root");
}
