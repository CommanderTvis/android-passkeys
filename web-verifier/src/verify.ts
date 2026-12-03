import { b64urlDecode, check, concat, equal, fail, sha256 } from "./bytes.ts";
import { type CborMap, asBytes, asInt, asMap, asText, decode, decodePrefix } from "./cbor.ts";
import { type CoseKey, type Kind, KIND_LABEL, KINDS, decodeCoseKey } from "./cose.ts";
import { children, highTag, intValue, parse } from "./der.ts";
import { type Certificate, OID, parseCertificate, verifyChain } from "./x509.ts";

export const FLAGS = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40, ED: 0x80 } as const;
export type SecurityLevel = "SOFTWARE" | "TRUSTED_ENVIRONMENT" | "STRONGBOX";
const LEVELS: SecurityLevel[] = ["SOFTWARE", "TRUSTED_ENVIRONMENT", "STRONGBOX"];
export const LEVEL_LABEL: Record<SecurityLevel, string> = { SOFTWARE: "Software", TRUSTED_ENVIRONMENT: "TEE", STRONGBOX: "StrongBox" };

export interface Policy {
  rpId: string;
  origins: string[];
  roots: Certificate[];
  acceptedLevels?: SecurityLevel[];
}

export interface RegisteredCredential {
  credentialId: Uint8Array;
  publicKeyCose: Uint8Array;
  alg: number;
  kind: Kind;
  securityLevel: SecurityLevel;
  signCount: number;
}

interface AuthData {
  raw: Uint8Array;
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  attested?: { aaguid: string; credentialId: Uint8Array; key: CoseKey; keyBytes: Uint8Array };
}

function uuid(b: Uint8Array): string {
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20);
}

export function parseAuthData(raw: Uint8Array): AuthData {
  check(raw.length >= 37, () => "authenticator data shorter than 37 bytes");
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const flags = raw[32]!;
  const out: AuthData = { raw, rpIdHash: raw.subarray(0, 32), flags, signCount: dv.getUint32(33) };
  let p = 37;
  if (flags & FLAGS.AT) {
    check(raw.length >= p + 18, () => "attested credential data truncated");
    const aaguid = uuid(raw.subarray(p, p + 16));
    const idLen = dv.getUint16(p + 16);
    p += 18;
    check(idLen >= 1 && idLen <= 1023 && raw.length >= p + idLen, () => "invalid credential ID length");
    const credentialId = raw.slice(p, p + idLen);
    p += idLen;
    const [keyCbor, used] = decodePrefix(raw, p);
    const keyBytes = raw.slice(p, p + used);
    p += used;
    out.attested = { aaguid, credentialId, key: decodeCoseKey(keyCbor), keyBytes };
  }
  if (flags & FLAGS.ED) p += decodePrefix(raw, p)[1];
  check(p === raw.length, () => "trailing bytes in authenticator data");
  return out;
}

interface KeyDescription {
  attestationLevel: SecurityLevel;
  keyMintLevel: SecurityLevel;
  challenge: Uint8Array;
  purposes: number[];
  origin: number | undefined;
  allApplications: boolean;
}

function level(v: number): SecurityLevel {
  return LEVELS[v] ?? fail("unknown security level " + v);
}

export function parseKeyDescription(cert: Certificate): KeyDescription {
  const ext = cert.extensions.get(OID.keyDescription) ?? fail("attestation certificate has no KeyDescription");
  const seq = children(parse(ext));
  check(seq.length >= 8, () => "KeyDescription has too few fields");
  const hw = children(seq[7]!);
  const sw = children(seq[6]!);
  const field = (list: typeof hw, tag: number) => list.find((d) => d.tag === tag);
  const purposeSet = field(hw, 0xa1);
  const originField = field(hw, highTag(702));
  return {
    attestationLevel: level(intValue(seq[1]!)),
    keyMintLevel: level(intValue(seq[3]!)),
    challenge: seq[4]!.content,
    purposes: purposeSet ? children(children(purposeSet)[0]!).map(intValue) : [],
    origin: originField ? intValue(children(originField)[0]!) : undefined,
    allApplications: field(hw, highTag(600)) !== undefined || field(sw, highTag(600)) !== undefined,
  };
}

async function checkClientData(bytes: Uint8Array, type: string, challenge: Uint8Array, policy: Policy): Promise<Uint8Array> {
  let cd: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  try { cd = JSON.parse(new TextDecoder().decode(bytes)); } catch { return fail("malformed clientDataJSON"); }
  check(cd.type === type, () => "clientData type is " + String(cd.type) + ", expected " + type);
  check(typeof cd.challenge === "string" && equal(b64urlDecode(cd.challenge), challenge), () => "challenge mismatch");
  check(typeof cd.origin === "string" && policy.origins.includes(cd.origin), () => "origin " + String(cd.origin) + " is not allowed");
  check(cd.crossOrigin !== true, () => "cross-origin ceremonies are not accepted");
  return sha256(bytes);
}

async function checkAuthData(ad: AuthData, policy: Policy) {
  check(equal(ad.rpIdHash, await sha256(new TextEncoder().encode(policy.rpId))), () => "rpIdHash is not SHA-256 of " + policy.rpId);
  check((ad.flags & FLAGS.UP) !== 0, () => "user presence flag not set");
  check((ad.flags & FLAGS.UV) !== 0, () => "user verification flag not set");
  check((ad.flags & FLAGS.BE) === 0, () => "credential is backup-eligible (BE=1); only device-bound credentials are accepted");
  check((ad.flags & FLAGS.BS) === 0, () => "credential is backed up (BS=1)");
}

interface RegistrationJson { id: string; rawId: string; type: string; response: { clientDataJSON: string; attestationObject: string } }
interface AuthenticationJson { id: string; rawId: string; type: string; response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string | null } }

export async function verifyRegistration(
  policy: Policy, responseJson: string, challenge: Uint8Array, requestedAlgs: number[], expectedKind?: Kind,
): Promise<RegisteredCredential> {
  let resp: RegistrationJson;
  try { resp = JSON.parse(responseJson); } catch { return fail("malformed registration response"); }
  check(resp.type === "public-key", () => "credential type is not public-key");
  const cdh = await checkClientData(b64urlDecode(resp.response.clientDataJSON), "webauthn.create", challenge, policy);

  const att: CborMap = asMap(decode(b64urlDecode(resp.response.attestationObject)), "attestation object");
  const fmt = asText(att.get("fmt"), "fmt");
  check(fmt === "android-key", () => "attestation format " + fmt + " is not accepted; only android-key");
  const st = asMap(att.get("attStmt"), "attStmt");
  const x5cRaw = st.get("x5c");
  check(Array.isArray(x5cRaw) && x5cRaw.length > 0, () => "x5c missing");
  const certs = x5cRaw.map((c) => parseCertificate(asBytes(c, "x5c entry")));
  const ad = parseAuthData(asBytes(att.get("authData"), "authData"));
  await checkAuthData(ad, policy);
  const cred = ad.attested ?? fail("registration without attested credential data");
  check(equal(b64urlDecode(resp.rawId), cred.credentialId), () => "rawId does not match the credential ID in authData");
  check(equal(b64urlDecode(resp.id), cred.credentialId), () => "id does not match the credential ID in authData");

  const key = cred.key;
  check(requestedAlgs.includes(key.alg), () => key.algName + " was not among the requested algorithms");
  const kind = key.kind;
  const prefixKind = (Object.keys(KINDS) as Kind[]).find((k) => KINDS[k].prefix === cred.credentialId[0]);
  check(prefixKind === kind, () => "credential ID prefix disagrees with the COSE key (" + KIND_LABEL[kind] + ")");
  const aaguidKind = (Object.keys(KINDS) as Kind[]).find((k) => KINDS[k].aaguid === cred.aaguid);
  check(aaguidKind === kind, () => "AAGUID disagrees with the COSE key (" + KIND_LABEL[kind] + ")");
  if (expectedKind) check(kind === expectedKind, () => "expected a " + KIND_LABEL[expectedKind] + " credential, got " + KIND_LABEL[kind]);

  check(asInt(st.get("alg"), "attStmt alg") === key.alg, () => "attStmt alg differs from the credential's " + key.algName);
  const leaf = certs[0]!;
  const leafRaw = leaf.spki.bits;
  const leafMatches = key.raw.length === 65 || key.kind === "POST_QUANTUM" ? equal(leafRaw, key.raw) : rsaModulusEquals(leafRaw, key.raw);
  check(leafMatches, () => "attestation certificate key differs from the credential public key");
  check(await key.verify(concat(ad.raw, cdh), asBytes(st.get("sig"), "attStmt sig")), () => "attestation signature does not verify");

  const desc = parseKeyDescription(leaf);
  check(equal(desc.challenge, cdh), () => "attestationChallenge is not the clientDataHash");
  check(!desc.allApplications, () => "key is usable by all applications");
  check(desc.origin === 0, () => "key was not generated in Keystore (origin " + desc.origin + ")");
  check(desc.purposes.includes(2), () => "key is not a hardware-enforced signing key");
  check(desc.keyMintLevel === desc.attestationLevel, () => "attestation and KeyMint security levels differ");
  const accepted = policy.acceptedLevels ?? ["TRUSTED_ENVIRONMENT", "STRONGBOX"];
  check(accepted.includes(desc.keyMintLevel), () => "key lives in " + LEVEL_LABEL[desc.keyMintLevel] + ", which this verifier does not accept");
  await verifyChain(certs, policy.roots);

  return { credentialId: cred.credentialId, publicKeyCose: cred.keyBytes, alg: key.alg, kind, securityLevel: desc.keyMintLevel, signCount: ad.signCount };
}

/** The leaf SPKI of an RSA key holds SEQUENCE { n, e }; compare n without its sign byte. */
function rsaModulusEquals(spkiBits: Uint8Array, n: Uint8Array): boolean {
  try {
    const [modulus] = children(parse(spkiBits));
    let m = modulus!.content;
    while (m.length > n.length && m[0] === 0) m = m.subarray(1);
    return equal(m, n);
  } catch { return false; }
}

export async function verifyAssertion(
  policy: Policy, responseJson: string, challenge: Uint8Array, stored: RegisteredCredential, requiredKind?: Kind,
): Promise<{ newSignCount: number; kind: Kind; userHandle: Uint8Array | undefined }> {
  let resp: AuthenticationJson;
  try { resp = JSON.parse(responseJson); } catch { return fail("malformed authentication response"); }
  check(resp.type === "public-key", () => "credential type is not public-key");
  check(equal(b64urlDecode(resp.rawId), stored.credentialId), () => "assertion is for a different credential");
  if (requiredKind) check(stored.kind === requiredKind, () => "this step requires a " + KIND_LABEL[requiredKind] + " credential, got " + KIND_LABEL[stored.kind]);
  const cdh = await checkClientData(b64urlDecode(resp.response.clientDataJSON), "webauthn.get", challenge, policy);
  const ad = parseAuthData(b64urlDecode(resp.response.authenticatorData));
  await checkAuthData(ad, policy);
  check(ad.attested === undefined, () => "assertion carries attested credential data");
  const key = decodeCoseKey(decode(stored.publicKeyCose));
  check(await key.verify(concat(ad.raw, cdh), b64urlDecode(resp.response.signature)), () => "assertion signature does not verify");
  if (ad.signCount !== 0 || stored.signCount !== 0) {
    check(ad.signCount > stored.signCount, () => "sign count did not increase (" + ad.signCount + " after " + stored.signCount + "): possible cloned key");
  }
  return { newSignCount: ad.signCount, kind: key.kind, userHandle: resp.response.userHandle ? b64urlDecode(resp.response.userHandle) : undefined };
}
