import googleRoots from "../../webauthn-core/src/main/resources/google-attestation-roots.json";
import { b64urlDecode, b64urlEncode } from "./bytes.ts";
import { ORIGIN, RP_ID } from "./config.ts";
import { type Kind, KIND_LABEL, algInfo } from "./cose.ts";
import { type Account, type StoredCredential, store } from "./store.ts";
import { LEVEL_LABEL, type Policy, verifyAssertion, verifyRegistration } from "./verify.ts";
import { parseCertificate, pemToDer } from "./x509.ts";

const CLASSIC_ALGS = [-7, -9, -37, -257];
const PQ_ALGS = [-49, -50];

const policy: Policy = {
  rpId: RP_ID,
  origins: [ORIGIN],
  roots: (googleRoots as string[]).map((p) => parseCertificate(pemToDer(p))),
};

type PKC = typeof PublicKeyCredential & {
  parseCreationOptionsFromJSON(o: unknown): PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON(o: unknown): PublicKeyCredentialRequestOptions;
};
const PKCJson = PublicKeyCredential as PKC;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

function log(message: string, ok = true) {
  const li = document.createElement("li");
  li.textContent = new Date().toLocaleTimeString() + "  " + message;
  li.className = ok ? "ok" : "bad";
  $("log").prepend(li);
}

async function account(): Promise<Account> {
  const name = $<HTMLInputElement>("account").value.trim();
  if (!name) throw new Error("enter an account name first");
  const existing = await store.getAccount(name);
  if (existing) return existing;
  const created: Account = { name, userHandles: { CLASSIC: b64urlEncode(random(16)), POST_QUANTUM: b64urlEncode(random(16)) } };
  await store.putAccount(created);
  return created;
}

/** Registers one credential. [algs] is sent in order; [expectedKind] rejects a response of the other kind. */
async function register(algs: number[], expectedKind?: Kind) {
  const acct = await account();
  const kindForHandle: Kind = expectedKind ?? (algInfo(algs[0]!)?.kind ?? "CLASSIC");
  const existing = await store.credentials(acct.name);
  const challenge = random(32);
  const options = {
    rp: { id: RP_ID, name: "Local passkeys verifier" },
    user: { id: acct.userHandles[kindForHandle], name: acct.name, displayName: acct.name + " (" + KIND_LABEL[kindForHandle] + ")" },
    challenge: b64urlEncode(challenge),
    pubKeyCredParams: algs.map((alg) => ({ type: "public-key", alg })),
    // Only same-kind credentials: listing the other kind would make a compliant provider refuse.
    excludeCredentials: existing.filter((c) => c.kind === kindForHandle).map((c) => ({ type: "public-key", id: c.id })),
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    attestation: "direct",
    timeout: 120000,
  };
  const cred = (await navigator.credentials.create({ publicKey: PKCJson.parseCreationOptionsFromJSON(options) })) as PublicKeyCredential | null;
  if (!cred) throw new Error("no credential returned");
  const json = JSON.stringify(cred.toJSON());
  const r = await verifyRegistration(policy, json, challenge, algs, expectedKind);
  const info = algInfo(r.alg)!;
  await store.putCredential({
    id: b64urlEncode(r.credentialId), account: acct.name, kind: r.kind, alg: r.alg, algName: info.name,
    securityLevel: r.securityLevel, publicKeyCose: b64urlEncode(r.publicKeyCose), signCount: r.signCount, createdAt: Date.now(),
  });
  const fellBack = expectedKind === undefined && algInfo(algs[0]!)?.kind !== r.kind;
  log("registered " + KIND_LABEL[r.kind] + " · " + info.name + " · " + LEVEL_LABEL[r.securityLevel] + (fellBack ? " (post-quantum unavailable on that device)" : ""));
}

async function signIn(requiredKind?: Kind) {
  const acct = await account();
  const creds = (await store.credentials(acct.name)).filter((c) => !requiredKind || c.kind === requiredKind);
  if (creds.length === 0) throw new Error(requiredKind ? "no " + KIND_LABEL[requiredKind] + " credential for this account" : "no credential for this account");
  const challenge = random(32);
  const options = {
    challenge: b64urlEncode(challenge),
    rpId: RP_ID,
    allowCredentials: creds.map((c) => ({ type: "public-key", id: c.id })),
    userVerification: "required",
    timeout: 120000,
  };
  const assertion = (await navigator.credentials.get({ publicKey: PKCJson.parseRequestOptionsFromJSON(options) })) as PublicKeyCredential | null;
  if (!assertion) throw new Error("no assertion returned");
  const stored = creds.find((c) => c.id === assertion.id) ?? (() => { throw new Error("unknown credential " + assertion.id); })();
  const r = await verifyAssertion(policy, JSON.stringify(assertion.toJSON()), challenge, {
    credentialId: b64urlDecode(stored.id), publicKeyCose: b64urlDecode(stored.publicKeyCose), alg: stored.alg,
    kind: stored.kind, securityLevel: stored.securityLevel, signCount: stored.signCount,
  }, requiredKind);
  await store.putCredential({ ...stored, signCount: r.newSignCount, lastUsedAt: Date.now() });
  log((requiredKind ? "post-quantum step-up passed" : "signed in") + " with " + KIND_LABEL[r.kind] + " · " + stored.algName + " · " + LEVEL_LABEL[stored.securityLevel]);
}

async function render() {
  const name = $<HTMLInputElement>("account").value.trim();
  const list = $("credentials");
  list.replaceChildren();
  if (!name) return;
  for (const c of await store.credentials(name)) {
    const li = document.createElement("li");
    li.className = c.kind === "POST_QUANTUM" ? "pq" : "classic";
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = (c.kind === "POST_QUANTUM" ? "🛡 " : "🔑 ") + KIND_LABEL[c.kind] + " · " + c.algName + " · " + LEVEL_LABEL[c.securityLevel];
    const meta = document.createElement("span");
    meta.className = "meta";
    meta.textContent = "id " + c.id.slice(0, 12) + "…  sign count " + c.signCount;
    const del = document.createElement("button");
    del.textContent = "Forget";
    del.onclick = () => run(async () => { await store.deleteCredential(c.id); log("forgot " + c.id.slice(0, 12) + "…"); });
    li.append(badge, meta, del);
    list.append(li);
  }
}

async function run(f: () => Promise<void>) {
  try { await f(); } catch (e) { log(e instanceof Error ? e.message : String(e), false); }
  await render();
}

window.addEventListener("DOMContentLoaded", () => {
  $("rp").textContent = RP_ID;
  $("account").addEventListener("change", () => void render());
  $("reg-classic").onclick = () => run(() => register(CLASSIC_ALGS, "CLASSIC"));
  $("reg-pq").onclick = () => run(() => register(PQ_ALGS, "POST_QUANTUM"));
  $("reg-any").onclick = () => run(() => register([...PQ_ALGS, ...CLASSIC_ALGS]));
  $("sign-in").onclick = () => run(() => signIn());
  $("step-up").onclick = () => run(() => signIn("POST_QUANTUM"));
  void render();
});
