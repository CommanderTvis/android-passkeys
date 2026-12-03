import type { Kind } from "./cose.ts";
import type { SecurityLevel } from "./verify.ts";

/** A registration as this page keeps it in IndexedDB. Byte fields are base64url. */
export interface StoredCredential {
  id: string;
  account: string;
  kind: Kind;
  alg: number;
  algName: string;
  securityLevel: SecurityLevel;
  publicKeyCose: string;
  signCount: number;
  createdAt: number;
  lastUsedAt?: number;
}

/** One account, with one WebAuthn user handle per kind so the two kinds never replace each other. */
export interface Account {
  name: string;
  userHandles: Record<Kind, string>;
}

const DB = "local-passkeys-web-verifier";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      db.createObjectStore("accounts", { keyPath: "name" });
      db.createObjectStore("credentials", { keyPath: "id" }).createIndex("account", "account");
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx<T>(store: string, mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const r = f(db.transaction(store, mode).objectStore(store));
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

export const store = {
  getAccount: (name: string) => tx<Account | undefined>("accounts", "readonly", (s) => s.get(name) as IDBRequest<Account | undefined>),
  putAccount: (a: Account) => tx("accounts", "readwrite", (s) => s.put(a)),
  credentials: (account: string) => tx<StoredCredential[]>("credentials", "readonly", (s) => s.index("account").getAll(account) as IDBRequest<StoredCredential[]>),
  putCredential: (c: StoredCredential) => tx("credentials", "readwrite", (s) => s.put(c)),
  deleteCredential: (id: string) => tx("credentials", "readwrite", (s) => s.delete(id)),
};
