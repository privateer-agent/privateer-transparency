// The ONLY sanctioned door to secure key-value storage. Import this, never
// `react-native-encrypted-storage` directly: metro.config.js resolves that
// package to a Proxy no-op on web (WEB_NATIVE_STUBS), so a direct importer
// reads back null and writes into the void — silently, with no error to catch.
// secureKv.web.ts backs the same three-method API with IndexedDB + AES-GCM.
import EncryptedStorage from 'react-native-encrypted-storage';

// An absent key is `null` on Android but `undefined` on iOS: the iOS module
// resolves nil, and the bridge turns a nil resolve into no argument at all.
// Every caller tests `=== null`, so on iOS an unset value read as a set one —
// PII redaction (default ON when unset) read as OFF on every fresh install, and
// hasItem said the local content key existed before it was ever minted. Absent
// is normalised to null HERE, once, so no caller has to know.
const readKv = async (key: string): Promise<string | null> => (await EncryptedStorage.getItem(key)) ?? null;

export const secureKv = {
  getItem: readKv,
  // Presence, independent of whether the value can be read right now. Native
  // getItem already throws on a store failure rather than answering null, so
  // null here really means absent; the web shim is where the two differ.
  hasItem: async (key: string): Promise<boolean> => (await readKv(key)) !== null,
  setItem: (key: string, value: string): Promise<void> => EncryptedStorage.setItem(key, value),
  // EncryptedStorage.removeItem rejects when the key was never set (Keychain/
  // Keystore surface "not found" as an error instead of a no-op). Callers here
  // always mean "ensure this is gone", so swallow that case to keep the
  // contract idempotent, matching the web IndexedDB shim.
  removeItem: (key: string): Promise<void> =>
    EncryptedStorage.removeItem(key).catch(() => undefined),
};
