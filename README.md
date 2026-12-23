# Privateer — Verify Us, Don't Trust Us

**Privateer** ([privateer.pro](https://privateer.pro)) is an AI chat and agent
app that encrypts what you store with it on your own device. This repository is the **transparency mirror** of Privateer's *privacy trust
boundary* — the exact code that defines our privacy guarantee — published so anyone can
audit the claim instead of taking our word for it.

> "Private AI" is a crowded category. The honest way to stand out isn't a louder promise —
> it's letting people **read the code that makes the promise**.

## The claim you can verify here

1. **Your content is encrypted on your device before it ever leaves it.** Every account
   has one 32-byte AES-256 master key, generated client-side, wrapped by a key derived
   locally from your password (Argon2id) or your Solana wallet signature (HKDF). The
   server only ever receives the *wrapped* blob — never the key, never the password.
2. **The server stores your content only as ciphertext.** Someone who copied our database
   and file storage could not read your messages, titles or memories. The content
   models and routes here show every persisted field is an `encrypted*` field.
   (Pictures generated in chat by app builds from before December 2026 were stored
   readable, and those files still are.)
3. **AI inference is routed to Zero-Data-Retention providers.** An ordinary
   prompt **passes through our server readable** on its way to the provider, and the reply
   comes back the same way. We don't write either to our database in plaintext, but
   whoever controls that server while a reply is being written could read it. See the
   next section. The inference layer here shows how requests are pinned to ZDR
   providers and how confidential-compute (TEE) models are attested. **Three surfaces sit
   outside that default and are listed below** — read them before you trust the headline.

There is **no password recovery**. Forgetting your password/wallet means the data is
permanently unreadable — including to us. That is the cost of real E2EE, and it's by
design.

### What our server can read

This page used to say our server could not read your messages "even under full
compromise", and that it "never decrypts content at all". That is true of what we store.
It is not true of a conversation while it is happening, and we have corrected it.

| | Can our server read it? |
|---|---|
| Saved chats, titles, memories, files | No, except the older generated pictures noted above |
| An ordinary chat, while the reply is being written | **Yes, in passing.** Not stored |
| A **sealed** chat (web app, signed in, on confidential models that support it) | No. It is encrypted on your device to an enclave your device has checked. We see the model, sizes, timing and usage |
| The same models in the phone and desktop apps' chats | **Yes, in passing.** Sealing isn't switched on there yet |
| The terminal agent, with your own provider key | No, it doesn't pass through us |
| Driving an agent from the app | **Yes, in passing.** The relay carries its activity readable and doesn't store it. Your prompts are signed by your account, so the relay can't make up its own |

Two limits of this repository belong here too. It does not yet include the relay or the
sealed-mode code, and nothing here proves that the server we run was built from these
files. You are checking the design and the code we publish, not the running machine.

### The carve-outs, stated plainly

A privacy claim is only worth what its exceptions are worth, so the exceptions are
mirrored here too — the code, not just the prose. All three are specified in
[`docs/E2EE_ARCHITECTURE.md`](docs/E2EE_ARCHITECTURE.md).

- **"Finish replies in the cloud" — opt-in, off by default.** If you turn it on and the
  app is killed mid-reply, the server holds that finished reply so you don't lose it.
  That hold is **plaintext at rest on our servers**, in Redis only (never Mongo/S3),
  under a short TTL, deleted the moment your app picks it up. Off = nothing
  is held. Read [`server/services/pendingReplyStore.js`](server/services/pendingReplyStore.js)
  and [`client/services/pendingReplyService.ts`](client/services/pendingReplyService.ts)
  and hold us to the bounds in them.
- **Harbor hosted agents — not running yet.** When it ships, opt-in, a Harbor agent will
  run on **our** infrastructure, so its plaintext is processed there by design. What we will claim is narrower than "we can't
  process it": it runs inside an AMD SEV-SNP confidential VM whose launch measurement and
  identity key your app attests, so we can't read *into* the enclave. That claim is worth
  exactly as much as the verifier, which is why the verifier is here —
  [`client/services/harborChainVerify.ts`](client/services/harborChainVerify.ts) checks
  AMD's certificate chain **on your device** against a root pinned in the app binary,
  rather than trusting a `chainVerified` boolean our server sends.
- **Music generation — not opt-in, and the one promise we cannot keep.** No music model
  on any provider we can reach offers Zero Data Retention, and no confidential-compute
  alternative exists. Gating it would just mean an empty picker, so instead the request
  is sent **unattributed** (no account, no chat, no history) and the app says so at the
  point of generation. Treat a music prompt as public. See `generateMusic` in
  [`server/services/audioService.js`](server/services/audioService.js).

### How this compares with enclave-only designs

Some excellent privacy-AI products (Maple/OpenSecret, Confer) decrypt your data
server-side *inside an attested secure enclave*, and open-source the enclave code so you
can verify it. For **stored** content Privateer needs no such enclave: the key never leaves
your device, so there is nothing on the server to decrypt. For **live** conversations those
designs are stronger than our ordinary chat path, which passes through our server
readable. Sealed chats close that gap where they are available.

Harbor, when it ships, will process an agent's plaintext on our infrastructure and rely on
exactly the enclave-attestation argument above — which is why Harbor's verifier is mirrored here and
why it re-checks AMD's chain on your device instead of taking our word for it.

## What's in this repo

| Area | Files | What it proves |
|---|---|---|
| **Client crypto core** | [`client/services/cryptoService.ts`](client/services/cryptoService.ts) | KDF/KEK derivation, master-key wrap/unwrap, `encryptText`/`encryptBinary` — the heart of the claim |
| **Wallet auth + KEK** | [`walletAuthShared.ts`](client/services/walletAuthShared.ts), [`walletAuthService.web.ts`](client/services/walletAuthService.web.ts), [`walletAuthService.android.ts`](client/services/walletAuthService.android.ts), [`internal/argon2.ts`](client/services/internal/argon2.ts), [`internal/secureKv.ts`](client/services/internal/secureKv.ts) | wallet-signature → key derivation; on-device secure storage |
| **Auth/vault flow** | [`client/services/authService.ts`](client/services/authService.ts) | register/login/password-change never send the key or password-derived KEK |
| **Sharing** | [`client/services/shareService.ts`](client/services/shareService.ts) | E2EE-preserving public shares via a URL-fragment key |
| **Confidential models** | [`client/components/AttestationSheet.tsx`](client/components/AttestationSheet.tsx) | how TEE attestation is surfaced to users |
| **Server vault + auth** | [`server/models/userModel.js`](server/models/userModel.js), [`server/routes/auth.js`](server/routes/auth.js), [`server/middleware/auth.js`](server/middleware/auth.js) | server stores only the *wrapped* master key |
| **Ciphertext-only storage** | content models + [`server/routes/`](server/routes/) (chat, graph, projects, images, share, cargo) | every persisted content field is `encrypted*` |
| **ZDR inference routing** | [`server/services/inferenceService.js`](server/services/inferenceService.js), [`server/services/nearAiService.js`](server/services/nearAiService.js) | two-key ZDR enforcement + NEAR AI TEE attestation |
| **Voice + read-aloud** | [`client/services/voiceChatService.ts`](client/services/voiceChatService.ts), [`streamingSpeech.ts`](client/services/streamingSpeech.ts), [`speechPlaybackService.ts`](client/services/speechPlaybackService.ts), [`server/routes/audio.js`](server/routes/audio.js) | exactly what leaves the device to be transcribed or spoken, and that neither the audio nor the text is persisted server-side |
| **Reply-hold carve-out** | [`server/services/pendingReplyStore.js`](server/services/pendingReplyStore.js), [`client/services/pendingReplyService.ts`](client/services/pendingReplyService.ts) | the opt-in exception, and the bounds that keep it narrow: Redis-only, short TTL, tenant-scoped, deleted on pickup |
| **Harbor attestation** | [`client/services/harborChainVerify.ts`](client/services/harborChainVerify.ts), [`harborAttestation.ts`](client/services/harborAttestation.ts), [`server/services/harborOrchestrator/attest.js`](server/services/harborOrchestrator/attest.js), [`harborHostSevSnp.js`](server/services/harborHostSevSnp.js) | how a hosted agent's SEV-SNP report is bound to its key + measurement, and why the chain is re-verified on your device against a pinned AMD root |
| **Specs** | [`docs/E2EE_ARCHITECTURE.md`](docs/E2EE_ARCHITECTURE.md), [`docs/CONTENT_ENCRYPTION.md`](docs/CONTENT_ENCRYPTION.md) | threat model, KEK derivation, wire format `{"iv":…,"ct":…}` |
| **Supply chain** | [`docs/SUPPLY_CHAIN.md`](docs/SUPPLY_CHAIN.md) | that the code you install is the code we published: npm provenance + trusted publishing, no install scripts, pinned deps, upgrade cooldown — and which of those claims you can verify yourself |

**Recommended reading order:** `docs/E2EE_ARCHITECTURE.md` → `client/services/cryptoService.ts`
→ a server content model (e.g. `server/models/messageModel.js`) → `server/services/inferenceService.js`.

## What's deliberately *not* here (and why that's correct)

This is an **excerpt, not a runnable build.** Keeping the trust boundary *small* is the
whole point — the less code that touches plaintext, the easier the privacy claim is to
verify. The following are part of Privateer's closed codebase because they only ever see
**account IDs and metadata** (this mirrors what Maple/OpenSecret and Proton's Lumo keep closed):

- **Billing / payments** — Stripe, Solana RPC proxy, top-ups, price oracles, markup logic.
- **Subscription / entitlement** — tiers, credit accounting, quota enforcement.
- **Account / infra** — rate limiting, Redis, email, object storage wiring, deploy config.
- **The relay between the app and your agents** is also not here yet. It does carry content
  (see the table above), so it belongs here.
- **All secrets** — never published. `process.env.*` references here are variable *names*
  only (see [`.env.example`](.env.example)); values live in our deployment environment.

Where closed logic was interleaved with in-scope code, it is stubbed inline and marked
`TRANSPARENCY REPO OMISSION`, and each server file carries a header explaining the excerpt.

## Roadmap

- [ ] **Third-party cryptography audit** of the wire format + key handling, published here.
- [ ] **Reproducible client builds** so users can verify the shipped app matches this source.

## Security

Found something? See [`SECURITY.md`](SECURITY.md). License: [MIT](LICENSE).
