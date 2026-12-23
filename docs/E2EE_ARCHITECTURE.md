# Encryption Architecture — Privateer

> Version: 3.0 | Date: 2026-05-06

---

## Threat model

Privateer encrypts what it stores: the server keeps ciphertext only, and the encryption
key never leaves the user's device, so a copy of the database and file storage yields no
readable user content. (Exceptions: pictures generated in chat by builds from before
2026-12-09, stored readable; **"Finish replies in the cloud"** and **"Keep finished videos
briefly in the cloud"**, opt-in, below; and **Harbor** hosted agents, designed below but
not running yet.)

**A live conversation is different.** On the ordinary path the prompt and the reply pass
through our server readable while the model is answering. They aren't stored, but whoever
controls the running server at that moment could read them. Only a **sealed** turn, which
the device encrypts to an enclave it has checked, is closed to us.

What this protects against:
- A stolen copy of what we store (DB dump, S3 access), including by our own staff.
- Network observers (TLS, plus client-side encryption for stored content).

What it does **not** protect against on the ordinary path:
- Someone running code on our server, or an operator who changed it, reading
  conversations as they happen.

What it does **not** protect against on any path:
- Compromise of the user's device or wallet.
- Exposure during AI inference. The plaintext message and response transit
  the inference provider (OpenRouter) for model execution. We use Zero Data
  Retention providers where available — **with one surface where none is
  available at all: music generation. See the carve-out below.**
- Loss of the user's password or wallet — there is no recovery path.
- **Harbor hosted agents (opt-in, Navigator+) — see the carve-out below.** When a
  user opts a coding agent into Harbor, its plaintext is processed inside an
  attested enclave on our infrastructure, not on the user's device.
- **"Finish replies in the cloud" (opt-in, off by default) — see the carve-out
  below.** When a user enables it, a chat reply the client didn't finish receiving
  (app killed mid-stream) is held briefly in plaintext in our Redis so it can be
  recovered on reopen. This one ships **today**, unlike Harbor.
- **"Keep finished videos briefly in the cloud" (opt-in, off by default) — see the
  carve-out below.** Same posture, for a generated video whose delivery response
  the client never received: held briefly in plaintext in our Redis so a device can
  still collect and encrypt it, instead of the user paying for bytes that vanished.

### Harbor (hosted agents) — a gated carve-out, opt-in, LIVE

The guarantees above describe the shipped app and the **on-device** CLI/desktop,
where user content is only ever ciphertext on our servers. **Harbor** (hosted
agents, Navigator+ — `docs/HARBOR_HOSTED_RUNTIME.md`) is an opt-in
where the same `privateer-agent` runs on **Privateer infrastructure** instead of
the user's own machine. There, and only there:

- Plaintext is processed **inside a hardware TEE** (an AMD SEV-SNP confidential VM)
  whose code measurement + identity key the app **attests** before driving it
  (client verifier: `client/services/harborAttestation.ts`, fail-closed). The cloud
  operator (us) **cannot read into the attested enclave** — but, unlike everywhere
  else in the app, content *is processed* in our cloud, **by design**.
- Between-tenant isolation on a shared host is **software-enforced** (Linux
  namespaces / rootless containers), **not** per-user hardware. The enclave
  protects users from *us*; a container escape would be cross-tenant exposure.
  This stays on the risk register.
- Frame honestly (matches the honesty stance in `CLAUDE.md §5`): claim only
  "we can't read *into* the attested enclave," **never** "we can't *process* it."
- **Web access sends the query back out (on by default, per-agent switch).** A hosted
  agent starts in an empty workspace with no reach into the user's machine and no
  connectors, so without the live web the commonest unattended request — "summarize
  the news every evening" — could only answer from the model's stale memory. Its
  `web_search` / `web_fetch` tools therefore call **our own** `/api/rag/search` and
  `/api/rag/links` with the agent's minted account credential
  (`privateer-agent/src/tools/web.ts`). That choice is deliberate on both counts:
  - **No provider API key is ever seeded into a tenant container.** A routine runs
    under an auto-approve gate on prompt text we didn't write; a search key sitting in
    that environment is a key a prompt-injected run can read out. Routing through the
    account API means the only secret in the enclave is the user's own session token.
  - **The derived query leaves the enclave**, and our servers (and the search
    provider) can read it. The run's prompt and its result do not. This is the same
    residual metadata leak already disclosed for Sealed mode (`server/routes/rag.js`
    header, `docs/SEALED_MODE_CLIENT_PIPELINE.md` §3c) — **not** a new plaintext-at-rest
    carve-out: nothing is persisted, and the reply is still sealed to the E2EE outbox.

  Because it is an egress the enclave promise doesn't cover, it is a switch
  (`HostedAgent.webAccess` → `HARBOR_WEB` in the tenant env) surfaced on the agent card
  with the disclosure attached, and it is re-stated in the routine editor whenever a
  drafted routine will actually use it (`routineIssues.webOn`). Never describe a
  routine that searches the web as fully private.

**Status (2026-07-28): LIVE.** Production runs `HARBOR_HOST_BACKEND=sevsnp` — set as
a Render dashboard variable, so it appears in neither `render.yaml` nor
`server/config.env`, and the repo alone reads as `stub` when it is not. Do not infer
the backend from the repo.

Consequently the absolute "ciphertext only / full-server-compromise-reveals-nothing"
statement at the top of this section describes the **on-device** paths and the
**non-Harbor** app; for an enabled Harbor agent, user content is processed on our
infrastructure inside the attested enclave, by design. The Step 5 honesty gate — this
carve-out, `CLAUDE.md §5`, and the App-Review copy — was meant to flip in lockstep
with that backend change; the backend moved first, so the copy was reconciled after
the fact on 2026-07-28 from `docs/HARBOR_TRANSPARENCY_AND_APPREVIEW_DRAFT.md`
(Edits A/B/C-REVISED, now applied to `docs/APP_REVIEW_REPLY.md` and
`docs/APP_REVIEW_REJECTION_2026-07-09.md`). **Resubmitting that messaging to App
Review is still open**, as is Gate 2 (publishing the image + verifiers to the
transparency mirror, which requires a genuinely reproducible measurement).

### "Finish replies in the cloud" — a gated carve-out, opt-in, live today

The normal chat path is a **blind SSE proxy**: plaintext transits the server during
inference but is never buffered or written to Mongo/S3 (see "Inference" below). One
**opt-in, off-by-default** setting relaxes that — `holdReplyInCloud` (Security
screen; `UserStoragePrefs.holdReplyInCloud` for cloud accounts, EncryptedStorage
for local). Its purpose: today, if the app is backgrounded-then-killed mid-stream,
the model call still runs to completion server-side (nothing aborts the upstream
fetch) **and the user is billed** — but the reply is simply discarded, because only
the client holds the key to encrypt+persist it. With the setting on, that reply is
kept so it isn't lost. There, and only there:

- The reply is stashed **only when the client actually disconnected** (`clientGone`)
  and the user opted in — a reply delivered normally is never buffered.
- It lives in **short-TTL Redis** (`pendingReply:<userId>:<pendingMessageId>`, TTL
  default **1 hour**, `PENDING_REPLY_TTL_MS`) — **never Mongo, never S3**. It is
  **deleted the moment the client retrieves it** (`DELETE /api/chat/pending/:id`);
  TTL is the backstop. Implementation: `server/services/pendingReplyStore.js`,
  `server/services/pendingReplyService` client half, recovery on relaunch.
- This is a **brief plaintext hold in Privateer-operated Redis, by consent** — a
  bounded extension of the already-accepted "plaintext transits during inference"
  risk (from one request to ≤1h). It does **not** change the on-device model: the
  durable copy is still the client-encrypted assistant turn.
- Frame honestly (matches `CLAUDE.md §5`): the in-app copy says plainly that a reply
  may rest on our servers in plaintext for up to an hour if the app is closed
  mid-reply. Never describe this as E2EE. When the setting is **off** (default), the
  absolute "ciphertext only" guarantee holds unchanged.

**The same consent covers agent chat's model calls** (the on-device agent loop,
`client/services/agentCore`). There a turn is several model calls through
`POST /api/app-tools/v1/chat/completions`, and a phone that locks mid-call loses
that call's stream. With `holdReplyInCloud` on — and only then — each call carries
`X-Privateer-Hold: 1` and a per-call request id; if the client disconnects, the
proxy **keeps the generation running to the end** (it would otherwise be cut and
billed as an abort), stops writing, and holds the call's **exact SSE bytes** in
Redis (`heldCompletion:<userId>:<requestId>`, TTL default **10 minutes**,
`HELD_COMPLETION_TTL_MS`, size-capped). The app collects them
(`GET /api/app-tools/v1/held/:id`), resumes the stream from the byte it had
reached, and deletes them (`DELETE`). The same `DELETE` is the user's **Stop**:
while the generation is still running it is marked cancelled and the proxy stops
reading, so a Stop is never finished and billed in full. Billed once, as a delivered
stream. Same bounds as above — opt-in, only on an actual disconnect, Redis only,
deleted on pickup — with a shorter window. Implementation:
`server/services/heldCompletionStore.js`, hold mode in
`server/services/openaiProxyHandler.js`, client `agentCore/transport.withHeldResume`.

Note: the composer-**draft** persistence that ships alongside this is **fully
on-device** (EncryptedStorage only, `services/draftService.ts`) — no server, no
carve-out.

### "Keep finished videos briefly in the cloud" — the second carve-out, opt-in

Same shape, same honesty requirements, different failure it exists to fix.
`holdVideoInCloud` (Security screen; `UserStoragePrefs.holdVideoInCloud` for
cloud accounts, EncryptedStorage + a `?hold=1` request flag for local — a local
account never syncs prefs to us, so its consent has to ride on the request).

**The failure.** `GET /api/chat/video-status/:jobId` does four things in one
breath: polls the provider, downloads the finished video, **settles the charge**,
marks the attachment `completed`, and returns the bytes in that single HTTP
response. If the client dies while it is in flight — backgrounded and killed,
network drop, dead battery — the bytes are gone and **nothing retries**: the
resume pass only re-polls `pending` attachments, and this one is already
`completed`. The user has paid for a video they can never see. Unlike the reply
hold, the server genuinely *cannot* finish the job on their behalf, because the
last step is encrypt-then-store and only the client holds the master key
(`/upload-video` accepts ciphertext only).

- Held **only when the user opted in**. Anything unreadable, missing, or
  malformed resolves to "don't hold" — the failure direction is always toward
  less plaintext.
- Lives in **short-TTL Redis** (`pendingVideo:<userId>:<jobId>`, TTL default
  **1 hour**, `PENDING_VIDEO_TTL_MS`) — **never Mongo, never S3**. That choice is
  load-bearing: expiry is a property of the key, so deletion is *guaranteed*
  rather than *scheduled*. An S3 hold would depend on a bucket lifecycle rule
  being right in every environment and would orphan objects wherever it wasn't.
- A **hard byte cap** (`PENDING_VIDEO_MAX_BYTES`, default 25 MB) means an
  oversized video degrades to "not held" — i.e. today's behaviour — rather than
  to unbounded memory growth.
- **Removal is layered**, so no single missed call leaves plaintext behind:
  1. the Redis TTL, unconditional;
  2. an automatic drop wherever a `storageRef` lands — the definitive "this is
     encrypted and stored client-side" signal — across the chat, graph-node, and
     Message paths, regardless of which device finished the job or whether it
     acked;
  3. the explicit client ack, `DELETE /api/chat/video-hold/:jobId`.
  Recovery is `GET /api/chat/video-hold/:jobId`; a 404 is the ordinary answer
  (expired, never enabled, already collected) and clients treat it as "nothing to
  recover". Both are tenant-scoped by the Redis key, so a caller can only ever
  address their own holds. Implementation: `server/services/pendingVideoStore.js`,
  `client/services/videoHoldService.ts`, recovery in `ChatScreen` on chat load
  for attachments that are `completed` with no `storageRef`.
- **While a video is held, plaintext video bytes rest on Privateer-operated
  infrastructure.** Bounded, consented, and short-lived — but not
  encrypted, and no UI copy may imply otherwise. The in-app copy says plainly
  that a finished video may rest on our servers in plaintext for up to an hour.
  Off (default) = the absolute "ciphertext only" guarantee holds unchanged.

**The money backstop, for everyone who leaves the hold off.** The hold makes a
lost video *recoverable*; it does not make the charge fair when it isn't
recovered. Two sweeps cover that, and they handle different orphans:

- `sweepStaleReservations` (existing, every 15 min) releases reservations still
  `held` past their 30-minute TTL — the job that was never settled at all.
- `sweepUndeliveredVideos` (hourly) covers the case the first one structurally
  cannot: a charge that was **settled** and then lost with the response. It
  refunds `settledActualUsd` as top-up credit, ≥24h after settlement.

  It refunds **only on positive evidence of non-delivery**: an attachment for
  that job exists server-side and carries no `storageRef`. Where the server has
  no record it returns `unknown` and does nothing — a **local-backend chat
  writes its storageRef on-device and never tells us**, so treating absence as
  non-delivery would refund videos users actually received. Refunds land in
  top-up credit (which doesn't expire) rather than reconstructing the original
  sub/top-up split, which isn't recoverable after settlement — for a refund owed
  because our own delivery failed, erring generous is the right direction.
  Idempotent: the refund and the `undeliveredCheckedAt` stamp share one
  transaction, so concurrent instances can't double-refund.

### Music generation — a ZDR carve-out, **not** opt-in, live today

Be precise about what this is and isn't. It is **not** an E2EE carve-out: we
persist nothing in plaintext, and a saved track is client-encrypted like any
other Library object. It is a **Zero Data Retention** carve-out inside the
already-accepted "plaintext transits during inference" exposure — and the only
one that is **not gated behind a user opt-in**.

The facts (measured 2026-07-27 against the live catalog):

- OpenRouter's entire catalog contains **two** audio-*output* generators,
  `google/lyria-3-clip-preview` and `google/lyria-3-pro-preview`. **Neither has a
  ZDR endpoint**, and there is no confidential-compute (TEE) music model
  anywhere. Unlike image generation, there is nothing to fall back to.
- Widening the catalog (2026-08-07) did not change that. The music picker now
  also offers fal's generators — ElevenLabs Music, MiniMax Music, CassetteAI,
  Stable Audio 3 Medium (`server/data/falModels.js`) — and **fal has no ZDR
  contract either**, so the choice is between non-ZDR models, not between a
  non-ZDR one and a safe one. The exemption still buys the user a picker that
  isn't empty; it does not now conceal an alternative that exists.
- Every other non-ZDR media model is gated by `assertMediaModelAllowed` behind
  the `allowNonZdrMedia` opt-in. **Music is deliberately exempt.** Applying the
  gate here would not protect anyone — with no ZDR model in the catalog it can
  only ever produce an empty picker and a dead button for every account on the
  default privacy pref.
- Note this differs from **speech** models: for the `/audio/speech` and
  `/audio/transcriptions` collections, non-ZDR membership predicts unservability
  exactly (they 404 on both keys). Lyria is a `/chat/completions` media model and
  **is** served on the standard key — verified in full, 30.8s 44.1kHz stereo
  MP3, $0.04 inline `usage.cost`.

### Voices and sound effects on fal — gated, not exempt

The catalog widening above also brought the first **non-ZDR speech models**
(ElevenLabs, Kokoro, on fal). They are the mirror image of the music decision and
the distinction is the whole point:

- Speech had been ZDR-or-nothing — `server.js` filters the `stt`/`tts` catalogs
  on `hasZdrCoverage`, so every voice the app offered was contractually ZDR or
  ran in an attested enclave. fal's voices are neither, but unlike music they
  have alternatives: the confidential default (`tinfoil/qwen3-tts`) still works
  and is still the default.
- So they go through the **ordinary** `assertMediaModelAllowed` gate, exactly
  like a non-ZDR image or video model. A default account (Require ZDR on,
  `allowNonZdrMedia` off) does not see them in the picker and cannot use one:
  `/audio/speech`, `/audio/speech/stream` and `/audio/voice-preview` each call
  `ttsZdrBlocked` **before** synthesizing and answer `403 ZDR_MEDIA_BLOCKED`.
  Sound effects, which have been gated since they shipped, are unchanged.
- **The gate is the disclosure.** There is no privacy note beside it, and there
  must not be — a note next to a gate the user has already cleared teaches them
  to read past both. The `allowNonZdrMedia` copy names audio explicitly
  (`settings.zdr.allowMediaDesc`), so what the toggle covers is stated where it
  is turned on.
- fal's own retention knobs are turned down on **every** request regardless
  (`X-Fal-Store-IO: 0`, a short object lifecycle), and the generated object's
  public CDN URL never reaches the client — the server fetches the bytes and
  returns base64. Neither is a substitute for ZDR; both are why fal is
  acceptable behind an opt-in at all.

Pinned by `server/test/mediaZdrEnforcement.test.js` (the gate runs before
synthesis, delegates to the shared `assertMediaModelAllowed`, and every fal row
is declared `isZdr: false`) and `server/test/falAudioCatalog.test.js`.

What is offered in place of the gate, and what the user is told:

- **The request is unattributed.** `audioService.generateMusic` sends the bare
  prompt as the only message and **no `user` field** — OpenRouter forwards that
  field to the provider as an end-user identifier, so omitting it is what keeps a
  retained prompt from being tied to a Privateer account. No chat id, no history,
  no account metadata travels with it either. This is pinned by
  `server/test/mediaZdrEnforcement.test.js`.
- **The posture is disclosed at the point of generation**, not in a settings
  screen: the Music composer renders `audio.music.privacyNote` on every pass,
  undismissible, stating that the provider may keep the prompt and that we send
  it without account details. Also pinned by that test.
- Frame honestly (matches `CLAUDE.md §5`): this is a **mitigation, not a
  guarantee**. Never describe music prompts as private, ZDR, or confidential.
  If a ZDR or confidential music model ever ships, this exemption should collapse
  back into the normal `assertMediaModelAllowed` gate.

Impl: `server/services/audioService.js` (`generateMusic`), `POST
/api/audio/music`, `client/services/musicService.ts`, Music mode in
`client/screens/AudioScreen.tsx`.

## Identity model

Each account has a single Mongo `User._id`. There is no separate
`privateerPublicKey` and no multi-key system; data ownership is keyed by
`userId`.

Auth methods:
- **Email + password** — bcrypt hash on the server for auth, password used
  locally as the encryption key derivation input.
- **Solana wallet** — wallet signature over a fixed message produces the
  encryption KEK; no password.

## Master key wrapping

Every account holds a randomly generated 32-byte AES-256 master key. The
master key is never sent to the server in plaintext. It is wrapped with a KEK
derived locally, and only the wrapped blob is stored on the server.

Per-user `User` document fields:
- `wrappedMasterKey: String` — base64 of `IV ‖ ciphertext ‖ GCM auth tag`.
- `kekSource: 'password' | 'wallet'`.
- `kdfSalt: String` — base64 of 16 random bytes (password users only).
- `kdfParams: { algorithm: 'argon2id', m, t, p }` (password users only).

### KEK derivation — password users
```
KEK = Argon2id(passwordBytes, salt = kdfSalt, m, t, p, dkLen = 32)
```
Default parameters: m = 65536 (64 MiB), t = 3, p = 1. Tuned for ~500 ms on
mid-range mobile devices; can be increased per-user without breaking older
clients (clients honor the `kdfParams` field returned by the server).

### KEK derivation — wallet users
The vault-key message is an identity-bound string. Which form an account signs
follows from its chain, not from anything the client chooses. v1 was never
released, so there is no legacy account class below v2.
```
v2 (Solana only, frozen forever):
  msg = "Privateer vault key v2 for " + lowercase(hex(walletPubkey))

v3 (every chain added after Solana):
  msg = "Privateer vault key v3 for " + namespace + ":" + lowercase(hex(identity))

sig = wallet.signMessage(msg)                          // deterministic
KEK = HKDF-SHA256(sig, salt = SHA256("privateer-wallet-kek"),
                       info = "aes-256-gcm", length = 32)
```
v2 is frozen because every wallet vault that existed before multi-chain sign-in
was derived from that exact string, and there is no recovery if it changes. v3's
namespace prefix is load-bearing in two directions: Ethereum and Tron derive the
same 20 address bytes from one key, and a Sui address and a Solana public key are
both 32 bytes — bare hex would hand unrelated accounts the same KEK.

Supported namespaces (`client/services/wallets/chains.ts` +
`server/services/walletVerifiers.js`, one entry each):

| Namespace | Identity | Signature | Verified by |
|-----------|----------|-----------|-------------|
| `solana` | 32-byte Ed25519 public key, base58 | 64-byte Ed25519 over the raw message | the key itself |
| `eip155` | 20-byte address, EIP-55 hex | 65-byte secp256k1 over the EIP-191 digest | recovering the address |
| `sui` | 32-byte address, `0x` + hex | 97-byte `flag ‖ sig ‖ pubkey`, Ed25519 over BLAKE2b-256(intent ‖ BCS(msg)) | re-deriving the address from the key inside |
| `tron` | 20-byte address, base58check `0x41 ‖ addr` ("T…") | 65-byte secp256k1 over the TIP-191 digest (`\x19TRON Signed Message:\n`) | recovering the address |

Tron is eip155's twin: same curve, same recovery, the same 20 address bytes for
the same key. Only the digest prefix and the display encoding differ — which is
why a `personal_sign` signature cannot authenticate the Tron account of the same
key (different bytes signed), and why the v3 vault message *must* stay
namespace-scoped (identical hex, so bare hex would hand both accounts one KEK).
It is also the only namespace whose wire identity is not hex: the base58check
form carries a 4-byte checksum, and that checksum is the only protection against
enrolling a vault against an address the user never had.

Adding a namespace does **not** mean the chain can hold a vault. That requires
the wallet to sign the *same bytes* every time, which is enforced client-side at
enrollment (`client/services/walletDeterminism.ts`): the vault message is signed
twice and the signatures must be byte-identical before a master key exists to
lose. MPC/threshold signers, smart-contract (ERC-1271) and passkey accounts fail
this by construction, as does any wallet API that stamps a timestamp or the app
domain into the signed payload — which is why TON is not on the list above:
both `ton_proof` and `signData` sign a wallet-generated timestamp. On Sui, only
the Ed25519 scheme flag (0x00) is accepted for the same reason; multisig,
zkLogin and passkey accounts are refused at sign-in rather than enrolled into a
vault they could never reopen.

The auth signature and the vault signature are collected in one wallet session
from the same authorized account — a single MWA `transact()` on Android, a
single connected handle in the browser. One picker, two sign prompts, no second
session. The server stores `kekMessageVersion` (2 or 3) on enrollment but never
branches on it; the message follows from `walletChain`, which is the one source
of truth.

### Wrap / unwrap
- AES-256-GCM with a 12-byte random IV per wrap, 128-bit auth tag.
- Wrap: `out = IV || GCM_encrypt(KEK, IV, masterKey)` → base64.
- Unwrap: parse, GCM-decrypt; auth tag failure surfaces as "wrong password".

## Local persistence

### Password users
- Master key cached in `EncryptedStorage` under `@privateer/master_key_raw` so
  cold starts skip the password prompt.
- Password change: client unwraps with old KEK, re-wraps with new KEK from a
  fresh salt, posts to `/auth/change-password`. Master key bytes are unchanged.

### Wallet users
- Master key is cached in `EncryptedStorage` under `@privateer/master_key_raw`
  after the first successful sign-in on the device, identically to password
  users. Cold starts read the cache and decrypt content without any wallet
  interaction.
- The wallet is prompted only when the cache is empty: first sign-in on a
  given device, after logout, after a fresh install, or when the server
  forces a re-auth (`REAUTH_REQUIRED`). In each of those flows the wallet
  signs the vault message, the KEK is re-derived, and the unwrapped master
  key is written back to the cache.
- Threat model: a stolen-and-unlocked device exposes the master key for
  both wallet and password accounts (EncryptedStorage is the only barrier
  in either case). The wallet remains the durable cross-device backup —
  losing the device or wiping the app is OK as long as the user still has
  the wallet, since the server holds the wrapped blob and the wallet
  re-derives the KEK on the next sign-in.

## Content encryption

All user content (messages, AI responses, image and video metadata, image
binaries, project names and instructions, memories, chat titles) is encrypted
client-side with the master key.

Wire format: a JSON string `{"iv":"<base64 12B>","ct":"<base64 ct ‖ tag>"}`.

Media binaries in S3 are the raw `ct ‖ tag` with the IV kept beside the row as
`encIv`. A second binary format, **PVS1**, exists so a player can start before
the whole object arrives. It seals chunks under a per-file key wrapped by the
master key, and a row marks it with `encIv === "pvs1"`. `decryptBinary` /
`decryptBinaryRaw` open both formats, so it changes nothing about who can read
what: the server still holds ciphertext only. Spec and rollout:
`docs/STREAMING_MEDIA.md`.

Plaintext fields on the server schemas (`content`, `aiResponse`, `title`,
`prompt`) are kept optional only for legacy data that predates E2EE.

### Visual mode media — encrypted, and not a carve-out

Visual mode answers with an Images / Videos section built from the web-search
results the server already fetched for that turn (`braveSearchService` —
thumbnails and the `videos` block that response has always carried). None of it
is user content: the URLs are public search results, and no extra provider call
is made. It is nonetheless encrypted client-side into its own `encryptedMedia`
blob before being persisted, because **which** images an answer surfaced is as
revealing as the answer itself, and the answer is encrypted.

Two deliberate details:

- **Its own field, not folded into `encryptedSources`.** That blob decrypts to a
  bare array; reshaping it into an object would blank the sources row on every
  client older than the change. An unknown sibling field is simply ignored.
- **Thumbnails render from Brave's own resized proxy** (`imgs.search.brave.com`,
  ~5-7KB), never the publisher's original (routinely 1-2MB). That is the private
  choice as well as the fast one: one host, which already saw the query, instead
  of every publisher in the result set learning the user's IP and read-time. The
  publisher's original is fetched only when the user explicitly opens an image —
  the same exposure as following the link. This is the same hotlinking posture
  the existing source-card hero images have, narrowed rather than widened.

### Inbox attachments — sealed to the account, and not a carve-out

An unattended agent run can hand back files as well as prose: the still a routine
generated at 6am, the clip it composed, the document it produced
(`privateer-agent` → `attach_to_result`, `src/routines/resultMedia.ts`). They travel
the cloud outbox, which is a **sealed box to the account's published X25519 key**
(`client/services/outboxSeal.ts` and its CLI mirror) — the terminal is write-only and
cannot open what it wrote, and neither can the server.

The message envelope is capped at 128KB of base64, so the split is by size, not by
kind:

- **Small enough to inline** (≤24KB): the bytes ride inside the message envelope.
- **Anything larger**: sealed on its own and stored as an `OutboxBlob`
  (`POST /api/outbox/blob`), with the envelope carrying only the blob id plus
  metadata the app needs to render it (name, media type, size, caption). The app
  collects the bytes on the same sync that opens the message, writes them into the
  on-device encrypted file store (`localStorageService`, per-file AES-256-GCM), then
  acks — which deletes the server copy.

Three properties are load-bearing and pinned by the ceilings in
`server/services/outboxBlobLimits.js` (tested in `server/test/outboxBlob.test.js`):

- **Ciphertext only, both halves.** The blob collection stores `Buffer`s the server
  has no key for. Everything content-shaped — filename, media type, caption — stays
  inside the sealed *message*, not on the blob row, which knows only whose it is, how
  big it is, and when to expire.
- **Ack deletes; the TTL is a backstop, not the plan.** A blob is acked only once its
  bytes are safely written to the device — acking on fetch would delete the only copy
  of a file the device then failed to store. An uncollected blob dies on a 7-day Mongo
  TTL index (expiry as a property of the row, the same reasoning the Redis-only holds
  use), well inside the 30-day message backstop.
- **A refusal, never an eviction.** Over the per-blob (8MB), pending-count (64) or
  pending-byte (128MB) ceiling the write is refused; the terminal still holds the file
  and names it in the result body ("still on `<machine>`"). Evicting something already
  parked would silently drop media the user had been told was on its way.

This is not a new carve-out: nothing rests in plaintext anywhere on our servers, and
deleting a result on the device deletes its bytes with it (`releaseMedia`). The
honest limits are the ordinary ones — the account's own devices can read these files,
and losing the master key loses them, like everything else.

### Generation holds — a closed app no longer loses what it paid for, and not a carve-out

A generation is billed the moment the provider returns it and handed back in the one
HTTP response that asked for it. The app is the only party that can encrypt it under
the master key, so an app that was closed, killed or offline by then used to lose an
image or a track it had already paid for — and a chat lost the turn.

Now, before answering, the server **seals each billed result** and parks the
ciphertext as a `GenerationHold` row (`server/services/generationHold.js`). Two
recipients, chosen by the request:

- **Cloud backend → the account's published X25519 outbox key**
  (`server/services/accountSeal.js`, the same construction as
  `client/services/outboxSeal.ts`, pinned against it by
  `server/test/generationHold.test.js`). Any of the account's apps can collect it.
- **Local backend → a per-turn DEVICE key.** The app mints a fresh X25519 keypair for
  the request, keeps the private half in its secure store, and sends only the public
  half (`generationHoldKey`). Only that device can open the result. When it has
  collected it — or the reply arrived normally — it deletes the private key, so any
  copy still on the server is unreadable by anyone. No signature is involved and none
  is needed: the server already saw the plaintext during inference; what matters is
  that the private half never leaves the device. Nothing about a local chat (its id,
  the user's message) is sent; where the result belongs stays on the device beside
  the key. This is how §2's "local content doesn't rest on our servers" survives a
  hold: nothing rests there that anyone but that one device can read, and only
  until it is collected.

**Chat turns go back into their chat.** A chat send carries a random
`generationTurnId` and, for a cloud chat, a `generationRoute` — the chat id and, if it
wasn't saved yet, the user's own message — **encrypted by the client under the master
key** and copied onto the hold verbatim (the server refuses anything that isn't that
`{iv,ct}` shape). A brand-new chat can't be named by the request that creates it, so
its create call records the turn id (`Chat.generationTurnId`, random, no content) and
the claim resolves it. The collector (`client/services/generationHoldService.ts`)
groups a turn's images into one reply, writes the user's message first if it was
never saved (unless the chat already ends with it), stores the images by where the
chat lives, and appends the reply. A chat the user deleted, or a chat-less
generation, goes to the Library. **Stop** cancels the turn's holds and refuses any
that finish later (`POST /api/generation-holds/cancel`), so a stopped image is never
resurrected. A banner says what came back and where.

Covered:

- **Chat image turns** (`/api/chat/stream`, `/api/chat/message`; cloud and local) —
  back into their chat, or into their **graph node** for a chat inside one.
- **Chat-less images** (`/api/chat/generate-image`, `/api/chat/edit-image`) and
  **canvas prompts** on a chart — to the Library (a canvas node can't be re-created
  at its position after the fact, but the picture isn't lost with it).
- **Music, sound effects and one-shot speech** (`/api/audio/{music,sfx,speech}`),
  from the Audio studio and Studio's generate sheet — to the Library. Read-aloud
  never opts in, and a multi-part document reading isn't held (a held chunk would
  file as a fragment).
- **Video and 3D jobs** (`/api/chat/video-status/:jobId`,
  `/api/media3d/models/:jobId`). These are polled: the poll that finds the job
  finished settles the charge and hands the bytes back once, and every later poll
  answers "done" with no bytes — so a lost response used to lose a paid clip or
  mesh. The poll now opts in (a turn id derived from the job id, the same on every
  poll and device; a local job adds a device key minted once per job) and the
  result is held **by job id**, at most one hold per job (a re-delivery replaces
  it). It is collected by the job's own recovery path — ChatScreen's and the graph
  canvas's stranded-attachment checks, the Library video poller, the mesh poller —
  through `/api/generation-holds/job/:jobId`, and dropped when a storageRef lands,
  on `DELETE /api/chat/video-hold/:jobId`, or `DELETE .../job/:jobId`. Holds over
  12MB are stored in 8MB `GenerationHoldChunk` slices (Mongo's document cap is
  16MB), up to a 64MB ceiling. The **plaintext** opt-in video hold above still
  exists and is collected second; with the sealed hold on by default it no longer
  protects anything the sealed one doesn't, and is a candidate for retirement.

**Not** held: ephemeral turns (they mean "leave no trace" — including ephemeral
chats' videos), guests, read-aloud, and any request without a turn id — holding is
**opt-in per request**, because a client that predates holds never acks, and holding
its results would make every newer device file them twice. The agent CLI never
opts in.

Why this is not a carve-out:

- **What the server SAW is unchanged** — inference produced the bytes in this process,
  as it always has. What it **keeps** is ciphertext it has no key for; prompt, reply
  text, title and media type are inside the sealed payload, and the row knows only
  owner, coarse kind, size, timestamps, the random turn id, the client-encrypted
  route, and (for device holds) a hash of the public key. On by default, with a
  server kill switch (`GENERATION_HOLD_ENABLED=false`).
- **Ack deletes; the 7-day Mongo TTL is the backstop.** A 90s grace window keeps a
  fresh hold out of other devices' listings so the asking app can ack first; skipped
  when the server can already see that app's socket closed. Claims are atomic leases.
- **A refusal, never an eviction**, over the per-hold (12MB), pending-count (64) or
  pending-byte (256MB) ceiling — the result is still delivered in the response.
- **A password reset purges holds** (`accountReset.CONTENT_MODELS`).

### Voice preview clips — a shared cache, and not a carve-out

The ▶ button beside each voice in the voice picker plays an audition clip served
from `server/services/voicePreviewStore.js`: a Redis cache that is **global, not
tenant-scoped** — one synthesis of a given voice is replayed to every account
thereafter. It is the only cache in the system deliberately shared across users,
so it is worth being precise about why that is not a hole.

The clip contains no user content and cannot be made to. `POST
/api/audio/voice-preview` takes `{ ttsModelId, voice, locale }` and **no text**:
the sentence is read out of the server's own i18n catalog
(`audio.voicePreviewSample`), the same way an error message is. What is cached is
therefore an app asset that happens to be minted lazily — the audio equivalent of
a bundled sound effect — and a user auditioning a voice reveals nothing to the
next user who hears the same clip, because it was never theirs. Free text has its
own endpoint, `/api/audio/speech`, which caches nothing.

That division is the whole design, and it is what a future edit must not blur:
the moment the caller can choose the words, a shared cache stops being an asset
store and becomes cross-account plaintext user content at rest, which no amount
of TTL or byte-capping would redeem (contrast the two opt-in holds above, both
tenant-scoped, consented, and short-lived — none of which would be sufficient
here). The store's key covers `(model, voice, format, text)` so a catalog edit
mints a new entry rather than serving a stale clip, entries carry a sliding
30-day TTL, and both the `voice` entitlement gate and the non-ZDR speech gate run
*before* the cache is consulted — a cache hit is never a way around a gate.

Billing follows the same logic: the account that takes the cache miss pays the
provider once, everyone after it plays for free. Previously every tap of ▶ was a
fresh paid synthesis, so auditioning a 90-voice catalog cost 90 TTS calls per
user, every time.

## AI inference flow

1. Client decrypts conversation history locally.
2. Client sends plaintext message + history to `POST /api/chat/stream`.
3. Server forwards plaintext to the inference provider.
4. Server streams the plaintext AI response back over SSE.
5. Client encrypts the response and persists it via `POST /api/chat/...`.

The server never writes the AI response to the database in plaintext. The
plaintext exists in memory on the server only for the duration of the request —
**with one opt-in exception**: if the user enabled "Finish replies in the cloud"
and the client disconnects mid-stream, the finished reply is stashed in short-TTL
Redis (never Mongo) for pickup on reopen. See the carve-out in the threat model.

### Connectors (MCP) — deliberately **not** a carve-out

A connector lets the model call a third-party service (Linear, Sentry,
Jira/Confluence, Stripe, Asana, Notion) mid-conversation. It is the kind of
feature that usually forces a privacy concession, and it did not, so it is worth
being precise about what does and does not happen.

**What stays on the device:**

- **The credential.** The OAuth flow runs on the phone
  (`client/services/connectors/authStore.ts`), and the tokens live in
  `EncryptedStorage` under `@privateer/connector_auth_<sha256(url)>`. Our servers
  never receive one.
- **The tool call itself.** `client/services/connectors/mcpClient.ts` talks
  straight from the device to the connector host. No request to a connector is
  ever proxied by us, and the raw tool result does not touch our infrastructure.
- **The agent loop.** `toolLoop.ts` decides what to call and when, on-device.

**What the server holds:** one ciphertext blob per connector
(`server/models/connectorModel.js`), so a second device can pick the connector up.
The *entire* config is encrypted — not just the token but the catalog id, label
and URL too, because a readable list of which services a user connected is
metadata we decline to accumulate. `server/routes/connectors.js` stores and
returns it and contains no decrypt path.

**What we can see, stated plainly:** a tool result becomes part of the prompt for
the next round, and on the normal (non-Sealed) path a prompt transits our server
for inference — under exactly the same ZDR/TEE routing as any other message
(`POST /api/app-tools/v1/chat/completions`, `server/routes/appTools.js`). So a
connector does not weaken the guarantee, but it does mean *more* content flows
through the existing inference path. Do not describe a connector turn as
encrypted; describe it as "your credential and the service call stay on
your device, and the answer is inferred under our normal ZDR/TEE routing."

**Why connectors are unavailable in Sealed mode.** A sealed turn reaches the
enclave through a blind relay whose `InferFn` contract carries text, not
`tool_calls`. Supporting connectors there would mean quietly routing the turn
around the relay — downgrading someone who explicitly chose the strongest
guarantee in the product. `connectorChatService.connectorTurnAvailable()` refuses
instead, and the UI says why. If the sealed transport ever carries tool calls,
this restriction can lift.

**Two safety properties, both pinned by
`client/services/connectors/toolLoop.test.ts`:**

1. A tool runs unattended only if the server annotated it `readOnlyHint: true`.
   Anything unannotated is treated as a write and needs a tap.
2. Tool results are fenced as untrusted before entering the prompt, and the
   approval gate reads the tool's annotation rather than the conversation — so
   text returned by a connector cannot talk its way into an unreviewed write.

Contrast with **hosted agents**, where the same feature *is* blocked: a Harbor
tenant is woken by a scheduler with no device online, so there is nothing to seal
a durable credential to. See `docs/HARBOR_CONNECTORS_PLAN.md` §2. The app can
afford the honest version precisely because a device is always present.

**The companion's command mode rides the same loop** (`client/services/
agentControl/`). Switched on, the companion gets a second tool surface whose
tools are not an MCP server but the app's own relay session — it can list the
user's agents, read the driven session, send prompts, and start or run work on a
harbor. Both safety properties above hold unchanged, and the registry adds a
third: `answerApproval('allow')` and every routine/workflow/skill/connector
*authoring* call are deliberately absent from it, so the companion can refuse an
approval but never grant one, and can run what the user already wrote but never
write something new that later executes on their machine.
`client/services/agentControl/tools.test.ts` pins each absence.

Unattended mode ("no quarter") is the one that is neither granted nor withheld
but **asked**. There is no tool that sets it; `suggest_no_quarter` routes to the
flag's own dialog, in the flag's own words, with the companion's reason as an
introduction — the user's tap is what flips it
(`client/services/agentControl/approval.ts`). A decline is durable
(`noQuarterConsent.ts`): the refusal is stored, later suggestions are refused
*before* a dialog can be raised, and it is also written to the user's memories
where they can read it. So the model cannot ask twice, and nothing said in the
conversation can reach the user a second time. The standing no lifts when the
user raises the flag themselves. Switching it **off** needs none of this and is
an ordinary tool — that direction is always safe.

**Why this cannot become a hosted MCP server.** Control frames to a terminal are
signed with an Ed25519 key derived from the account master key
(`client/services/accountSign.ts`) and secrets are sealed to the terminal's
pinned key; our servers hold neither. A server-side MCP endpoint that commanded
agents would have to be handed that signing capability, which is precisely the
property the linkage design exists to deny. If this surface is ever exposed to
outside clients, it must be a **local** MCP server (the desktop shell already
hosts an agent over loopback IPC) wrapping the same registry — never a hosted
one, and never a second copy of the tool definitions.

### Deep Research background jobs

Deep Research is a multi-minute, detached server-side job (so a run survives the
app being backgrounded). Its transient plaintext state — the search queries,
fetched page text, the partial answer, and the step trail — lives in **Redis
with a short TTL** (`DEEP_RESEARCH_JOB_TTL_MS`, ~20 min) and is streamed to the
client over Redis pub/sub, mirroring the ephemeral-transport posture of
`relayHub.js` (`/remote-access`). This is a **bounded, quantitative extension of
the AI-inference exposure above**, not a new class of risk: the plaintext window
grows from a single request to a few minutes, held in Privateer-operated Redis
(the same trust boundary as inference-time process memory). Guarantees:

- **Never written to Mongo.** No deep-research plaintext is persisted durably
  server-side. The durable trail + answer are encrypted client-side after the
  run completes (`encryptedResearchTrail`, `encryptedContent`), exactly like the
  rest of the content path.
- **Auto-expiring.** The Redis snapshot self-deletes via TTL even if the client
  never returns; it is also deleted on client ack once the encrypted result is
  persisted.
- **Fetched page text is untrusted** and wrapped in explicit "treat as data, not
  instructions" markers before synthesis (prompt-injection mitigation), and is
  never fed back into the planner/reflector as instructions.
- Queries and page text are **never logged**.

Key files: `server/services/deepResearchService.js` (the loop + detached
runner), `server/services/deepResearchJobStore.js` (Redis snapshot + pub/sub +
per-user concurrency + stale-job watchdog).

### Cross-device "in progress" listing

Build/Cargo jobs use the structurally identical `buildJobStore.js`, and both
stores keep a per-user index of running jobs (`build:active:<userId>` /
`dr:active:<userId>`, same TTL) so `GET /api/jobs/active` can tell a SECOND
device signed into the same account what work is already underway. The same
route also reports Harbor agents that are awake and video generations still
pending, both read from Mongo.

Video needs no index and no `chatId` plumbing: a video job is submitted to the
provider and the client writes a durable `pending` videoAttachment (jobId,
status — plaintext; only `fileName`/`mimeType` are encrypted) into the chat, so
the chat id is the containing document's own `_id`. Two consequences worth
stating plainly:

- Because that attachment is the only liveness signal — a video job has no
  heartbeat and no stale watchdog — an abandoned job stays `pending` forever.
  The listing therefore applies a **display cutoff** (`VIDEO_JOB_ACTIVE_MAX_AGE_MS`,
  6h): it hides the row, it does not fail the job or release its reservation.
- Video's final step is encrypt-then-store, which needs the master key, so only
  a client can complete it (`/upload-video` accepts ciphertext only). The server
  cannot finish an abandoned video job on the user's behalf without a new
  plaintext carve-out, which is why recovery still depends on a client polling
  `/video-status/:jobId` — that endpoint is idempotent and re-entrant precisely
  so any device, at any later time, can settle it.

This adds **no plaintext** to what the job store already holds:

- The listing returns **identifiers only** — jobId, an optional `chatId`, a
  hosted-agent id and its user-given label. Never prompts, answers, or titles.
- Row **titles are resolved on-device** from the requesting client's own
  decrypted side-nav cache. The server is never told what any of this work is
  called, and does not need to be.
- `chatId` is an identifier already stored against `userId` on the Chat model,
  so tagging a job with it reveals nothing the server cannot already see. It is
  validated as a 24-hex ObjectId on the way in (`sanitizeJobChatId`), which both
  rejects malformed input and prevents the field being used to smuggle content
  into a snapshot.
- Clients on the **local backend never send it**: those chats exist on one
  device, so there is nothing cross-device to attribute (client-side gate in
  `buildJobService.startBuild` / `deepResearchService.startDeepResearch`).

The index is a candidate list, not the source of truth — entries are read back
through `getSnapshot`, so the stale-job watchdog applies and a dead runner's job
is pruned rather than left spinning on the other device.

## Auth endpoints

- `POST /auth/register` — email/password signup. Body includes the
  client-generated `wrappedMasterKey`, `kdfSalt`, `kdfParams`.
- `POST /auth/login` — email/password. Returns tokens plus `vault: { … }`.
- `POST /auth/wallet/nonce` / `POST /auth/wallet/verify` — SIWS auth. Verify
  returns `vault | null` plus `needsMasterKeySetup`.
- `POST /auth/wallet/master-key` — wallet account first-sign-in master key
  registration. Idempotent: 200 if matches, 409 if a different key is on file.
- `POST /auth/change-password` — re-wrap the master key under a new KEK.
- `POST /auth/password-reset/request` | `/verify` | `/confirm` — the email
  reset. **Destroys data by construction**; see "Password reset" below.
- `POST /auth/refresh`, `POST /auth/logout`, `POST /auth/verify-email`,
  `POST /auth/resend-verification` — standard.

### Password reset — the account comes back, the data does not

A forgotten password is still permanent data loss: the password derives the only
KEK that unwraps the master key, and nothing else can. What the reset restores is
the *account* — email, plan, credits, billing history — so a user who forgot their
password isn't also locked out of what they paid for.

- `request {email}` mails a 1-hour, single-use link (`/reset-password#token=…`,
  fragment for token hygiene). Only the SHA-256 of the token is stored
  (`User.passwordResetTokenHash`). Same response whether or not the address has an
  account; wallet accounts (no email, no password) are never mailed.
- `confirm` requires `acknowledgeDataLoss: true` and a **brand-new** vault the
  client minted under the new password (`generateMasterKey` → Argon2id KEK →
  wrap). The old master key is not involved and cannot be. The token is spent
  atomically, every session is revoked, then `services/accountReset.js` purges
  every collection holding content sealed under the old key (plus both S3 user
  prefixes and public share snapshots), and the new vault is installed.
  `outboxPublicKey`/`Sig` are cleared so the new key can publish its own.
  Developer API keys are **revoked** (`revokedAt`, rows kept for billing) before
  the purge starts — a reset signs out every credential, and a key is the one that
  never expires and spends credit.
- **On-device data is not deleted** (CLAUDE.md §2). `User.vaultEpoch` is bumped
  and the client folds it into its account scope (`<id>-v<epoch>`,
  `client/services/internal/accountScope.ts`), so the new vault starts empty and
  the old blobs sit untouched and unaddressed.
- **Terminals.** The account signing key derives from the master key, so a reset
  changes it. Linked CLIs/desktops are signed out (session revoke → they drop their
  pinned key) and pin the new one at re-link; the agent's outbox-key cache is keyed
  to the pin (privateer-agent `src/outbox/cloudOutbox.ts`), so a resident harbor
  can't keep sealing to the old account key. Hosted (Harbor) agents keep their rows
  and routines, but `harbor.resetAccountKeys` clears their stored pin and suspends
  running ones; the app re-supplies the new key on its next listing
  (`harborService.repinAfterReset`), and the server only accepts a pin into an
  EMPTY slot so a stolen token can't swap one.
- The warning appears three times before anything is erased — in the email, on
  the request screen, and on the reset screen (tick-box + final dialog).

**Ships dark.** Every reset route refuses (`404 PASSWORD_RESET_DISABLED`) unless
`PASSWORD_RESET_ENABLED=true`, and the app reads `GET /auth/password-reset/status`
(`services/passwordResetAvailability.ts`) to choose between the pre-launch copy
("Privateer can't reset your password") and the post-launch `…Reset` strings. That is
because Privacy v2.2 / Terms v1.7 reverse a sentence the previous versions state, and
the policy promises 7 days' notice of a material change (§13): notice goes out by email
(`server/scripts/send_policy_notice.js`, dry run by default, refuses <7 days) and in the
app (`components/PolicyNoticeGate.tsx`, which is also what reaches wallet accounts).

**Launch checklist (on/after the effective date, 2026-10-05):**
1. Set `PASSWORD_RESET_ENABLED=true` in the Render dashboard (read per request).
2. Update the support bot's `server/data/supportKnowledge/faq.md` "forget my password"
   answer to the post-launch wording (`help.faqs.forgotPassword.aReset` in `en.json`).
3. Later, once it has stuck: drop the pre-launch strings, rename `…Reset` keys back,
   and delete `resetAwareKey` call sites.

Pinned by `server/test/passwordReset.test.js` (including a drift check that every
model with sealed fields keyed on `userId` is in the purge list) and the scope
tests in `client/services/internal/accountScope.test.ts`.

## What is intentionally absent

- No password *recovery*. A reset (above) returns the account with an empty vault;
  nothing can return the data. Never add a flow that claims otherwise, and never
  escrow a copy of the master key to make one possible.
- No Google sign-in. OAuth provides no user secret, and bolting on a separate
  encryption password defeats the convenience that drives OAuth conversions.
- No recovery phrase / BIP39 / SLIP-0010. Replaced entirely by the wrapped
  master key.
- No multi-key vault, no key ring, no `X-Privateer-Key` header. Each account
  has exactly one master key.

## Data ownership

Every content model carries `userId: ObjectId(User)` and queries scope by it.
Content models: `Chat`, `ChatGraph`, `ChatNode`, `ChatEdge`, `Message`,
`Project`, `ProjectFile`, `UserMemory`, `LibraryVideo`, `BugReport`,
`SupportTicket`, `UserStoragePrefs`.

## Key file map

Client:
- `client/services/cryptoService.ts` — KDF, wrap/unwrap, encrypt/decrypt.
- `client/services/authService.ts` — login, register, password change, refresh.
- `client/services/walletAuthShared.ts` + `walletAuthService.{web,android,ios}.ts` — SIWS + wallet KEK derivation (shared HKDF-from-signature core, with per-platform signing adapters).
- `client/contexts/AuthContext.tsx` — auth state, lifecycle.
- `client/screens/LoginScreen.tsx`, `SignupScreen.tsx`, `SecurityScreen.tsx`.

Server:
- `server/models/userModel.js` — User schema with `wrappedMasterKey` fields.
- `server/routes/auth.js` — auth endpoints.
- `server/middleware/auth.js` — JWT verification.

## Limitations

- No server-side full-text search (we cannot read ciphertext).
- AI provider sees plaintext during inference.
- No forward secrecy — an attacker who captures the wrapped master key and the
  user's password can decrypt all historical content.
- Metadata in the clear: timestamps, document IDs, projectId associations,
  S3 key shape (random suffix, no semantic content).
- Forgetting the password = permanent data loss. This is by design.

## Web platform threat model

The React-Native-Web build (`expo export -p web`) runs the *same* E2EE code as
native, in a browser. The cryptography is identical — AES-256-GCM, Argon2id /
HKDF KEK derivation, client-side wrap/unwrap — but the browser changes the trust
model in ways that do **not** apply to the store-signed native binary. Read this
before shipping or changing the web build.

### Code-delivery trust (the fundamental difference)

The native app is a signed, store-reviewed binary; its code changes only through
a reviewed update. The web app **re-fetches its JavaScript from the host on every
load**. Anyone who can control the served JS can serve code that reads
`getMasterKey()` and exfiltrates all decrypted content and tokens:

- the hosting provider / CDN,
- a successful XSS in the app origin,
- a network MITM if the bundle is ever served without HTTPS.

This is inherent to browser-delivered E2EE and cannot be fully eliminated. We
shrink it to "trust the origin + HTTPS" via:

- **HTTPS + HSTS** (`includeSubDomains; preload`) — closes the MITM/downgrade path.
- **A strict CSP** (`default-src 'self'`, no `unsafe-inline`/`unsafe-eval` in
  `script-src`, `connect-src` limited to self + the API origin) — the second
  line of defense if any XSS slips through, and it blocks beaconing data out.
- **A locked-down static host**, HTTPS-only.

The header set lives on the web host (`render.yaml`, service `privateer-app`).
Verify with `curl -I` after every deploy.

### Key & token at rest in the browser

On native, `EncryptedStorage` is the iOS Keychain / Android Keystore (hardware
backed, isolated from the app process). The browser has no equivalent. The web
shim `client/services/internal/secureKv.web.ts` persists the master key and JWTs
in **IndexedDB, wrapped with a non-extractable AES-GCM `CryptoKey`**. This
protects only against *passive disk-level IndexedDB dumps*. It is **not**
protection against script running in the app origin — any such script can call
the same decrypt path, exactly as the app does. (Metro stubs the native
`react-native-encrypted-storage` module on web, but that stub is unused: the
relative `./secureKv` import resolves to the `.web.ts` shim above.)

The master key also lives in memory in the `_masterKey` singleton in
`cryptoService.ts`, reachable by any code in the origin. Same as native — but
native has OS process isolation; the browser does not. This is why the
origin/XSS controls above are load-bearing on web.

### HTML rendering — sanitize everything (sink inventory)

AI responses and user/file content are attacker-influenceable (directly, or via
indirect prompt injection). Any HTML built from that content and placed in a
**same-origin** browsing context is an XSS → key-exfil path. Rules:

- All markdown renders through `renderMarkdown()` in
  `client/components/markdownHtml.ts`, which runs `marked` output through
  **DOMPurify** (`sanitizeMarkup`) — `marked` does not sanitize. The link
  renderer must never interpolate unescaped `href`/`title`.
- The web markdown iframe (`MarkdownWebView.web.tsx`) is sandboxed
  **without `allow-same-origin`** (opaque origin → no access to parent
  IndexedDB / master key) and carries an in-document CSP (`script-src 'nonce-…'`,
  `connect-src 'none'`). Parent→frame updates go over `postMessage`, not `eval`.
  Do not re-add `allow-same-origin`.
- `DocumentViewerModal.tsx` renders docx/csv/code/pdf inside
  `react-native-webview` (an isolated context, not the app document), and its
  file reads use `expo-file-system`, which is **stubbed on web** — so the viewer
  does not render on web at all and is outside the web key-exfil surface. If web
  file viewing is ever enabled, route its HTML through `sanitizeMarkup` and
  sandbox the iframe (opaque origin) before shipping.
- `PolicyScreen.web.tsx` renders first-party policy markdown in an iframe with
  **no `allow-scripts`** (scripts never execute); it shares `buildHtml`, so it is
  sanitized for free.

Any new `innerHTML` / `srcDoc` / `dangerouslySetInnerHTML` sink that can carry
user, AI, or file content **must** go through `sanitizeMarkup` and, on web, an
opaque-origin sandbox. Grep for these sinks during review.

### Token hygiene

Auth is `Authorization: Bearer` (no auth cookies → no CSRF). The email
verification token must not sit in the URL query string (leaks via `Referer`,
history, proxy/CDN logs). The verification email links to
`CLIENT_URL/verify-email#token=…` (fragment, not query). The web verify page
reads the token from the fragment (falling back to the query string for legacy
links) and strips it from history immediately via `history.replaceState`.

### Residual / by-design risks on web

- **No recovery**: forgetting the password/wallet is permanent data loss.
- **Web Argon2 is slow**: KDF params are stored per account and must match across
  platforms, so they cannot be lowered for web. Password login on web is simply
  slow (`@noble/hashes` argon2, pure JS); do not weaken the KDF to fix UX.
- **Plaintext metadata** and **inference plaintext exposure**: unchanged from the
  Limitations section above.
