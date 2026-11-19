/*
 * ───────────────────────────────────────────────────────────────────────────
 * Privateer — Transparency Excerpt (server)
 *
 * This file is published from Privateer's otherwise-closed server so anyone can
 * verify our core privacy claim: the server stores and forwards CIPHERTEXT
 * ONLY, never user plaintext, and routes AI inference exclusively to
 * Zero-Data-Retention providers.
 *
 * It is an EXCERPT, not a runnable build. Imports of modules that are NOT part
 * of this transparency repo (e.g. billing/pricing, entitlement/quota, S3/object
 * storage, email, rate limiting, Redis, Sentry wiring, logging) are left in
 * place so the code reads truthfully, but those modules are intentionally
 * omitted — they only ever see ciphertext, account IDs, and metadata, so they
 * add nothing to the privacy audit. Some such logic is stubbed inline with a
 * clearly marked "TRANSPARENCY REPO OMISSION" note.
 *
 * No secrets or credentials appear here; `process.env.*` reads reference public
 * variable NAMES only (documented in .env.example). See docs/E2EE_ARCHITECTURE.md.
 * ───────────────────────────────────────────────────────────────────────────
 */

/**
 * Public, OpenAI-compatible developer API.
 *
 *   Base URL:  https://api.privateer.pro/v1
 *   Auth:      Authorization: Bearer sk-priv-…   (developer API keys)
 *
 *   POST /v1/chat/completions       — billed chat inference (OpenAI wire format)
 *   GET  /v1/models                 — OpenAI-shaped model list
 *   POST /v1/images/generations     — image generation (OpenAI Images shape)
 *   POST /v1/videos                 — submit an async video job (Privateer ext.)
 *   GET  /v1/videos/:id             — poll a video job; returns a signed URL
 *   GET  /v1/models3d               — list 3D models and the options each takes
 *   POST /v1/models3d               — submit an async image-to-mesh job (Privateer ext.)
 *   GET  /v1/models3d/:id           — poll a 3D job; returns a signed URL
 *   POST /v1/audio/transcriptions   — speech-to-text (OpenAI shape, multipart)
 *   GET  /v1/audio/models           — list TTS models and their voice ids (Privateer ext.)
 *   POST /v1/audio/speech           — text-to-speech (OpenAI shape, audio bytes)
 *   POST /v1/audio/sfx              — sound effects (Privateer ext., audio bytes)
 *   POST /v1/audio/music            — music generation (Privateer ext., audio bytes)
 *   POST /v1/search                 — web search, server-side (Privateer ext.)
 *   POST /v1/fetch                  — read web pages as text (Privateer ext.)
 *   GET  /v1/systemone/models       — list decision models (Kev)
 *   POST /v1/systemone              — typed decisions from a decision model
 *                                     (TypeSafe System One wire format)
 *
 * sk-priv-… keys instead of the app JWT; downstream model resolution, ZDR,
 * entitlement, and billing are the same account path the app uses. Inference is
 * a stateless in-memory pass-through — only billing metadata is persisted (plus,
 * for async video, a small job record). NOT E2EE.
 */
const express = require('express');
const multer = require('multer');
const router = express.Router();
const logger = require('../utils/logger');
const { authenticateApiKey, rebindApiKeyContext } = require('../middleware/apiKeyAuth');
const { apiRateLimiter } = require('../middleware/rateLimiter');
const { checkCreditBalance } = require('../middleware/checkBalance');
const { requireDailyCap, requireConcurrencySlot, requireFeature } = require('../middleware/entitlement');
const { handleChatCompletion } = require('../services/openaiProxyHandler');
const {
  handleImageGeneration, handleVideoSubmit, handleVideoStatus,
  handleModel3dCatalog, handleModel3dSubmit, handleModel3dStatus,
  handleTtsCatalog,
} = require('../services/openaiMediaHandler');
const {
  handleSpriteCatalog, handleSpritePack, handleSpriteGenerate, handleSpriteStatus,
} = require('../services/spriteApiHandler');
const audioService = require('../services/audioService');
// The non-ZDR media gate, shared with the app and agent paths — /audio/sfx is
// the only /v1 audio route that needs it. /audio/music is exempt on purpose,
// not by omission; the reason is written out above that route.
const { assertMediaModelAllowed, resolveAllowNonZdrMedia } = require('../controllers/chatController');
// Translating a provider outage into the MUSIC_* vocabulary the app already
// speaks, and out of the provider's own. Shared with routes/audio.js so the
// two surfaces cannot drift on which failures are ours.
const { falErrorFor } = require('../utils/falErrors');
const billingService = require('../services/billingService');
const { listEnabledModels } = require('../services/inferenceService');
const { search: braveSearch, SEARCH_COST_USD } = require('../services/braveSearchService');
const linkAnalysisService = require('../services/linkAnalysisService');
const phalaDecisions = require('../services/phalaDecisionService');

// Developer /v1 turns get their own concurrency pool ('apikey'), separate from
// the app's chat slots (the Agent CLI routes hold no slot at all).
const API_CONCURRENCY_CAP = Number(process.env.API_CONCURRENCY_CAP) || 8;

// In-memory multipart parsing for OpenAI-style audio uploads (bounded).
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024 } });

function oaError(res, status, message, code = 'INVALID_REQUEST') {
  return res.status(status).json({ error: { message, type: 'invalid_request_error', code } });
}

router.use(authenticateApiKey);

// ── Chat ──────────────────────────────────────────────────────────────────────
router.post(
  '/chat/completions',
  apiRateLimiter,
  requireDailyCap('message'),
  checkCreditBalance(0.05),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  (req, res) => handleChatCompletion(req, res, { kind: 'api' })
);

// ── Models ──────────────────────────────────────────────────────────────────
router.get('/models', apiRateLimiter, async (_req, res) => {
  try {
    const configs = await listEnabledModels();
    const data = configs.map((c) => ({ id: c.modelId, object: 'model', owned_by: 'privateer' }));
    res.json({ object: 'list', data });
  } catch (err) {
    logger.error('GET /v1/models failed:', err.message);
    res.status(500).json({ error: { message: 'Failed to fetch model list', type: 'server_error', code: 'models_unavailable' } });
  }
});

// ── Images ────────────────────────────────────────────────────────────────────
router.post(
  '/images/generations',
  apiRateLimiter,
  requireDailyCap('imageGen'),
  checkCreditBalance(0.01),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  handleImageGeneration
);

// ── Video (async submit → poll) ────────────────────────────────────────────────
router.post(
  '/videos',
  apiRateLimiter,
  requireFeature('videoGen'),
  requireDailyCap('imageGen'),
  checkCreditBalance(0.05),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  handleVideoSubmit
);
router.get('/videos/:id', apiRateLimiter, handleVideoStatus);

// ── 3D meshes (async submit → poll) ───────────────────────────────────────────
// Image-to-mesh. The balance floor is the cheapest legal generation rather than
// a round number — the handler prices the real request and refuses on that, so
// this gate only has to stop an empty wallet reaching the provider.
router.post(
  '/models3d',
  apiRateLimiter,
  requireFeature('modelGen'),
  requireDailyCap('modelGen'),
  checkCreditBalance(0.22),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  handleModel3dSubmit
);
// Listed BEFORE the poll route so it cannot be swallowed by `:id`, and carrying
// none of the submit route's gates: reading which models exist must not require
// the modelGen entitlement or a credit balance. A caller who cannot afford a
// mesh is exactly the one who needs to see what the cheap models cost.
router.get('/models3d', apiRateLimiter, handleModel3dCatalog);
router.get('/models3d/:id', apiRateLimiter, handleModel3dStatus);

// ── Sprites: Godot sprite sheets ─────────────────────────────────────────────
//
// Two shapes, because the runtime forces it (see services/spriteApiHandler.js).
//
// `POST /sprites` packs frames the caller already holds into a sheet, a Godot 4
// SpriteFrames resource and a zip. It calls no model, so it carries NO daily cap
// and NO balance gate and is not billed — charging for it would be charging for
// CPU rather than for inference, which is not what the rest of this API does.
// The rate limiter and a concurrency slot are what bound it.
router.post(
  '/sprites',
  apiRateLimiter,
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  handleSpritePack
);

// `POST /sprites/generate` turns a picture and a sentence into that bundle, at
// the cost of one video generation per BILLED facing — one, three or five, never
// eight, because mirrored facings are flipped rather than rendered. The balance
// floor is one cheap clip; the handler reserves the real fan-out and refuses on
// that, so this gate only has to stop an empty wallet reaching the provider.
router.post(
  '/sprites/generate',
  apiRateLimiter,
  requireFeature('videoGen'),
  requireDailyCap('videoGen'),
  checkCreditBalance(0.2),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  handleSpriteGenerate
);

// Listed BEFORE the poll route so it cannot be swallowed by `:id`, and carrying
// none of the gates above: reading what this deployment can do — including
// WHETHER generation is available here at all — must not require an entitlement
// or a balance. Same argument the 3D catalog makes.
router.get('/sprites/models', apiRateLimiter, handleSpriteCatalog);
router.get('/sprites/:id', apiRateLimiter, handleSpriteStatus);

// ── Audio: speech-to-text (multipart `file`, or JSON audioBase64) ──────────────
router.post(
  '/audio/transcriptions',
  apiRateLimiter,
  requireDailyCap('message'),
  checkCreditBalance(0.01),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  upload.single('file'),
  // Busboy finishes on the socket's own async context, so the key context
  // opened by authenticateApiKey does not survive multer — re-enter it, or a
  // transcription bills the account and never counts against the key's limit.
  rebindApiKeyContext,
  async (req, res) => {
    try {
      let audioBase64, format;
      if (req.file) {
        audioBase64 = req.file.buffer.toString('base64');
        format = (req.file.originalname || '').split('.').pop() || 'm4a';
      } else if (typeof req.body?.audioBase64 === 'string') {
        audioBase64 = req.body.audioBase64;
        format = req.body.format;
      }
      if (!audioBase64) return oaError(res, 400, 'An audio `file` is required.', 'AUDIO_REQUIRED');

      const requireZdr = await audioService.resolveRequireZdr(req.userId, req.body?.requireZdr);
      const { text } = await audioService.transcribe({
        userId: req.userId, audioBase64, format, language: req.body?.language, modelId: req.body?.model, requireZdr,
        billingMarkup: billingService.apiMarkupFactor(), origin: 'api',
      });
      return res.json({ text });
    } catch (err) {
      return sendMediaError(res, err, 'audio_transcriptions');
    }
  }
);

// ── Audio: text-to-speech (returns raw audio bytes) ───────────────────────────
// Listed BEFORE the generate route and carrying none of its gates, same as
// /models3d above: a caller choosing a model and voice has not yet placed a
// billable call, and reading the list must not require a credit balance.
router.get('/audio/models', apiRateLimiter, handleTtsCatalog);
router.post(
  '/audio/speech',
  apiRateLimiter,
  requireDailyCap('message'),
  checkCreditBalance(0.01),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  async (req, res) => {
  try {
    const body = req.body || {};
    const text = typeof body.input === 'string' ? body.input : body.text;
    if (!text || typeof text !== 'string' || !text.trim()) return oaError(res, 400, '`input` text is required.', 'TEXT_REQUIRED');

    // mp3 by default, like OpenAI's own /v1/audio/speech, and pcm when asked
    // for. Models that can't do mp3 (Gemini TTS) are overridden inside
    // audioService.resolveResponseFormat and come back as WAV, so an
    // unsupported combination downgrades the container instead of 400ing.
    const format = body.response_format === 'pcm' ? 'pcm' : 'mp3';
    const requireZdr = await audioService.resolveRequireZdr(req.userId, body.requireZdr);
    const { buffer, mimeType, model, voice } = await audioService.synthesizeSpeech({
      userId: req.userId, text, voice: body.voice, format, modelId: body.model, requireZdr,
      billingMarkup: billingService.apiMarkupFactor(), origin: 'api',
    });
    res.setHeader('Content-Type', mimeType || 'audio/mpeg');
    res.setHeader('Content-Length', buffer.length);
    // What actually ran, not just what was requested — see GET /audio/models
    // for the legal `voice` ids per model, same header convention /audio/music
    // already uses for X-Privateer-Model below.
    res.setHeader('X-Privateer-Model', model);
    if (voice) res.setHeader('X-Privateer-Voice', voice);
    return res.send(buffer);
  } catch (err) {
    return sendMediaError(res, err, 'audio_speech');
  }
});

// ── Audio: sound effects (returns raw audio bytes) ────────────────────────────
//
// Shaped like /audio/speech — bytes back, not JSON — because the caller wants a
// file, and OpenAI's own audio endpoints set that precedent.
//
// The one difference worth knowing about: this is the only /v1 audio route
// behind the non-ZDR media gate. Sound effects run on fal, which has no
// zero-data-retention endpoint, so a key whose account requires ZDR gets a 403
// `ZDR_MEDIA_BLOCKED` until non-ZDR media generation is enabled. That is the
// same rule the app enforces (CLAUDE.md §5) — not an API-only restriction — and
// it is deliberately NOT the exemption music takes.
router.post(
  '/audio/sfx',
  apiRateLimiter,
  requireDailyCap('sfxGen'),
  // Fixed price per call, so the gate can be exact rather than the bare $0.01
  // floor the speech route uses.
  (req, res, next) => {
    let estimate;
    try {
      estimate = audioService.sfxChargeEstimateUsd(audioService.resolveSfxModel(req.body?.model));
    } catch (err) {
      return sendMediaError(res, err, 'audio_sfx');
    }
    return checkCreditBalance(estimate)(req, res, next);
  },
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  async (req, res) => {
    try {
      const body = req.body || {};
      const prompt = typeof body.input === 'string' ? body.input : body.prompt;
      if (!prompt || typeof prompt !== 'string' || !prompt.trim()) {
        return oaError(res, 400, '`input` text is required.', 'PROMPT_REQUIRED');
      }

      const modelId = audioService.resolveSfxModel(body.model);
      const requireZdr = await audioService.resolveRequireZdr(req.userId, body.requireZdr);
      const allowNonZdrMedia = await resolveAllowNonZdrMedia(req.userId, body.allowNonZdrMedia);
      await assertMediaModelAllowed({ userId: req.userId, modelId, requireZdr, allowNonZdrMedia });

      const { buffer, mimeType, durationSeconds } = await audioService.generateSfx({
        userId: req.userId, prompt, modelId, duration: body.duration,
        billingMarkup: billingService.apiMarkupFactor(), origin: 'api',
      });
      res.setHeader('Content-Type', mimeType || 'audio/mpeg');
      res.setHeader('Content-Length', buffer.length);
      // The rendered length, so a caller that clamped its request can tell
      // without decoding the file.
      res.setHeader('X-Privateer-Duration-Seconds', String(durationSeconds));
      return res.send(buffer);
    } catch (err) {
      return sendMediaError(res, err, 'audio_sfx');
    }
  });

// ── Audio: music (returns raw audio bytes) ────────────────────────────────────
//
// A full track — sung or instrumental — from a text brief. Bytes back, like
// /audio/speech and /audio/sfx, because what the caller wants is a file.
//
// NO ZDR GATE, AND THAT IS DELIBERATE. It is the one media generation on this
// API that is exempt, and it is exempt for the same reason it is in the app
// (CLAUDE.md §5, and the carve-out comment above audioService.generateMusic):
// every other non-ZDR generator here has a zero-retention alternative, and
// music has none on any host we reach — so gating it could only ever mean a
// default account has no music at all, rather than a choice to make. Do NOT
// "make this consistent" with /audio/sfx: sfx is gated precisely because it has
// somewhere else to go.
//
// What is offered in exchange is honesty, and it is the docs' job as much as
// this route's: the request goes upstream UNATTRIBUTED (no user field, no
// account id, no history — see generateMusic), and a music prompt must never be
// described as private, zero-retention or confidential anywhere a caller reads.
//
// SYNCHRONOUS, and it can take minutes. Several models in this catalog render a
// five-minute track in one blocking call, and the server's own budget scales
// with the length asked for (up to 15 minutes). There is no job store for audio
// the way there is for video and 3D, so a caller asking for a long track needs
// a client timeout to match — an SDK default of 60s will abandon a track it has
// already paid for.
const musicBalanceGate = (req, res, next) => {
  // Exact rather than the bare $0.01 floor, and the requested duration is part
  // of it: several of these models are metered by the minute, so a five-minute
  // track and a thirty-second clip are not the same price and must not share a
  // gate. Priced off the SAME duration the generation will use.
  let estimate;
  try {
    estimate = audioService.musicChargeEstimateUsd(
      audioService.resolveMusicModel(req.body?.model),
      req.body?.duration,
    );
  } catch (err) {
    return sendMediaError(res, err, 'audio_music');
  }
  return checkCreditBalance(estimate)(req, res, next);
};

router.post(
  '/audio/music',
  apiRateLimiter,
  requireDailyCap('musicGen'),
  musicBalanceGate,
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  async (req, res) => {
    try {
      const body = req.body || {};
      const prompt = typeof body.input === 'string' ? body.input : body.prompt;
      if (!prompt || typeof prompt !== 'string' || !prompt.trim()) {
        return oaError(res, 400, '`input` text is required.', 'PROMPT_REQUIRED');
      }

      const { buffer, mimeType, model, durationSeconds, requestedSeconds } =
        await audioService.generateMusic({
          userId: req.userId,
          prompt,
          modelId: body.model,
          duration: body.duration,
          lyrics: body.lyrics,
          // Defaulted to instrumental when absent rather than to falsy, exactly
          // as the app route does: on MiniMax, "sing" with no lyrics and no
          // optimizer is an unconditional upstream 422, so a caller that sends
          // neither field must still get a track back.
          instrumental: body.instrumental !== false,
          // The chat-model rewrite in front of the generation (musicBriefService),
          // on by default here as in the app. The requests it saves are the ones
          // that name an artist — refused by the provider's IP checker AFTER the
          // price has been quoted and the wait spent. A caller who wrote the
          // brief for a specific endpoint and means it literally opts out with
          // `refine_prompt: false`; that also skips its (small, separate) charge.
          refinePrompt: body.refine_prompt !== false && body.refinePrompt !== false,
          billingMarkup: billingService.apiMarkupFactor(),
          origin: 'api',
        });

      res.setHeader('Content-Type', mimeType || 'audio/mpeg');
      res.setHeader('Content-Length', buffer.length);
      // Which model actually rendered it. `model` is optional on the way in and
      // the account default can change under a caller who never sent one.
      res.setHeader('X-Privateer-Model', model);
      // Both numbers, because every model here treats `duration` as a hint
      // rather than a contract: what came back, and what was asked for. A Lyria
      // SKU *is* its length, takes no duration, and reports neither.
      if (durationSeconds) res.setHeader('X-Privateer-Duration-Seconds', String(durationSeconds));
      if (requestedSeconds) res.setHeader('X-Privateer-Requested-Seconds', String(requestedSeconds));
      return res.send(buffer);
    } catch (err) {
      // A provider outage here is ours, not a bad prompt, and it takes 17 of the
      // 19 music models down at the same instant — so it must answer
      // MUSIC_UNAVAILABLE rather than MUSIC_FAILED (trying another model is the
      // obvious next move and fails identically), and it must not answer in the
      // provider's own vocabulary. Same translation the app route makes.
      const falErr = falErrorFor(err, {
        op: 'v1_audio_music',
        unavailable: 'MUSIC_UNAVAILABLE',
        timeout: 'MUSIC_TIMEOUT',
        failed: 'MUSIC_FAILED',
      });
      if (falErr) {
        err.statusCode = falErr.status;
        err.code = falErr.code;
      }
      return sendMediaError(res, err, 'audio_music');
    }
  });

// ── Search + fetch ────────────────────────────────────────────────────────────
//
// The same two capabilities the Privateer agent gets through /api/rag/*, offered
// to developer keys: a web search whose provider key is ours, and a page fetch
// made from our egress rather than the caller's.
//
// WHY IT IS ON THIS API AT ALL. It is the piece an OpenAI-compatible base URL
// cannot supply by itself — a caller building a grounded answer otherwise needs
// a second vendor, a second key and a second bill. Here the query is a POST to
// the same base URL, on the same sk-priv-… key, metered on the same account.
//
// WHAT "PRIVATE" MEANS HERE, EXACTLY. Not end-to-end encrypted, and no more
// private than the rest of this API: the query reaches our server in the clear
// and we pass it to Brave. What it does buy is that the SEARCH PROVIDER never
// sees the caller — no key of theirs, no IP of theirs, no account of theirs at
// Brave, and no cross-request identity to profile — and that we persist billing
// metadata only, never the query or the results. Say that; never call it
// end-to-end encrypted or fully private.
//
// COST AND CAPS. Search bills the same flat provider cost the chat path pays,
// at the developer-API markup, and spends the account's daily `webSearch`
// allowance. Fetch has no provider cost so it charges nothing, but it does spend
// the daily `linkFetch` allowance and sits behind linkAnalysisService's own
// per-minute egress budget — an unmetered scraping endpoint is not something an
// API key should hand out.

// Estimated up front for the balance gate, then charged for real after the call.
const searchBilledUsd = () => SEARCH_COST_USD * billingService.apiMarkupFactor();

const clampCount = (raw, dflt) => {
  const n = Number(raw);
  return Number.isFinite(n) ? Math.max(1, Math.min(10, Math.trunc(n))) : dflt;
};

// Brave's own freshness window values. Anything else is dropped rather than
// forwarded, so a typo can't turn into an upstream 422.
const FRESHNESS = new Set(['pd', 'pw', 'pm', 'py']);

router.post(
  '/search',
  apiRateLimiter,
  requireDailyCap('webSearch'),
  (req, res, next) => checkCreditBalance(searchBilledUsd())(req, res, next),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  async (req, res) => {
    const body = req.body || {};
    const query = typeof body.query === 'string' ? body.query.trim() : '';
    if (!query) return oaError(res, 400, '`query` is required.', 'QUERY_REQUIRED');

    const count = clampCount(body.count, 5);
    const freshness = FRESHNESS.has(body.freshness) ? body.freshness : undefined;

    try {
      const data = await braveSearch(query, { count, ...(freshness ? { freshness } : {}) });
      // Charged after the provider call succeeded: a 502 from Brave is our
      // problem, not something the caller should pay for.
      await billingService.chargeUsd(req.userId, searchBilledUsd(), {
        model: 'brave-search',
        providerCostUsd: SEARCH_COST_USD,
        kind: 'webSearch',
        origin: 'api',
      });
      // `include_media` costs nothing: the thumbnails and the video block ride
      // along on the single response we already paid for, so the only reason to
      // withhold them by default is wire size.
      const media = body.include_media === true;
      return res.json({
        query,
        results: (data?.results || []).map(r => ({
          title: r.title, url: r.url, description: r.description, age: r.age,
          ...(r.image ? { image: r.image } : {}),
        })),
        ...(media ? { images: data?.images || [], videos: data?.videos || [] } : {}),
      });
    } catch (err) {
      logger.error('[v1 search]', err.message);
      return oaError(res, 502, 'Web search failed.', 'SEARCH_FAILED');
    }
  }
);

router.post(
  '/fetch',
  apiRateLimiter,
  requireDailyCap('linkFetch'),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  async (req, res) => {
    const body = req.body || {};
    // One URL or several: `url` is the shape a caller reaches for after a search
    // result, `urls` the one that batches. Same handler, same cap.
    const raw = Array.isArray(body.urls) ? body.urls : body.url != null ? [body.url] : [];
    const urls = raw.filter(u => typeof u === 'string' && u.trim()).map(u => u.trim());
    if (urls.length === 0) return oaError(res, 400, 'A `url`, or a `urls` array, is required.', 'URL_REQUIRED');
    if (urls.some(u => !/^https?:\/\//i.test(u))) {
      return oaError(res, 400, 'Each URL must be absolute and http(s).', 'URL_INVALID');
    }

    try {
      // Extra URLs beyond the cap come back as failed entries rather than being
      // silently dropped, so a caller can see what wasn't read. Private and
      // internal addresses are refused inside the service (SSRF guard) and
      // surface the same way — per-URL `ok: false`, not a failed request.
      const { results, anyFailed } = await linkAnalysisService.analyzeLinks(urls, { userId: req.userId });
      return res.json({
        anyFailed,
        results: (results || []).map(r => ({
          ok: !!r.ok,
          url: r.url,
          title: r.title,
          ...(r.ok ? { text: r.text } : { error: r.error }),
        })),
      });
    } catch (err) {
      logger.error('[v1 fetch]', err.message);
      return oaError(res, 502, 'Fetch failed.', 'FETCH_FAILED');
    }
  }
);

// ── Decisions (System One) ───────────────────────────────────────────────────
// Kev on Phala: one `state` + typed `questions` in, one calibrated answer per
// question out (noul / choice / score). The body is TypeSafe's System One format
// and is forwarded as-is — only `model` is resolved here — so a TypeSafe client
// pointed at https://api.privateer.pro works unchanged. Phala's 4xx (a malformed
// question is a 422) come back verbatim and are NOT billed; a 2xx is billed from
// Phala's own usage.cost at the developer markup. The enclave's receipt id is
// handed back as x-phala-receipt-id so a caller can tie the answer to Phala's
// attestation trail. Not E2EE (see the header): TLS to Phala's gateway.

router.get('/systemone/models', apiRateLimiter, async (_req, res) => {
  try {
    const models = await phalaDecisions.listDecisionModels();
    const factor = billingService.apiMarkupFactor();
    res.json({
      object: 'list',
      data: models.map((m) => ({
        id: m.upstreamId,
        object: 'model',
        owned_by: 'phala',
        context_length: m.contextLength,
        description: m.description,
        tee: m.teeStack,
        pricing: {
          input_per_m_tokens: m.pricing.promptPerMToken != null ? m.pricing.promptPerMToken * factor : null,
          output_per_m_tokens: m.pricing.completionPerMToken != null ? m.pricing.completionPerMToken * factor : null,
        },
      })),
    });
  } catch (err) {
    logger.error('GET /v1/systemone/models failed:', err.message);
    res.status(500).json({ error: { message: 'Failed to fetch model list', type: 'server_error', code: 'models_unavailable' } });
  }
});

router.post(
  '/systemone',
  apiRateLimiter,
  requireDailyCap('message'),
  checkCreditBalance(0.01),
  requireConcurrencySlot({ keyPrefix: 'apikey', cap: API_CONCURRENCY_CAP }),
  async (req, res) => {
    const body = req.body || {};
    if (typeof body.state !== 'string' || !body.state.trim()) {
      return oaError(res, 400, '`state` is required (a string).', 'STATE_REQUIRED');
    }
    const q = body.questions;
    if (!q || typeof q !== 'object' || Array.isArray(q) || Object.keys(q).length === 0) {
      return oaError(res, 400, '`questions` is required: an object of named questions.', 'QUESTIONS_REQUIRED');
    }

    let model;
    try {
      model = await phalaDecisions.resolveDecisionModel(body.model);
    } catch (err) {
      logger.error('[v1 systemone] catalog', err.message);
      return oaError(res, 502, 'Decision models are unavailable right now.', 'DECISION_FAILED');
    }
    if (!model) {
      return oaError(res, 400, 'Unknown decision model. See GET /v1/systemone/models.', 'MODEL_NOT_FOUND');
    }

    let out;
    try {
      out = await phalaDecisions.decide(body, { model });
    } catch (err) {
      logger.error('[v1 systemone]', err.message);
      return oaError(res, 502, 'Decision request failed.', 'DECISION_FAILED');
    }
    if (out.receiptId) res.set('x-phala-receipt-id', out.receiptId);

    if (out.status >= 400 && out.status < 500 && out.status !== 401 && out.status !== 403 && out.status !== 429) {
      // The caller's request was wrong — pass Phala's own envelope through.
      return res.status(out.status).json(out.body || { error: { message: 'The request was rejected as invalid', type: 'invalid_request_error', code: null } });
    }
    if (out.status >= 400) {
      // Our key / Phala's capacity: our problem, not the caller's request.
      logger.error('[v1 systemone] upstream', out.status, JSON.stringify(out.body || {}).slice(0, 300));
      return oaError(res, 502, 'Decision request failed.', 'DECISION_FAILED');
    }

    await billingService.chargeUsd(req.userId, billingService.apiBilledCost({ providerCostUsd: out.providerCostUsd }), {
      model: `phala/${model}`,
      tokensPrompt: out.usage.inputTokens,
      tokensCompletion: out.usage.outputTokens,
      providerCostUsd: out.providerCostUsd,
      kind: 'inference',
      origin: 'api',
    });
    return res.json(out.body);
  }
);

// Speech and sound effects can land on fal. Music translates at its own route.
const FAL_ERROR_CODES = {
  audio_speech: { unavailable: 'TTS_UNAVAILABLE', timeout: 'TTS_TIMEOUT', failed: 'TTS_FAILED' },
  audio_sfx: { unavailable: 'SFX_UNAVAILABLE', timeout: 'SFX_TIMEOUT', failed: 'SFX_FAILED' },
};

function sendMediaError(res, err, op) {
  const falErr = FAL_ERROR_CODES[op] ? falErrorFor(err, { op, ...FAL_ERROR_CODES[op] }) : null;
  if (falErr) {
    err.statusCode = falErr.status;
    err.code = falErr.code;
  }
  // ZDR_MEDIA_BLOCKED already carries statusCode 403 from assertMediaModelAllowed,
  // so it flows through as a 403 with its own actionable message rather than
  // being flattened into a 500.
  const status = err.statusCode || (err.code === 'INSUFFICIENT_FUNDS' ? 402 : err.code === 'ZDR_KEY_UNAVAILABLE' ? 503 : 500);
  const code = err.code || 'INFERENCE_ERROR';
  if (status >= 500) logger.error(`[v1 ${op}]`, err.message, err.upstreamStatus || '', err.upstreamDetail || '');
  if (res.headersSent) return;
  // Fold the upstream detail into the client-facing message so a 502 is
  // actionable (e.g. which audio format / voice the backend rejected).
  const message = err.upstreamDetail ? `${err.message} (upstream ${err.upstreamStatus || ''}: ${err.upstreamDetail})` : err.message;
  return res.status(status).json({ error: { message, type: 'invalid_request_error', code } });
}

module.exports = router;
