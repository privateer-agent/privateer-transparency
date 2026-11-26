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
 * ZDR_NO_ENDPOINT — the typed answer for "this account requires Zero Data
 * Retention and the model it asked for has no ZDR endpoint".
 *
 * Under Require ZDR (the default) the proxy pins `provider.zdr: true` +
 * `data_collection: 'deny'` (inferenceService.applyZdrRouting). A model with no
 * zero-retention endpoint then 404s at OpenRouter with
 *   "No endpoints found matching your data policy (Zero data retention)"
 * and `metadata.failed_routing_step: "Filter by Data Policy"`. The proxy used to
 * forward that body verbatim, so the Agent CLI showed OpenRouter's raw JSON and
 * a link to OpenRouter's privacy settings, which are OUR account's settings, not
 * the user's. The user could do nothing with it.
 *
 * This module recognises that 404 and replaces it with an OpenAI-shaped error
 * that names the model, carries a stable `code`, and suggests ZDR models the
 * account CAN use. Clients branch on `code`, never on the prose.
 *
 * Pure apart from `zdrAlternativesFor`, which reads the live catalogs.
 */

const ZDR_NO_ENDPOINT = 'ZDR_NO_ENDPOINT';

// Tiers that satisfy Require ZDR. listEnabledModels can surface a manual admin row
// tagged 'standard'; suggesting it would just reproduce the same 404.
const ZDR_SAFE_TIERS = new Set(['zdr-enforced', 'zdr-policy', 'tee-verified', 'tee-unverified', 'local']);

/**
 * Is this upstream failure OpenRouter's data-policy routing miss?
 * Matches on the routing step when present (structured), else on the prose.
 */
function isZdrPolicyMiss(status, errText) {
  if (status !== 404 || typeof errText !== 'string' || !errText) return false;
  if (/Filter by Data Policy/i.test(errText)) return true;
  return /data policy/i.test(errText) && /(zero data retention|\bzdr\b)/i.test(errText);
}

const vendorOf = (id) => (typeof id === 'string' && id.includes('/') ? id.split('/')[0].toLowerCase() : '');
const blendedRate = (m) => {
  const i = Number(m?.ratePerInputToken) || 0;
  const o = Number(m?.ratePerOutputToken) || 0;
  return i + o;
};

/**
 * Rank ZDR-safe catalog models as stand-ins for `modelId`. Pure.
 *
 *   1. same vendor (anthropic/x → anthropic/y) — the nearest thing to what was asked for
 *   2. within a group, closest blended price on a log scale when the target's price is
 *      known (a $15/M model should not be "replaced" by a $0.10/M one), else catalog order
 *   3. the account default is appended last when not already listed, so there is always
 *      at least one answer that is known to work
 *
 * @param {string} modelId                 the model that failed
 * @param {Array}  catalog                 listEnabledModels() rows
 * @param {object} [opts]
 * @param {number} [opts.targetRate]       the failed model's blended per-token rate
 * @param {string} [opts.defaultModelId]
 * @param {number} [opts.limit=3]
 * @returns {string[]}
 */
function rankZdrAlternatives(modelId, catalog, { targetRate, defaultModelId, limit = 3 } = {}) {
  const vendor = vendorOf(modelId);
  const rows = (Array.isArray(catalog) ? catalog : [])
    .filter((m) => m && typeof m.modelId === 'string' && m.modelId && m.modelId !== modelId)
    .filter((m) => m.enabled !== false)
    .filter((m) => !m.privacy?.tier || ZDR_SAFE_TIERS.has(m.privacy.tier));

  const priced = Number.isFinite(targetRate) && targetRate > 0;
  const distance = (m) => {
    const r = blendedRate(m);
    if (!priced || !(r > 0)) return Number.POSITIVE_INFINITY;
    return Math.abs(Math.log(r / targetRate));
  };

  const ranked = rows
    .map((m, index) => ({ id: m.modelId, sameVendor: vendor && vendorOf(m.modelId) === vendor, d: distance(m), index }))
    .sort((a, b) => {
      if (a.sameVendor !== b.sameVendor) return a.sameVendor ? -1 : 1;
      if (a.d !== b.d) return a.d - b.d;
      return a.index - b.index;
    });

  // Without a vendor match, only the default is a principled suggestion: a price-nearest
  // stranger from another lab is a guess dressed up as advice.
  const out = ranked.filter((r) => r.sameVendor).slice(0, limit).map((r) => r.id);
  if (defaultModelId && defaultModelId !== modelId && !out.includes(defaultModelId)) {
    if (out.length >= limit) out.pop();
    out.push(defaultModelId);
  }
  return out;
}

/** The OpenAI-shaped error body. Pure. */
function zdrNoEndpointBody(modelId, alternatives = []) {
  const model = modelId || 'this model';
  return {
    error: {
      message:
        `${model} has no Zero Data Retention endpoint, and this account requires ZDR. ` +
        `Choose a ZDR model, or allow non-ZDR models in Privateer Settings → Privacy.`,
      type: 'invalid_request_error',
      code: ZDR_NO_ENDPOINT,
      model: modelId || null,
      alternatives: alternatives.slice(0, 5),
    },
  };
}

/**
 * Live alternatives for `modelId`. Best-effort: any catalog failure yields [], and the
 * error still goes out typed.
 */
async function zdrAlternativesFor(modelId, { limit = 3 } = {}) {
  try {
    const inferenceService = require('./inferenceService');
    const catalog = await inferenceService.listEnabledModels();

    let targetRate;
    try {
      const { fetchCatalog } = require('../data/openrouterCatalog');
      const base = process.env.OPENROUTER_BASE_URL || 'https://openrouter.ai/api/v1';
      const data = await fetchCatalog(`${base}/models`, inferenceService.orHeaders(false));
      const hit = (data?.data || []).find((m) => m?.id === modelId);
      if (hit?.pricing) {
        targetRate = (parseFloat(hit.pricing.prompt) || 0) + (parseFloat(hit.pricing.completion) || 0);
      }
    } catch (_) { /* price unknown → catalog order within vendor */ }

    const defaultModelId = process.env.DEFAULT_MODEL_ID || 'near/Qwen/Qwen3.8-27B';
    // Only suggest the default when the catalog actually serves it.
    const servesDefault = catalog.some((m) => m.modelId === defaultModelId);
    return rankZdrAlternatives(modelId, catalog, {
      targetRate,
      defaultModelId: servesDefault ? defaultModelId : undefined,
      limit,
    });
  } catch (_) {
    return [];
  }
}

module.exports = {
  ZDR_NO_ENDPOINT,
  isZdrPolicyMiss,
  rankZdrAlternatives,
  zdrNoEndpointBody,
  zdrAlternativesFor,
};
