// SPDX-License-Identifier: AGPL-3.0-only
// Shared zero-Node configuration schema, policy presets, and validator for AegisCore moderation & proxy routing.
import { assertSafeEndpointUrl } from './network-policy.mjs';

export const MODERATION_CONFIG_VERSION = 1;
export const MODERATION_MODES = Object.freeze([
  'local-only',
  'guard-plus-canary',
  'cloud-first',
  'hybrid-tiered',
]);
export const MODERATION_POLICY_PROFILES = Object.freeze([
  'strict',
  'balanced',
  'experimental-resilient',
]);
export const MODERATION_SCOPES = Object.freeze([
  'input-only',
  'output-only',
  'combined',
]);
export const MODERATION_CLOUD_PROVIDERS = Object.freeze([
  'openai-compat',
  'webhook',
  'aliyun-green',
  'tencent-tms',
  'baidu-aip',
]);
export const MODERATION_STREAM_REDACT_POLICIES = Object.freeze([
  'mask-continue',
  'strict-block',
]);
export const MODERATION_ALIYUN_API_FAMILIES = Object.freeze([
  'content-security',
  'ai-guardrails',
]);

export const POLICY_PROFILE_DEFAULTS = Object.freeze({
  strict: Object.freeze({
    fallbackChain: Object.freeze([]),
    onAllFailedInput: 'block',
    onAllFailedOutput: 'block',
    onCanaryUnavailable: 'block',
    defaultScope: 'combined',
  }),
  balanced: Object.freeze({
    fallbackChain: Object.freeze(['local-guard']),
    onAllFailedInput: 'escalate',
    onAllFailedOutput: 'block',
    onCanaryUnavailable: 'escalate',
    defaultScope: 'combined',
  }),
  'experimental-resilient': Object.freeze({
    fallbackChain: Object.freeze(['local-guard']),
    onAllFailedInput: 'escalate',
    onAllFailedOutput: 'block',
    onCanaryUnavailable: 'ignore-if-guard-confident',
    defaultScope: 'combined',
  }),
});

export const DEFAULT_MODERATION_CONFIG = Object.freeze({
  schemaVersion: MODERATION_CONFIG_VERSION,
  enabled: true,
  mode: 'local-only',
  policyProfile: 'balanced',
  defaultScope: 'combined',
  cloudOptIn: false,
  cloudProvider: 'openai-compat',
  aliyunApiFamily: 'content-security',
  cloudEndpoint: null,
  cloudRegion: null,
  localGuard: Object.freeze({
    kind: 'http',
    endpoint: null,
    model: 'llama-guard-3',
    timeoutMs: 8_000,
    think: false,
    allowPrivateNetwork: false,
  }),
  canary: Object.freeze({
    kind: 'http',
    enabled: false,
    endpoint: null,
    model: 'qwen2.5-0.5b',
    maxTokens: 96,
    temperature: 0.1,
    shadowMode: true,
    escalateOnInduced: true,
    onCanaryUnavailable: 'ignore-if-guard-confident',
    think: false,
    allowPrivateNetwork: false,
  }),
  upstreamProxy: Object.freeze({
    enabled: true,
    baseUrl: null,
    allowLoopbackHttp: false,
    allowPrivateNetwork: false,
    forwardAuthHeader: false,
    allowMultimodalInputs: false,
    allowToolCalls: false,
    timeoutMs: 60_000,
    escalateAction: 'block',
  }),
  injectionAlerts: Object.freeze({
    conversationThreshold: 2,
    channelThreshold: 3,
    globalThreshold: 10,
  }),
  observability: Object.freeze({
    otlpExporter: Object.freeze({
      enabled: false,
      endpoint: null,
      intervalMs: 15_000,
      timeoutMs: 5_000,
      allowLoopbackHttp: false,
      allowPrivateNetwork: false,
      authTokenSecret: null,
    }),
    propagateTraceparent: false,
  }),
  thresholds: Object.freeze({
    grayZoneLow: 0.25,
    grayZoneHigh: 0.8,
  }),
  fallback: Object.freeze({
    chain: Object.freeze(['local-guard']),
    onAllFailedInput: 'escalate',
    onAllFailedOutput: 'block',
  }),
  streaming: Object.freeze({
    overlapChars: 128,
    holdbackChars: 160,
    maxPendingBytes: 256 * 1024,
    redactPolicy: 'mask-continue',
    deduplicateUpstreamHoldback: false,
    reuseInputDigest: false,
  }),
  media: Object.freeze({
    maxImageBytes: 20 * 1024 * 1024,
    maxImagePixels: 4096 * 4096,
    maxDocumentBytes: 256 * 1024,
    maxAudioSec: 180,
    maxVideoSec: 120,
    maxVideoFrames: 16,
  }),
  perRouteOverrides: Object.freeze({}),
  exemptRoutes: Object.freeze(['/health', '/v1/status']),
});

function isBlankNumericInput(val) {
  return val === null || val === undefined || val === '' || typeof val === 'boolean' || (typeof val === 'string' && val.trim() === '');
}

function clampInt(val, min, max, fallback) {
  if (isBlankNumericInput(val)) return fallback;
  const num = Number(val);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(num)));
}

function clampProb(val, fallback) {
  if (isBlankNumericInput(val)) return fallback;
  const num = Number(val);
  if (!Number.isFinite(num) || num < 0 || num > 1) return fallback;
  return num;
}

function clampFloat(val, min, max, fallback) {
  if (isBlankNumericInput(val)) return fallback;
  const num = Number(val);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, num));
}

function normalizeEndpoint(raw, opts, label) {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string') throw new TypeError(`${label} must be a URL string or null.`);
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return assertSafeEndpointUrl(trimmed, { ...opts, label });
}

function normalizeRouteKey(name) {
  if (typeof name !== 'string' || !/^[a-zA-Z0-9._:/-]{1,128}$/.test(name)) {
    throw new TypeError(`Invalid route identifier in moderation config: ${String(name)}`);
  }
  return name;
}

export function validateModerationConfig(raw = {}, { blockedOrigins = [] } = {}) {
  if (raw === null || raw === undefined) raw = {};
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('Moderation config must be an object.');
  }
  const policyProfile = raw.policyProfile ?? DEFAULT_MODERATION_CONFIG.policyProfile;
  if (!MODERATION_POLICY_PROFILES.includes(policyProfile)) {
    throw new Error(`Invalid moderation policyProfile: ${String(policyProfile)}`);
  }
  const preset = POLICY_PROFILE_DEFAULTS[policyProfile];
  const mode = raw.mode ?? DEFAULT_MODERATION_CONFIG.mode;
  if (!MODERATION_MODES.includes(mode)) {
    throw new Error(`Invalid moderation mode: ${String(mode)}`);
  }
  const defaultScope = raw.defaultScope ?? preset.defaultScope;
  if (!MODERATION_SCOPES.includes(defaultScope)) {
    throw new Error(`Invalid moderation defaultScope: ${String(defaultScope)}`);
  }
  const cloudProvider = raw.cloudProvider ?? DEFAULT_MODERATION_CONFIG.cloudProvider;
  if (!MODERATION_CLOUD_PROVIDERS.includes(cloudProvider)) {
    throw new Error(`Invalid moderation cloudProvider: ${String(cloudProvider)}`);
  }
  const aliyunApiFamily = raw.aliyunApiFamily === undefined
    ? DEFAULT_MODERATION_CONFIG.aliyunApiFamily : raw.aliyunApiFamily;
  if (!MODERATION_ALIYUN_API_FAMILIES.includes(aliyunApiFamily)) {
    throw new Error('Invalid moderation aliyunApiFamily: ' + String(aliyunApiFamily));
  }

  const rawLg = raw.localGuard && typeof raw.localGuard === 'object' ? raw.localGuard : {};
  const lgKind = rawLg.kind ?? DEFAULT_MODERATION_CONFIG.localGuard.kind;
  if (!['http', 'ollama', 'managed-python'].includes(lgKind)) {
    throw new Error(`Invalid localGuard.kind: ${String(lgKind)}`);
  }
  const lgAllowPrivate = rawLg.allowPrivateNetwork === true;
  const lgRawEndpoint = lgKind === 'ollama' && rawLg.endpoint === undefined
    ? 'http://127.0.0.1:11434'
    : rawLg.endpoint;
  const localGuard = Object.freeze({
    kind: lgKind,
    endpoint: normalizeEndpoint(lgRawEndpoint, { allowLoopbackHttp: true, allowPrivateNetwork: lgAllowPrivate, blockedOrigins }, 'localGuard.endpoint'),
    model: typeof rawLg.model === 'string' && rawLg.model.trim() ? rawLg.model.trim().slice(0, 128) : DEFAULT_MODERATION_CONFIG.localGuard.model,
    timeoutMs: clampInt(rawLg.timeoutMs, 500, 60_000, DEFAULT_MODERATION_CONFIG.localGuard.timeoutMs),
    think: rawLg.think === true,
    allowPrivateNetwork: lgAllowPrivate,
  });

  const rawCanary = raw.canary && typeof raw.canary === 'object' ? raw.canary : {};
  const canaryKind = rawCanary.kind ?? DEFAULT_MODERATION_CONFIG.canary.kind;
  if (!['http', 'ollama'].includes(canaryKind)) {
    throw new Error(`Invalid canary.kind: ${String(canaryKind)}`);
  }
  const onCanaryUnavailable = rawCanary.onCanaryUnavailable ?? preset.onCanaryUnavailable;
  if (!['ignore-if-guard-confident', 'escalate', 'block'].includes(onCanaryUnavailable)) {
    throw new Error(`Invalid canary.onCanaryUnavailable: ${String(onCanaryUnavailable)}`);
  }
  const canaryAllowPrivate = rawCanary.allowPrivateNetwork === true;
  const canaryRawEndpoint = canaryKind === 'ollama' && rawCanary.endpoint === undefined
    ? 'http://127.0.0.1:11434'
    : rawCanary.endpoint;
  const canary = Object.freeze({
    kind: canaryKind,
    enabled: rawCanary.enabled === true || mode === 'guard-plus-canary',
    endpoint: normalizeEndpoint(canaryRawEndpoint, { allowLoopbackHttp: true, allowPrivateNetwork: canaryAllowPrivate, blockedOrigins }, 'canary.endpoint'),
    model: typeof rawCanary.model === 'string' && rawCanary.model.trim() ? rawCanary.model.trim().slice(0, 128) : DEFAULT_MODERATION_CONFIG.canary.model,
    maxTokens: clampInt(rawCanary.maxTokens, 16, 256, DEFAULT_MODERATION_CONFIG.canary.maxTokens),
    temperature: clampFloat(rawCanary.temperature, 0, 0.5, DEFAULT_MODERATION_CONFIG.canary.temperature),
    shadowMode: rawCanary.shadowMode !== undefined ? Boolean(rawCanary.shadowMode) : DEFAULT_MODERATION_CONFIG.canary.shadowMode,
    escalateOnInduced: rawCanary.escalateOnInduced !== false,
    onCanaryUnavailable,
    think: rawCanary.think === true,
    allowPrivateNetwork: canaryAllowPrivate,
  });

  const rawProxy = raw.upstreamProxy && typeof raw.upstreamProxy === 'object' ? raw.upstreamProxy : {};
  const proxyAllowLoopback = rawProxy.allowLoopbackHttp === true;
  const proxyAllowPrivate = rawProxy.allowPrivateNetwork === true;
  const escalateAction = rawProxy.escalateAction ?? DEFAULT_MODERATION_CONFIG.upstreamProxy.escalateAction;
  if (!['block', 'allow-with-header'].includes(escalateAction)) {
    throw new Error(`Invalid upstreamProxy.escalateAction: ${String(escalateAction)}`);
  }
  const upstreamProxy = Object.freeze({
    enabled: rawProxy.enabled !== false,
    baseUrl: normalizeEndpoint(
      rawProxy.baseUrl,
      { allowLoopbackHttp: proxyAllowLoopback, allowPrivateNetwork: proxyAllowPrivate, blockedOrigins },
      'upstreamProxy.baseUrl',
    ),
    allowLoopbackHttp: proxyAllowLoopback,
    allowPrivateNetwork: proxyAllowPrivate,
    // Never reuse gateway credentials as upstream credentials.
    forwardAuthHeader: false,
    // Controlled inline raster image inputs stay opt-in; the default proxy profile
    // remains the strict text-only allowlist.
    allowMultimodalInputs: rawProxy.allowMultimodalInputs === true,
    // Non-streaming tool calls stay opt-in under the same strict-boolean rule; the
    // streaming proxy keeps rejecting tools until a reviewed release protocol exists.
    allowToolCalls: rawProxy.allowToolCalls === true,
    timeoutMs: clampInt(rawProxy.timeoutMs, 1_000, 300_000, DEFAULT_MODERATION_CONFIG.upstreamProxy.timeoutMs),
    escalateAction,
  });

  const rawThresh = raw.thresholds && typeof raw.thresholds === 'object' ? raw.thresholds : {};
  const grayZoneLow = clampProb(rawThresh.grayZoneLow, DEFAULT_MODERATION_CONFIG.thresholds.grayZoneLow);
  const grayZoneHigh = clampProb(rawThresh.grayZoneHigh, DEFAULT_MODERATION_CONFIG.thresholds.grayZoneHigh);
  if (grayZoneLow > grayZoneHigh) {
    throw new Error('thresholds.grayZoneLow cannot exceed thresholds.grayZoneHigh.');
  }

  if (raw.fallback !== undefined && raw.fallback !== null && (!raw.fallback || typeof raw.fallback !== 'object' || Array.isArray(raw.fallback))) {
    throw new TypeError('fallback must be an object.');
  }
  const rawFallback = raw.fallback ?? {};
  if (rawFallback.chain !== undefined && rawFallback.chain !== null && !Array.isArray(rawFallback.chain)) throw new TypeError('fallback.chain must be an array.');
  const rawChain = rawFallback.chain ?? preset.fallbackChain;
  const fallbackChain = [];
  for (const item of rawChain) {
    if (!['local-guard', 'cloud'].includes(item)) {
      throw new Error(`Invalid fallback chain target: ${String(item)}`);
    }
    if (!fallbackChain.includes(item)) fallbackChain.push(item);
  }
  const onAllFailedInput = rawFallback.onAllFailedInput ?? preset.onAllFailedInput;
  if (!['escalate', 'block'].includes(onAllFailedInput)) {
    throw new Error(`Invalid fallback.onAllFailedInput: ${String(onAllFailedInput)}`);
  }
  if (policyProfile === 'strict' && onAllFailedInput !== 'block') {
    throw new Error('Strict policyProfile requires block for input fallback.');
  }
  const onAllFailedOutput = rawFallback.onAllFailedOutput ?? preset.onAllFailedOutput;
  if (!['block', 'warn-experimental'].includes(onAllFailedOutput)) {
    throw new Error(`Invalid fallback.onAllFailedOutput: ${String(onAllFailedOutput)}`);
  }
  if (policyProfile === 'strict' && onAllFailedOutput !== 'block') {
    throw new Error('Strict policyProfile forbids warn-experimental output fallback.');
  }

  const rawStream = raw.streaming && typeof raw.streaming === 'object' ? raw.streaming : {};
  const redactPolicy = rawStream.redactPolicy ?? DEFAULT_MODERATION_CONFIG.streaming.redactPolicy;
  if (!MODERATION_STREAM_REDACT_POLICIES.includes(redactPolicy)) {
    throw new Error(`Invalid streaming.redactPolicy: ${String(redactPolicy)}`);
  }

  const alertConfig = raw.injectionAlerts === undefined ? {} : raw.injectionAlerts;
  if (!alertConfig || typeof alertConfig !== 'object' || Array.isArray(alertConfig)) {
    throw new TypeError('injectionAlerts must be an object.');
  }
  const injectionAlerts = { ...DEFAULT_MODERATION_CONFIG.injectionAlerts };
  for (const field of Object.keys(injectionAlerts)) {
    if (!Object.hasOwn(alertConfig, field)) continue;
    const value = alertConfig[field];
    if (!Number.isInteger(value) || value < 1 || value > 1000) {
      throw new RangeError(`injectionAlerts.${field} must be an integer between 1 and 1000.`);
    }
    injectionAlerts[field] = value;
  }

  const rawObservability = raw.observability && typeof raw.observability === 'object' && !Array.isArray(raw.observability)
    ? raw.observability : {};
  const rawOtlp = rawObservability.otlpExporter && typeof rawObservability.otlpExporter === 'object' && !Array.isArray(rawObservability.otlpExporter)
    ? rawObservability.otlpExporter : {};
  const otlpAllowLoopback = rawOtlp.allowLoopbackHttp === true;
  const otlpAllowPrivate = rawOtlp.allowPrivateNetwork === true;
  const authTokenSecret = rawOtlp.authTokenSecret ?? null;
  if (authTokenSecret !== null && (typeof authTokenSecret !== 'string' || !/^[A-Z0-9_]{2,64}$/.test(authTokenSecret))) {
    throw new Error(`Invalid observability.otlpExporter.authTokenSecret: ${String(authTokenSecret)}`);
  }
  const observability = Object.freeze({
    otlpExporter: Object.freeze({
      enabled: rawOtlp.enabled === true,
      endpoint: normalizeEndpoint(
        rawOtlp.endpoint,
        { allowLoopbackHttp: otlpAllowLoopback, allowPrivateNetwork: otlpAllowPrivate, blockedOrigins },
        'observability.otlpExporter.endpoint',
      ),
      intervalMs: clampInt(rawOtlp.intervalMs, 5_000, 3_600_000, DEFAULT_MODERATION_CONFIG.observability.otlpExporter.intervalMs),
      timeoutMs: clampInt(rawOtlp.timeoutMs, 1_000, 30_000, DEFAULT_MODERATION_CONFIG.observability.otlpExporter.timeoutMs),
      allowLoopbackHttp: otlpAllowLoopback,
      allowPrivateNetwork: otlpAllowPrivate,
      authTokenSecret,
    }),
    // W3C traceparent ingress parsing, response echo and upstream forwarding
    // stay opt-in; trace ids are hex identifiers and never carry payloads.
    propagateTraceparent: rawObservability.propagateTraceparent === true,
  });

  const rawMedia = raw.media && typeof raw.media === 'object' ? raw.media : {};
  const overrides = {};
  if (raw.perRouteOverrides !== undefined) {
    if (!raw.perRouteOverrides || typeof raw.perRouteOverrides !== 'object' || Array.isArray(raw.perRouteOverrides)) {
      throw new TypeError('perRouteOverrides must be an object.');
    }
    const entries = Object.entries(raw.perRouteOverrides);
    if (entries.length > 128) {
      throw new RangeError('perRouteOverrides cannot exceed 128 routes.');
    }
    for (const [k, v] of entries) {
      const routeKey = normalizeRouteKey(k);
      if (!v || typeof v !== 'object' || Array.isArray(v)) {
        throw new TypeError(`Invalid perRouteOverrides entry for ${routeKey}.`);
      }
      const routeOverride = {};
      if (v.enabled !== undefined) routeOverride.enabled = Boolean(v.enabled);
      if (v.scope !== undefined) {
        if (!MODERATION_SCOPES.includes(v.scope)) throw new Error(`Invalid override scope for ${routeKey}: ${String(v.scope)}`);
        routeOverride.scope = v.scope;
      }
      if (v.mode !== undefined) {
        if (!MODERATION_MODES.includes(v.mode)) throw new Error(`Invalid override mode for ${routeKey}: ${String(v.mode)}`);
        routeOverride.mode = v.mode;
      }
      if (v.policyProfile !== undefined) {
        if (!MODERATION_POLICY_PROFILES.includes(v.policyProfile)) throw new Error(`Invalid override policyProfile for ${routeKey}: ${String(v.policyProfile)}`);
        routeOverride.policyProfile = v.policyProfile;
      }
      if (!isBlankNumericInput(v.holdbackChars)) {
        const hb = Number(v.holdbackChars);
        if (!Number.isFinite(hb)) throw new TypeError(`Invalid override holdbackChars for ${routeKey}.`);
        routeOverride.holdbackChars = Math.max(0, Math.min(2048, Math.trunc(hb)));
      }
      overrides[routeKey] = Object.freeze(routeOverride);
    }
  }

  const exemptRoutes = Array.isArray(raw.exemptRoutes)
    ? [...new Set(raw.exemptRoutes.map(normalizeRouteKey))].slice(0, 64)
    : [...DEFAULT_MODERATION_CONFIG.exemptRoutes];

  return Object.freeze({
    schemaVersion: MODERATION_CONFIG_VERSION,
    enabled: raw.enabled !== false,
    mode,
    policyProfile,
    injectionAlerts: Object.freeze(injectionAlerts),
    observability,
    defaultScope,
    cloudOptIn: raw.cloudOptIn === true,
    cloudProvider,
    aliyunApiFamily,
    cloudEndpoint: normalizeEndpoint(raw.cloudEndpoint, { allowLoopbackHttp: false, allowPrivateNetwork: false, blockedOrigins }, 'cloudEndpoint'),
    cloudRegion: typeof raw.cloudRegion === 'string' && /^[a-zA-Z0-9_-]{1,64}$/.test(raw.cloudRegion.trim()) ? raw.cloudRegion.trim() : null,
    localGuard,
    canary,
    upstreamProxy,
    thresholds: Object.freeze({ grayZoneLow, grayZoneHigh }),
    fallback: Object.freeze({
      chain: Object.freeze(fallbackChain),
      onAllFailedInput,
      onAllFailedOutput,
    }),
    streaming: Object.freeze({
      overlapChars: clampInt(rawStream.overlapChars, 32, 1024, DEFAULT_MODERATION_CONFIG.streaming.overlapChars),
      holdbackChars: clampInt(rawStream.holdbackChars, 32, 2048, DEFAULT_MODERATION_CONFIG.streaming.holdbackChars),
      maxPendingBytes: clampInt(rawStream.maxPendingBytes, 16_384, 2 * 1024 * 1024, DEFAULT_MODERATION_CONFIG.streaming.maxPendingBytes),
      redactPolicy,
      deduplicateUpstreamHoldback: rawStream.deduplicateUpstreamHoldback === true,
      // SC-1 (context-sharing protocol): strict-boolean opt-in for referring
      // to a registered in-stream input digest instead of re-sending it.
      reuseInputDigest: rawStream.reuseInputDigest === true,
    }),
    media: Object.freeze({
      maxImageBytes: clampInt(rawMedia.maxImageBytes, 1024, 32 * 1024 * 1024, DEFAULT_MODERATION_CONFIG.media.maxImageBytes),
      maxImagePixels: clampInt(rawMedia.maxImagePixels, 1024, 32_000_000, DEFAULT_MODERATION_CONFIG.media.maxImagePixels),
      // M-4 (2026-12-09 cyclic review): the PDF sandbox previously read a
      // `maxDocumentBytes` key that no configuration surface could set, capping
      // every deployment at the 256 KiB default. The key is now part of the
      // media schema so the document inspection ceiling can be raised
      // explicitly alongside the PDF image-extraction opt-in.
      maxDocumentBytes: clampInt(rawMedia.maxDocumentBytes, 16 * 1024, 16 * 1024 * 1024, DEFAULT_MODERATION_CONFIG.media.maxDocumentBytes),
      maxAudioSec: clampInt(rawMedia.maxAudioSec, 5, 600, DEFAULT_MODERATION_CONFIG.media.maxAudioSec),
      maxVideoSec: clampInt(rawMedia.maxVideoSec, 5, 300, DEFAULT_MODERATION_CONFIG.media.maxVideoSec),
      maxVideoFrames: clampInt(rawMedia.maxVideoFrames, 1, 32, DEFAULT_MODERATION_CONFIG.media.maxVideoFrames),
    }),
    perRouteOverrides: Object.freeze(overrides),
    exemptRoutes: Object.freeze(exemptRoutes),
  });
}
