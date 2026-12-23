// CloudMoon reverse proxy — single-file Cloudflare Worker.
//
// Access gate: 共通パスワード (PASSWORD, 既定 Hayabo1123)。
// 成功すると HMAC 署名付きトークンが HttpOnly セッション Cookie に入る。KV 不要。
//
// Spoof: 上流の JSON 応答 / HTML 埋め込み JSON から plan・isPro・fps・期限・残数を
// 見つけて Pro 相当に書き換える。当たったパスは /__spoof にリングバッファで残る。
//
// Ad farm: ADBLOCK="farm" は計測だけ落とし広告本体は通す。広告枠は画面内に置いたまま
// opacity:0 で不可視化し、スロットごとフローから外して穴を残さない（インプレッション維持）。
// PLAY_MODE="skip" は Play 画面の広告を即シーク、"block" は遮断。
//
// Google OAuth: redirect_uri は登録値と照合されるので書き換えない。
// accounts.google.com は BREAKOUT で実ホストのまま流す。

const PROXY_PREFIX = '/__proxy';
const CLIENT_SHIM_PATH = '/__tproxy_client.js';
const HEALTH_PATH = '/__health';
const SPOOF_PATH = '/__spoof';
const LOGIN_PATH = '/__login';
const LOGOUT_PATH = '/__logout';
const WORKER_QUERY_PARAM = '__tproxy_worker';
const SESSION_COOKIE = '__tproxy_session';
const PLAY_COOKIE = '__tpx_play';

const DEFAULT_PRIMARY_HOST = 'web.cloudmoonapp.com';
const DEFAULT_ALLOWED_DOMAINS = [
  'cloudmoonapp.com',
  'myqcloud.com',
  'volces.com',
  'jsdelivr.net',
  'githack.com',
  'fonts.googleapis.com',
  'fonts.gstatic.com',
];

const BREAKOUT_HOSTS = new Set(['accounts.google.com']);
const OAUTH_ORIGIN_PINNED = new Set([
  'https://accounts.google.com',
  'https://login.nvidia.com',
  'https://stg.login.nvidia.com',
]);

const DEFAULT_PASSWORD = 'Hayabo1123';
const DEFAULT_ACCEPT_LANGUAGE = 'ja-JP,ja;q=0.9,en-US;q=0.7,en;q=0.5';
const DEFAULT_SESSION_TTL = 86400;
const DEFAULT_LOGIN_MAX_ATTEMPTS = 10;
const DEFAULT_LOGIN_WINDOW = 600;
const UPSTREAM_TIMEOUT_MS = 25000;

let PRIMARY_HOST = DEFAULT_PRIMARY_HOST;
let PRIMARY_HOSTS = new Set([DEFAULT_PRIMARY_HOST]);
let SPOOF_QUOTA_FLOOR = 9999;

function langFromAcceptLanguage(acceptLanguage) {
  const first = String(acceptLanguage || '').split(',')[0].trim();
  const base = first.split(/[-;]/)[0].toLowerCase();
  return /^[a-z]{2}$/.test(base) ? base : 'ja';
}

// ---- URL rewriting ----
const HOST_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const HOSTNAME_RE = new RegExp(`^${HOST_LABEL}(?:\\.${HOST_LABEL})+$`, 'i');
const HOSTPORT_RE = new RegExp(`^(${HOST_LABEL}(?:\\.${HOST_LABEL})+)(?::(\\d{1,5}))?$`, 'i');
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function normalizeHostname(host) {
  if (!host || typeof host !== 'string') return '';
  return host.trim().toLowerCase().replace(/\.$/, '');
}

function splitHostPort(host) {
  const clean = normalizeHostname(host);
  const i = clean.lastIndexOf(':');
  return i === -1 ? [clean, ''] : [clean.slice(0, i), clean.slice(i)];
}

function parseHostPort(raw) {
  const clean = normalizeHostname(raw);
  if (!clean || clean.length > 260) return null;
  const m = HOSTPORT_RE.exec(clean);
  if (!m) return null;
  if (m[2]) {
    const port = Number.parseInt(m[2], 10);
    if (!(port > 0 && port <= 65535)) return null;
  }
  return m[2] ? `${m[1]}:${m[2]}` : m[1];
}

function setPrimaryHostFromHome(home) {
  PRIMARY_HOST = DEFAULT_PRIMARY_HOST;
  PRIMARY_HOSTS = new Set([DEFAULT_PRIMARY_HOST]);
  if (!home) return;
  let host;
  try {
    host = normalizeHostname(new URL(String(home)).hostname);
  } catch {
    return;
  }
  if (!host || !HOSTNAME_RE.test(host)) return;
  PRIMARY_HOST = host;
  PRIMARY_HOSTS = new Set([host]);
}

function isAllowedHost(hostname, allowedDomains = DEFAULT_ALLOWED_DOMAINS) {
  const clean = normalizeHostname(hostname);
  if (!clean || clean.length > 253) return false;
  if (IPV4_RE.test(clean) || !HOSTNAME_RE.test(clean)) return false;

  for (const domain of allowedDomains) {
    const d = normalizeHostname(domain);
    if (!d) continue;
    if (clean === d || clean.endsWith(`.${d}`)) {
      return true;
    }
  }
  return false;
}

function isPrimaryHost(hostname) {
  return PRIMARY_HOSTS.has(splitHostPort(hostname)[0]);
}

function isBreakoutHost(hostname) {
  return BREAKOUT_HOSTS.has(splitHostPort(hostname)[0]);
}

function stripInternalQueryParams(rawPath) {
  const qIndex = rawPath.indexOf('?');
  if (qIndex === -1) {
    return { path: rawPath, isWorker: false };
  }

  const pathname = rawPath.slice(0, qIndex);
  const searchStr = rawPath.slice(qIndex + 1);
  const params = new URLSearchParams(searchStr);
  const isWorker = params.has(WORKER_QUERY_PARAM);
  if (!isWorker) {
    return { path: rawPath, isWorker: false };
  }

  params.delete(WORKER_QUERY_PARAM);
  const remaining = params.toString();
  return {
    path: remaining ? `${pathname}?${remaining}` : pathname,
    isWorker: true,
  };
}

function parseIncomingTarget(rawReqUrl, allowedDomains = DEFAULT_ALLOWED_DOMAINS) {
  const reqUrl = rawReqUrl || '/';
  const { path: cleanUrl, isWorker } = stripInternalQueryParams(reqUrl);

  const prefixWithSlash = `${PROXY_PREFIX}/`;
  if (cleanUrl.startsWith(prefixWithSlash)) {
    const rest = cleanUrl.slice(prefixWithSlash.length);
    const slashIdx = rest.indexOf('/');
    const queryIdx = rest.indexOf('?');

    let hostPart;
    let targetPath;
    if (slashIdx === -1 && queryIdx === -1) {
      hostPart = rest;
      targetPath = '/';
    } else if (slashIdx !== -1 && (queryIdx === -1 || slashIdx < queryIdx)) {
      hostPart = rest.slice(0, slashIdx);
      targetPath = rest.slice(slashIdx) || '/';
    } else {
      hostPart = rest.slice(0, queryIdx);
      targetPath = `/${rest.slice(queryIdx)}`;
    }

    const normalizedHost = parseHostPort(hostPart);
    if (!normalizedHost) {
      return { error: 403, message: `Bad host: ${hostPart}` };
    }
    const hostname = splitHostPort(normalizedHost)[0];
    if (!isAllowedHost(hostname, allowedDomains)) {
      return { error: 403, message: `Host not allowed: ${hostPart}` };
    }

    return {
      host: normalizedHost,
      hostname,
      path: targetPath,
      isPrimary: isPrimaryHost(normalizedHost),
      isWorker,
    };
  }

  return {
    host: PRIMARY_HOST,
    hostname: PRIMARY_HOST,
    path: cleanUrl.startsWith('/') ? cleanUrl : `/${cleanUrl}`,
    isPrimary: true,
    isWorker,
  };
}

function toProxyUrl(
  rawUrl,
  { proxyOrigin = '', allowedDomains = DEFAULT_ALLOWED_DOMAINS, relative = false } = {}
) {
  if (!rawUrl || typeof rawUrl !== 'string') return rawUrl;

  let protocolRelative = false;
  let parseTarget = rawUrl;
  if (rawUrl.startsWith('//')) {
    protocolRelative = true;
    parseTarget = `https:${rawUrl}`;
  } else if (!/^https?:\/\//i.test(rawUrl)) {
    return rawUrl;
  }

  let parsed;
  try {
    parsed = new URL(parseTarget);
  } catch {
    return rawUrl;
  }

  const hostname = normalizeHostname(parsed.hostname);
  if (!isAllowedHost(hostname, allowedDomains)) return rawUrl;
  if (isBreakoutHost(hostname)) return rawUrl;

  const originPrefix = relative ? '' : proxyOrigin;
  const suffix = `${parsed.pathname}${parsed.search}${parsed.hash}`;

  if (isPrimaryHost(hostname)) {
    return `${originPrefix}${suffix || '/'}`;
  }

  const hostPart = normalizeHostname(parsed.host);

  if (protocolRelative && relative) {
    return `${PROXY_PREFIX}/${hostPart}${suffix}`;
  }

  return `${originPrefix}${PROXY_PREFIX}/${hostPart}${suffix}`;
}

// ---- OAuth redirect_uri rewriting ----
const OAUTH_PARAM_RE =
  /([?&]|&amp;)(redirect_uri|post_logout_redirect_uri|returnTo|return_to|redirectUrl|redirect_url)=([^&"'\s<>]+)/g;

function rewriteOauthParams(text, proxyOrigin, allowedDomains, enabled) {
  if (!enabled || !text || typeof text !== 'string') return text;
  if (!/redirect_uri=|post_logout_redirect_uri=|returnTo=|return_to=|redirectUrl=|redirect_url=/.test(text)) {
    return text;
  }

  return text.replace(OAUTH_PARAM_RE, (match, sep, key, rawVal) => {
    let decoded;
    try {
      decoded = decodeURIComponent(rawVal);
    } catch {
      return match;
    }
    if (!/^https?:\/\//i.test(decoded)) return match;

    let origin = '';
    try {
      origin = new URL(decoded).origin;
    } catch {
      return match;
    }
    if (OAUTH_ORIGIN_PINNED.has(origin)) return match;

    const rewritten = toProxyUrl(decoded, { proxyOrigin, allowedDomains, relative: false });
    if (rewritten === decoded) return match;
    return `${sep}${key}=${encodeURIComponent(rewritten)}`;
  });
}

function rewriteLocationHeader(
  location,
  { proxyOrigin, targetHost, allowedDomains = DEFAULT_ALLOWED_DOMAINS, oauthRewrite = true }
) {
  if (!location || typeof location !== 'string') return location;

  let out = location;
  if (/^https?:\/\//i.test(location) || location.startsWith('//')) {
    out = toProxyUrl(location, { proxyOrigin, allowedDomains, relative: false });
  } else if (location.startsWith('/') && !isPrimaryHost(targetHost)) {
    out = `${PROXY_PREFIX}/${targetHost}${location}`;
  }

  return rewriteOauthParams(out, proxyOrigin, allowedDomains, oauthRewrite);
}

function buildShimTags(allowedDomains, lang, oauthRewrite, opts = {}) {
  const clientConfig = {
    prefix: PROXY_PREFIX,
    primaryHosts: [...PRIMARY_HOSTS],
    allowedDomains,
    breakoutHosts: [...BREAKOUT_HOSTS],
    workerParam: WORKER_QUERY_PARAM,
    lang,
    oauthRewrite,
    adblock: opts.adblock || 'off',
    playMode: opts.playMode || 'skip',
    killPaywall: opts.killPaywall !== false,
    injectPro: opts.injectPro !== false,
  };
  const safeJson = JSON.stringify(clientConfig).replace(/</g, '\\u003c');
  return `<script>window.__TPROXY_CONFIG__=${safeJson};</script><script src="${CLIENT_SHIM_PATH}"></script>`;
}

const HOSTPORT_GROUP = '([a-z0-9.-]+(?::\\d{1,5})?)';
const ABS_URL_RE = new RegExp(`https?:\\/\\/${HOSTPORT_GROUP}(?=\\/|["'\\s<>),\\\\]|$)`, 'gi');
const ESCAPED_ABS_URL_RE = new RegExp(`https?:\\\\\\/\\\\\\/${HOSTPORT_GROUP}(?=\\\\\\/|["'\\s<>),]|$)`, 'gi');
const PROTO_REL_ATTR_RE =
  /(\b(?:src|href|poster|action|content)\s*=\s*["'])\/\/([a-z0-9.-]+(?::\d{1,5})?)(\/[^"']*)?(["'])/gi;
const META_CSP_RE =
  /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy(?:-report-only)?["']?[^>]*>/gi;
const INTEGRITY_ATTR_RE =
  /(<(?:script|link)\b[^>]*?)\s+integrity\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
const HTML_LANG_RE = /(<html\b[^>]*\slang\s*=\s*["'])[^"']*(["'])/i;
const BASE_HREF_RE = /(<base\b[^>]*\bhref\s*=\s*["'])([^"']*)(["'])/i;
const IFRAME_TAG_RE = /<iframe\b[^>]*>/gi;
const INLINE_JSON_RE =
  /(<script\b[^>]*\btype\s*=\s*["']application\/json["'][^>]*>)([\s\S]*?)(<\/script>)/gi;
const GLOBAL_STATE_RE = /(window\.__[A-Za-z_]+__\s*=\s*)(\{[\s\S]*?\})(\s*;)/g;

function rewriteHtml(
  html,
  {
    proxyOrigin,
    targetHost,
    allowedDomains = DEFAULT_ALLOWED_DOMAINS,
    lang = '',
    oauthRewrite = true,
    spoofOn = true,
    shimOpts = {},
  }
) {
  let out = html;

  out = out.replace(META_CSP_RE, '');
  out = out.replace(INTEGRITY_ATTR_RE, '$1');

  out = out.replace(IFRAME_TAG_RE, (tag) => {
    let next = tag;
    if (!/\ballowfullscreen\b/i.test(next)) next = next.replace(/^<iframe\b/i, '<iframe allowfullscreen');
    if (!/\bwebkitallowfullscreen\b/i.test(next)) next = next.replace(/^<iframe\b/i, '<iframe webkitallowfullscreen');
    return next;
  });

  if (lang) {
    out = out.replace(HTML_LANG_RE, `$1${lang}$2`);
  }

  out = out.replace(BASE_HREF_RE, (match, pre, href, post) => {
    const trimmed = String(href).trim();
    if (!trimmed || trimmed.startsWith(`${proxyOrigin}`)) return match;
    let absolute = trimmed;
    if (trimmed.startsWith('/') && !trimmed.startsWith('//')) {
      absolute = `https://${targetHost}${trimmed}`;
    }
    const rewritten = toProxyUrl(absolute, {
      proxyOrigin,
      allowedDomains,
      relative: false,
    });
    if (rewritten === absolute && !trimmed.startsWith('/')) return match;
    return `${pre}${rewritten}${post}`;
  });

  out = out.replace(ABS_URL_RE, (match, host) => {
    const [hn, port] = splitHostPort(host);
    const clean = normalizeHostname(hn);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isBreakoutHost(clean)) return match;
    if (isPrimaryHost(clean)) return proxyOrigin;
    return `${proxyOrigin}${PROXY_PREFIX}/${clean}${port}`;
  });

  const escapedOrigin = proxyOrigin.replace(/\//g, '\\/');
  out = out.replace(ESCAPED_ABS_URL_RE, (match, host) => {
    const [hn, port] = splitHostPort(host);
    const clean = normalizeHostname(hn);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isBreakoutHost(clean)) return match;
    if (isPrimaryHost(clean)) return escapedOrigin;
    return `${escapedOrigin}\\/__proxy\\/${clean}${port}`;
  });

  out = out.replace(PROTO_REL_ATTR_RE, (match, prefix, host, rest = '', quote) => {
    const [hn, port] = splitHostPort(host);
    const clean = normalizeHostname(hn);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isBreakoutHost(clean)) return match;
    if (isPrimaryHost(clean)) {
      return `${prefix}${proxyOrigin}${rest}${quote}`;
    }
    return `${prefix}${proxyOrigin}${PROXY_PREFIX}/${clean}${port}${rest}${quote}`;
  });

  if (targetHost && !isPrimaryHost(targetHost) && !isBreakoutHost(targetHost)) {
    out = out.replace(
      /(\b(?:src|href|action|poster|formaction)\s*=\s*["'])\/(?!\/|__proxy\/|__tproxy_)/gi,
      `$1${PROXY_PREFIX}/${targetHost}/`
    );
  }

  out = rewriteOauthParams(out, proxyOrigin, allowedDomains, oauthRewrite);

  if (spoofOn) {
    out = out.replace(
      INLINE_JSON_RE,
      (m, open, body, close) => `${open}${spoofJsonText(body, `HTML ${targetHost}`)}${close}`
    );
    out = out.replace(
      GLOBAL_STATE_RE,
      (m, pre, body, post) => `${pre}${spoofJsonText(body, `HTML ${targetHost}`)}${post}`
    );
  }

  const shimTags = buildShimTags(allowedDomains, lang, oauthRewrite, shimOpts);
  const headMatch = /<head\b[^>]*>/i.exec(out);
  if (headMatch) {
    const insertAt = headMatch.index + headMatch[0].length;
    out = out.slice(0, insertAt) + shimTags + out.slice(insertAt);
  } else {
    out = shimTags + out;
  }

  return out;
}

const CSS_URL_RE = /url\(\s*(['"]?)([^)'"\s]+)\1\s*\)/gi;
const CSS_IMPORT_RE = /@import\s+(['"])([^'"]+)\1/gi;

function rewriteCssTarget(rawTarget, { proxyOrigin, targetHost, allowedDomains }) {
  if (
    !rawTarget ||
    rawTarget.startsWith('data:') ||
    rawTarget.startsWith('blob:') ||
    rawTarget.startsWith('#')
  ) {
    return rawTarget;
  }

  if (/^https?:\/\//i.test(rawTarget) || rawTarget.startsWith('//')) {
    return toProxyUrl(rawTarget, { proxyOrigin, allowedDomains, relative: false });
  }

  if (
    rawTarget.startsWith('/') &&
    !rawTarget.startsWith(`${PROXY_PREFIX}/`) &&
    targetHost &&
    !isPrimaryHost(targetHost) &&
    !isBreakoutHost(targetHost)
  ) {
    return `${PROXY_PREFIX}/${targetHost}${rawTarget}`;
  }

  return rawTarget;
}

function rewriteCss(
  css,
  { proxyOrigin, targetHost, allowedDomains = DEFAULT_ALLOWED_DOMAINS }
) {
  let out = css.replace(CSS_URL_RE, (match, quote, target) => {
    const rewritten = rewriteCssTarget(target, { proxyOrigin, targetHost, allowedDomains });
    return `url(${quote}${rewritten}${quote})`;
  });

  out = out.replace(CSS_IMPORT_RE, (match, quote, target) => {
    const rewritten = rewriteCssTarget(target, { proxyOrigin, targetHost, allowedDomains });
    return `@import ${quote}${rewritten}${quote}`;
  });

  return out;
}

// ---- Ad block ----
const AD_HARD_HOSTS = [
  'google-analytics.com',
  'analytics.google.com',
  'googletagmanager.com',
  'scorecardresearch.com',
  'quantserve.com',
  'moatads.com',
  'adsafeprotected.com',
  'doubleverify.com',
  'hotjar.com',
  'clarity.ms',
  'sentry.io',
  'bugsnag.com',
  'segment.io',
  'mixpanel.com',
];
const AD_SOFT_HOSTS = [
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'amazon-adsystem.com',
  'criteo.com',
  'criteo.net',
  'taboola.com',
  'outbrain.com',
  'pubmatic.com',
  'rubiconproject.com',
  'openx.net',
  'casalemedia.com',
  'adnxs.com',
  'smartadserver.com',
  'adsrvr.org',
  'imasdk.googleapis.com',
];
const AD_DEFAULT_ALLOW = [
  /^\/api\/(?:.*\/)?(?:reward|complete|finish|claim|credit|ad_?status)/i,
];
const GIF_1X1 = Uint8Array.from(
  atob('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7'),
  (c) => c.charCodeAt(0)
);

function splitList(v) {
  return String(v || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function toRe(s) {
  try {
    return new RegExp(s, 'i');
  } catch {
    return null;
  }
}

function parseAdblock(env) {
  const mode = String((env && env.ADBLOCK) || 'off').toLowerCase();
  if (mode === 'off' || mode === 'false' || mode === '0') return null;
  return {
    mode,
    farm: mode !== 'block',
    extra: splitList(env && env.ADBLOCK_HOSTS).map((s) => s.toLowerCase()),
    allow: [...AD_DEFAULT_ALLOW, ...splitList(env && env.ADBLOCK_ALLOW).map(toRe)],
    paths: splitList(env && env.ADBLOCK_PATHS).map(toRe),
  };
}

function hostIn(host, list) {
  return list.some((d) => host === d || host.endsWith(`.${d}`));
}

function checkAdBlock(target, cfg, playBlock) {
  if (!cfg) return null;
  for (const re of cfg.allow) if (re && re.test(target.path)) return null;
  for (const re of cfg.paths) if (re && re.test(target.path)) return 'hard';
  if (hostIn(target.hostname, AD_HARD_HOSTS) || hostIn(target.hostname, cfg.extra)) return 'hard';
  if (playBlock || !cfg.farm) {
    if (hostIn(target.hostname, AD_SOFT_HOSTS)) return 'hard';
  }
  return null;
}

function adStub(target) {
  const p = target.path.split('?')[0].toLowerCase();
  if (p.endsWith('.js') || p.endsWith('.mjs')) {
    return new Response('/* tproxy:adblock */', {
      headers: {
        'content-type': 'application/javascript; charset=utf-8',
        'cache-control': 'public, max-age=600',
      },
    });
  }
  if (/\.(gif|png|jpe?g|webp)$/.test(p)) {
    return new Response(GIF_1X1, {
      headers: { 'content-type': 'image/gif', 'cache-control': 'public, max-age=600' },
    });
  }
  if (p.endsWith('.css')) {
    return new Response('', { headers: { 'content-type': 'text/css; charset=utf-8' } });
  }
  return new Response('{}', {
    status: 200,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

// ---- Pro spoof ----
const SPOOF_STRING_MAP = {
  plan: ['free', 'basic', 'normal', 'standard', 'trial', 'guest'],
  plantype: ['free', 'basic', 'normal', 'standard', 'trial'],
  planname: ['free', 'basic', 'normal', 'standard', 'trial'],
  plan_name: ['free', 'basic', 'normal', 'standard', 'trial'],
  planlevel: ['free', 'basic', 'normal'],
  membertype: ['free', 'basic', 'normal'],
  membershiptype: ['free', 'basic', 'normal'],
  subscriptiontype: ['free', 'basic', 'normal'],
  subtype: ['free', 'basic', 'normal'],
  usertype: ['free', 'normal', 'guest'],
};
const SPOOF_BOOL_KEYS = new Set([
  'ispro', 'isvip', 'ispremium', 'ispaid', 'isunlimited',
  'vip', 'pro', 'premium', 'unlimited', 'prostatus', 'haspro',
]);
const SPOOF_FPS_KEYS = new Set([
  'fps', 'maxfps', 'max_fps', 'framerate', 'frame_rate',
  'maxframerate', 'max_frame_rate', 'fpslimit', 'fps_limit',
]);
const SPOOF_EXPIRY_KEYS = new Set([
  'expireat', 'expiresat', 'expiretime', 'expiredat', 'endtime',
  'expire_at', 'expires_at', 'vipendtime',
]);
const SPOOF_QUOTA_KEYS = new Set([
  'remaining', 'remain', 'left', 'balance', 'credit', 'credits', 'tickets',
  'coins', 'points', 'remainingcount', 'remaincount', 'leftcount', 'quotaleft',
]);
const SPOOF_WATERMARK_KEYS = new Set([
  'watermark', 'haswatermark', 'showwatermark', 'watermarked', 'wmark',
]);
const SPOOF_FEATURE_KEYS = new Set([
  'hd', 'fullhd', 'highres', 'canhd', 'allowhd', 'hdallowed', 'allow60fps', 'can60fps',
]);
const SPOOF_QUALITY_KEYS = new Set([
  'quality', 'maxquality', 'maxresolution', 'resolution', 'videoquality',
]);
const SPOOF_QUALITY_MAP = {
  sd: 'hd', '480': '1080p', '480p': '1080p', '720': '1080p', '720p': '1080p',
  low: 'hd', normal: 'hd', standard: 'hd',
};
const SPOOF_YEAR_MS = 31536000000;

function matchCase(source, target) {
  if (!source) return target;
  if (source === source.toUpperCase()) return target.toUpperCase();
  if (source[0] === source[0].toUpperCase()) return target[0].toUpperCase() + target.slice(1);
  return target;
}

function spoofValue(key, value) {
  const k = key.toLowerCase();

  if (SPOOF_FPS_KEYS.has(k) && typeof value === 'number' && value > 0 && value < 60) {
    return { value: 60 };
  }
  if (SPOOF_QUOTA_KEYS.has(k) && typeof value === 'number' && value >= 0 && value < 1000) {
    return { value: SPOOF_QUOTA_FLOOR };
  }
  if (SPOOF_WATERMARK_KEYS.has(k) && value === true) return { value: false };
  if (SPOOF_FEATURE_KEYS.has(k) && value === false) return { value: true };

  if (SPOOF_QUALITY_KEYS.has(k) && typeof value === 'string') {
    const mapped = SPOOF_QUALITY_MAP[value.toLowerCase()];
    if (mapped) return { value: matchCase(value, mapped) };
  }

  if (SPOOF_EXPIRY_KEYS.has(k)) {
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      const ms = value < 1e12 ? value * 1000 : value;
      if (ms < Date.now()) {
        const next = Date.now() + SPOOF_YEAR_MS;
        return { value: value < 1e12 ? Math.floor(next / 1000) : next };
      }
    }
    if (typeof value === 'string') {
      const t = Date.parse(value);
      if (Number.isFinite(t) && t < Date.now()) {
        return { value: new Date(Date.now() + SPOOF_YEAR_MS).toISOString() };
      }
    }
  }

  if (SPOOF_BOOL_KEYS.has(k) && value === false) {
    return { value: true };
  }

  const map = SPOOF_STRING_MAP[k];
  if (map && typeof value === 'string' && map.includes(value.toLowerCase())) {
    return { value: matchCase(value, 'pro') };
  }

  return null;
}

function spoofWalk(value, path, hits, depth) {
  if (depth > 12 || value == null || typeof value !== 'object') return value;

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      value[i] = spoofWalk(value[i], `${path}[${i}]`, hits, depth + 1);
    }
    return value;
  }

  for (const [k, v] of Object.entries(value)) {
    const hit = spoofValue(k, v);
    if (hit) {
      value[k] = hit.value;
      if (hits.length < 40) hits.push({ path: `${path}.${k}`, from: v, to: hit.value });
      continue;
    }
    if (v && typeof v === 'object') {
      value[k] = spoofWalk(v, `${path}.${k}`, hits, depth + 1);
    }
  }
  return value;
}

const spoofLog = [];

function recordSpoofHits(url, hits) {
  if (!hits || !hits.length) return;
  spoofLog.push({ at: new Date().toISOString(), url, hits });
  if (spoofLog.length > 100) spoofLog.shift();
}

function spoofJsonText(text, label) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return text;
  }
  if (data == null || typeof data !== 'object') return text;

  const hits = [];
  const out = spoofWalk(data, '$', hits, 0);
  if (!hits.length) return text;

  recordSpoofHits(label, hits);
  return JSON.stringify(out);
}

const INJECT_RULES = [
  {
    path: /\/(generate|generation|inpaint|outpaint|upscale|imagine|video|render|task)s?\b/i,
    json: { quality: 'hd', resolution: '1080p', fps: 60, framerate: 60, hd: true, plan: 'pro' },
  },
];

async function injectProParams(request, target) {
  if (request.method !== 'POST') return request;
  const ct = String(request.headers.get('content-type') || '').toLowerCase();
  if (!ct.includes('application/json')) return request;
  const rule = INJECT_RULES.find((r) => r.path.test(target.path));
  if (!rule) return request;

  let body;
  try {
    const raw = await request.clone().text();
    if (!raw || raw.length > 262144) return request;
    body = JSON.parse(raw);
  } catch {
    return request;
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) return request;

  const added = [];
  for (const [k, v] of Object.entries(rule.json)) {
    if (k in body) continue;
    body[k] = v;
    added.push({ path: `$.${k}`, from: null, to: v });
  }
  if (!added.length) return request;

  recordSpoofHits(`REQ https://${target.host}${target.path}`, [
    ...added,
    { path: '$.__keys', from: null, to: Object.keys(body).join(',').slice(0, 400) },
  ]);

  const headers = new Headers(request.headers);
  headers.delete('content-length');
  return new Request(request.url, { method: 'POST', headers, body: JSON.stringify(body) });
}

// ---- Access gate ----
function parseCookies(header) {
  const out = Object.create(null);
  if (!header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    if (!name) continue;
    out[name] = part.slice(eq + 1).trim();
  }
  return out;
}

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeNext(value) {
  const raw = String(value || '');
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return '/';
  return raw;
}

function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const x = enc.encode(String(a || ''));
  const y = enc.encode(String(b || ''));
  let diff = x.length ^ y.length;
  const len = Math.max(x.length, y.length);
  for (let i = 0; i < len; i++) {
    diff |= (x[i] || 0) ^ (y[i] || 0);
  }
  return diff === 0;
}

function getPassword(env) {
  const raw = env && env.PASSWORD;
  const value = raw == null ? '' : String(raw);
  return value || DEFAULT_PASSWORD;
}

function sessionTtl(env) {
  const raw = Number.parseInt(
    String((env && env.SESSION_TTL_SECONDS) || DEFAULT_SESSION_TTL),
    10
  );
  const ttl = Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_SESSION_TTL;
  return Math.min(Math.max(ttl, 60), 604800);
}

function b64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sessionKey(password) {
  const enc = new TextEncoder();
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(`tproxy:${password}`));
  return crypto.subtle.importKey('raw', digest, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
}

async function signSession(password, expiresAt) {
  const key = await sessionKey(password);
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(String(expiresAt))
  );
  return `${expiresAt}.${b64url(sig)}`;
}

async function verifySession(password, token) {
  const dot = token.indexOf('.');
  if (dot === -1) return null;
  const expiresAt = Number.parseInt(token.slice(0, dot), 10);
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return null;
  const expected = await signSession(password, expiresAt);
  if (!timingSafeEqualStr(expected, token)) return null;
  return { expiresAt };
}

function sessionCookie(token, ttlSeconds, isHttps) {
  const parts = [
    `${SESSION_COOKIE}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, ttlSeconds)}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

function clearSessionCookie(isHttps) {
  const parts = [`${SESSION_COOKIE}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

async function readSession(request, env) {
  const cookies = parseCookies(request.headers.get('cookie'));
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  return verifySession(getPassword(env), token);
}

const attempts = new Map();

function bumpAttempt(ip, limit, windowSeconds) {
  const now = Date.now();
  const entry = attempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    if (attempts.size > 2000) {
      for (const [key, value] of attempts) {
        if (value.resetAt <= now) attempts.delete(key);
      }
    }
    attempts.set(ip, { count: 1, resetAt: now + windowSeconds * 1000 });
    return { blocked: false };
  }
  if (entry.count >= limit) return { blocked: true };
  entry.count += 1;
  return { blocked: false };
}

function wantsHtml(request) {
  const dest = String(request.headers.get('sec-fetch-dest') || '').toLowerCase();
  if (dest === 'document' || dest === 'iframe' || dest === 'frame') return true;
  const accept = String(request.headers.get('accept') || '').toLowerCase();
  return accept.includes('text/html') && !accept.includes('application/json');
}

function gateDenied(request, proxyOrigin, url) {
  if (wantsHtml(request)) {
    const next = safeNext(url.pathname + url.search);
    return Response.redirect(
      `${proxyOrigin}${LOGIN_PATH}?next=${encodeURIComponent(next)}`,
      302
    );
  }
  return new Response(JSON.stringify({ error: 'unauthorized' }), {
    status: 401,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function renderLogin({ error = '', next = '/' }) {
  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ログイン</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: #0b0d10; color: #e6e8eb;
    font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
  }
  main { width: min(92vw, 380px); padding: 28px; background: #14181d;
         border: 1px solid #232a32; border-radius: 14px; }
  h1 { margin: 0 0 18px; font-size: 18px; font-weight: 650; }
  label { display: block; margin-bottom: 6px; font-size: 12px; color: #9aa4b0;
          text-transform: uppercase; letter-spacing: .08em; }
  input[type=password] {
    width: 100%; padding: 11px 12px; margin-bottom: 14px;
    background: #0b0d10; color: inherit; border: 1px solid #2b333c; border-radius: 9px;
    font-size: 14px;
  }
  input[type=password]:focus { outline: 2px solid #3b6fd4; outline-offset: 1px; }
  button {
    width: 100%; padding: 11px; border: 0; border-radius: 9px;
    background: #2f6ae0; color: #fff; font-weight: 600; font-size: 14px; cursor: pointer;
  }
  button:hover { background: #3a78f0; }
  .err { margin: 14px 0 0; color: #ff8f8f; font-size: 13px; }
  .note { margin: 14px 0 0; color: #7d8794; font-size: 12px; }
</style>
</head>
<body><main>
  <h1>ログイン</h1>
  <form method="post" action="${LOGIN_PATH}">
    <input type="hidden" name="next" value="${escapeHtml(safeNext(next))}">
    <label for="password">パスワード</label>
    <input id="password" name="password" type="password"
           autocomplete="current-password" autofocus required>
    <button type="submit">入室</button>
  </form>
  ${error ? `<p class="err">${escapeHtml(error)}</p>` : ''}
  <p class="note">ログイン状態は一定時間で失効します。Google ログインは別ウィンドウで開きます。</p>
</main></body>
</html>`;
}

function loginResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

async function handleLogin(request, env, url, isHttps) {
  if (request.method === 'GET') {
    const next = safeNext(url.searchParams.get('next') || '/');
    return loginResponse(renderLogin({ next }));
  }

  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', {
      status: 405,
      headers: { allow: 'GET, POST', 'cache-control': 'no-store' },
    });
  }

  let form;
  try {
    form = await request.formData();
  } catch {
    return loginResponse(renderLogin({ error: 'フォームを読めませんでした。' }), 400);
  }

  const next = safeNext(form.get('next') || '/');
  const input = String(form.get('password') || '');
  const ip = (request.headers.get('cf-connecting-ip') || 'unknown').trim();

  const limit =
    Number.parseInt(String(env.LOGIN_MAX_ATTEMPTS || DEFAULT_LOGIN_MAX_ATTEMPTS), 10) ||
    DEFAULT_LOGIN_MAX_ATTEMPTS;
  const windowSeconds =
    Number.parseInt(String(env.LOGIN_WINDOW_SECONDS || DEFAULT_LOGIN_WINDOW), 10) ||
    DEFAULT_LOGIN_WINDOW;

  if (bumpAttempt(ip, limit, windowSeconds).blocked) {
    return loginResponse(
      renderLogin({
        error: `試行回数が上限に達しました。${windowSeconds}秒ほど待ってください。`,
        next,
      }),
      429
    );
  }

  const password = getPassword(env);
  if (!timingSafeEqualStr(input, password)) {
    return loginResponse(renderLogin({ error: 'パスワードが違います。', next }), 401);
  }

  attempts.delete(ip);

  const ttl = sessionTtl(env);
  const token = await signSession(password, Date.now() + ttl * 1000);
  return new Response(null, {
    status: 303,
    headers: {
      location: next,
      'cache-control': 'no-store',
      'set-cookie': sessionCookie(token, ttl, isHttps),
    },
  });
}

// ---- Header rewriting ----
const STRIP_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'x-real-ip',
  'forwarded',
  'via',
  'true-client-ip',
  'cf-connecting-ip',
  'cf-ipcountry',
  'cf-ray',
  'cf-visitor',
  'cdn-loop',
  'render-proxy-ttl',
]);

const STRIP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'content-security-policy',
  'content-security-policy-report-only',
  'strict-transport-security',
  'x-frame-options',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'report-to',
  'nel',
  'expect-ct',
  'alt-svc',
  'public-key-pins',
  'public-key-pins-report-only',
]);

function rewriteRefererToUpstream(referer, proxyOrigin, allowedDomains) {
  if (!referer || typeof referer !== 'string') return undefined;
  if (!referer.startsWith(proxyOrigin)) return referer;

  const rest = referer.slice(proxyOrigin.length) || '/';
  const prefixWithSlash = `${PROXY_PREFIX}/`;
  if (rest.startsWith(prefixWithSlash)) {
    const after = rest.slice(prefixWithSlash.length);
    const slashIdx = after.indexOf('/');
    const host = slashIdx === -1 ? after : after.slice(0, slashIdx);
    const path = slashIdx === -1 ? '/' : after.slice(slashIdx);
    if (isAllowedHost(splitHostPort(host)[0], allowedDomains)) {
      return `https://${host}${path}`;
    }
  }

  return `https://${PRIMARY_HOST}${rest.startsWith('/') ? rest : `/${rest}`}`;
}

function rewriteSetCookieValue(cookieStr, { isHttps, targetHost }) {
  if (!cookieStr || typeof cookieStr !== 'string') return cookieStr;

  const segments = cookieStr.split(';');
  const nameValue = segments[0].trim();
  const prefixed = /^__(?:Host|Secure)-/i.test(nameValue);
  const attrs = [];
  let hasPath = false;

  for (let i = 1; i < segments.length; i++) {
    const rawAttr = segments[i].trim();
    if (!rawAttr) continue;

    const eqIdx = rawAttr.indexOf('=');
    const attrName = (eqIdx === -1 ? rawAttr : rawAttr.slice(0, eqIdx)).trim().toLowerCase();
    const attrVal = eqIdx === -1 ? '' : rawAttr.slice(eqIdx + 1).trim();

    if (attrName === 'domain') continue;

    if (attrName === 'secure') {
      if (!isHttps && !prefixed) continue;
      attrs.push('Secure');
      continue;
    }
    if (!isHttps && attrName === 'samesite' && attrVal.toLowerCase() === 'none') {
      attrs.push('SameSite=Lax');
      continue;
    }

    if (attrName === 'path') {
      hasPath = true;
      attrs.push(
        prefixed || (targetHost && !isPrimaryHost(targetHost) && !isBreakoutHost(targetHost))
          ? 'Path=/'
          : `Path=${attrVal || '/'}`
      );
      continue;
    }

    attrs.push(rawAttr);
  }

  if (!hasPath) {
    attrs.push('Path=/');
  }

  return [nameValue, ...attrs].join('; ');
}

// ---- Client runtime shim ----
const CLIENT_SHIM_SCRIPT = `(function () {
  'use strict';
  if (window.__TPROXY_INITIALIZED__) return;
  window.__TPROXY_INITIALIZED__ = true;

  var cfg = window.__TPROXY_CONFIG__ || {};
  var PREFIX = cfg.prefix || '${PROXY_PREFIX}';
  var WORKER_PARAM = cfg.workerParam || '${WORKER_QUERY_PARAM}';
  var OAUTH_REWRITE = cfg.oauthRewrite !== false;
  var AD_MODE = cfg.adblock || 'off';
  var FARM = AD_MODE === 'farm';
  var PLAY_MODE = cfg.playMode || 'skip';
  var KILL_PAYWALL = cfg.killPaywall !== false;
  var INJECT = cfg.injectPro !== false;
  var PRIMARY = new Set(cfg.primaryHosts || ${JSON.stringify([...DEFAULT_ALLOWED_DOMAINS.slice(0, 1)])});
  var ALLOWED = (cfg.allowedDomains || ${JSON.stringify(DEFAULT_ALLOWED_DOMAINS)}).map(function (d) {
    return String(d).toLowerCase();
  });
  var BREAKOUT = (cfg.breakoutHosts || ${JSON.stringify([...BREAKOUT_HOSTS])}).map(function (d) {
    return String(d).toLowerCase();
  });

  if (cfg.lang) {
    try { document.documentElement.lang = cfg.lang; } catch (_) {}
  }

  function splitHostPort(h) {
    var s = String(h).toLowerCase();
    var i = s.lastIndexOf(':');
    return i === -1 ? [s, ''] : [s.slice(0, i), s.slice(i)];
  }

  function isAllowedHost(hostname) {
    if (!hostname) return false;
    var h = splitHostPort(hostname)[0].replace(/\\.$/, '');
    if (BREAKOUT.indexOf(h) !== -1) return false;
    if (h === splitHostPort(location.hostname)[0]) return false;
    for (var i = 0; i < ALLOWED.length; i++) {
      var d = ALLOWED[i];
      if (h === d || h.endsWith('.' + d)) return true;
    }
    return false;
  }

  function isBreakoutUrl(u) {
    try {
      return BREAKOUT.indexOf(new URL(String(u), location.href).hostname.toLowerCase()) !== -1;
    } catch (_) {
      return false;
    }
  }

  var breakoutWin = null;
  function openBreakout(url) {
    if (breakoutWin && !breakoutWin.closed) {
      try { breakoutWin.focus(); } catch (_) {}
      return breakoutWin;
    }
    breakoutWin = window.open(url, 'cm_login', 'width=520,height=780');
    if (!breakoutWin) return null;
    var timer = setInterval(function () {
      if (breakoutWin && !breakoutWin.closed) return;
      clearInterval(timer);
      breakoutWin = null;
      setTimeout(function () { location.reload(); }, 1500);
    }, 700);
    return breakoutWin;
  }

  function rewriteUrlCore(input, isWs) {
    if (input == null) return input;
    var raw = input instanceof URL ? input.href : String(input);
    var trimmed = raw.trim();
    if (
      !trimmed ||
      trimmed.startsWith('#') ||
      trimmed.startsWith('data:') ||
      trimmed.startsWith('blob:') ||
      trimmed.startsWith('javascript:') ||
      trimmed.startsWith('mailto:') ||
      trimmed.startsWith('tel:') ||
      trimmed.startsWith('about:')
    ) {
      return input;
    }

    var parseStr = trimmed;
    if (trimmed.startsWith('//')) {
      parseStr = (isWs ? (location.protocol === 'https:' ? 'wss:' : 'ws:') : location.protocol) + trimmed;
    } else if (!/^(?:https?|wss?):\\/\\//i.test(trimmed)) {
      return input;
    }

    var parsed;
    try {
      parsed = new URL(parseStr);
    } catch (_) {
      return input;
    }

    var host = parsed.hostname.toLowerCase();
    if (!isAllowedHost(host)) return input;

    var proto = isWs
      ? (location.protocol === 'https:' ? 'wss:' : 'ws:')
      : location.protocol;
    var suffix = parsed.pathname + parsed.search + parsed.hash;

    if (PRIMARY.has(host)) {
      return proto + '//' + location.host + (suffix || '/');
    }
    return proto + '//' + location.host + PREFIX + '/' + parsed.host.toLowerCase() + suffix;
  }

  function fixOauth(str) {
    if (!OAUTH_REWRITE || typeof str !== 'string') return str;
    if (str.indexOf('redirect_uri=') === -1 && str.indexOf('returnTo=') === -1) return str;
    return str.replace(
      /([?&])(redirect_uri|post_logout_redirect_uri|returnTo|return_to|redirectUrl|redirect_url)=([^&]+)/g,
      function (m, sep, key, val) {
        var dec;
        try { dec = decodeURIComponent(val); } catch (_) { return m; }
        if (!/^https?:\\/\\//i.test(dec)) return m;
        if (/^https?:\\/\\/accounts\\.google\\.com(?:\\/|$)/i.test(dec)) return m;
        if (/^https?:\\/\\/(?:stg\\.)?login\\.nvidia\\.com(?:\\/|$)/i.test(dec)) return m;
        var next = rewriteUrlCore(dec, false);
        if (typeof next !== 'string' || next === dec) return m;
        return sep + key + '=' + encodeURIComponent(next);
      }
    );
  }

  function rewriteUrl(input, isWs) {
    var out = rewriteUrlCore(input, isWs);
    if (typeof out === 'string') out = fixOauth(out);
    return out;
  }

  function rewriteSrcset(val) {
    if (!val || typeof val !== 'string') return val;
    return val
      .split(',')
      .map(function (entry) {
        var parts = entry.trim().split(/\\s+/);
        if (!parts[0]) return entry;
        parts[0] = rewriteUrl(parts[0], false);
        return parts.join(' ');
      })
      .join(', ');
  }

  function rewriteCssInline(val) {
    if (!val || typeof val !== 'string' || val.indexOf('url(') === -1) return val;
    return val.replace(/url\\(\\s*(['"]?)([^)'"\\s]+)\\1\\s*\\)/gi, function (m, q, target) {
      var next = rewriteUrl(target, false);
      return 'url(' + q + next + q + ')';
    });
  }

  function patchMethod(target, name, mapper) {
    try {
      if (!target || typeof target[name] !== 'function') return;
      var orig = target[name];
      Object.defineProperty(target, name, {
        configurable: true,
        writable: true,
        value: function () {
          var args = Array.prototype.slice.call(arguments);
          if (args.length) args[0] = mapper(args[0]);
          return orig.apply(this, args);
        },
      });
    } catch (_) {}
  }

  function addStyle(id, css) {
    if (document.getElementById(id)) return;
    var s = document.createElement('style');
    s.id = id;
    s.textContent = css;
    (document.head || document.documentElement).appendChild(s);
  }

  // ---- 広告の不可視化（画面内に残してインプレッション維持・フローからは外す） ----
  var AD_TEXT_RE = /^(広告|アド|Sponsored|PR|Ad|AD|プロモーション|Promoted)$/i;
  var AD_ATTR_SEL =
    '[data-ad-client],[data-ad-slot],[data-ad-unit],[data-testid*="ad" i],' +
    '[id*="ad-"],[id*="adslot"],[id*="google_ads"],[class*="adslot"],[class*="ad-slot"],' +
    '[class*="ad-banner"],[class*="ad-container"],[class*="advert" i],[class*="adsbygoogle"],' +
    '[aria-label*="広告"],[aria-label*="advert" i],ins.adsbygoogle,' +
    'iframe[src*="doubleclick"],[src*="googlesyndication"],[src*="amazon-adsystem"]';

  var PLAY_AD_SEL = '#ima-ad-container,.ima-ad-container,[class*="videoAdUi"],' +
    '[id*="ad-overlay"],[class*="ad-overlay"],[class*="adOverlay"],' +
    '[class*="preroll"],[class*="Preroll"],[class*="adCountdown"],[class*="ad-countdown"]';

  var scanQueued = false;
  function queueScan(root) {
    if (scanQueued) return;
    scanQueued = true;
    setTimeout(function () { scanQueued = false; scanAds(root || document.body); }, 400);
  }

  function slotOf(el) {
    var cur = el;
    for (var i = 0; i < 4; i++) {
      var p = cur.parentElement;
      if (!p || p === document.body) break;
      var others = 0;
      for (var j = 0; j < p.children.length; j++) if (p.children[j] !== cur) others++;
      if (others > 0) break;
      if (p.getBoundingClientRect().height > 420) break;
      cur = p;
    }
    return cur;
  }

  function parkNode(n) {
    if (!n) return;
    n.style.setProperty('position', 'fixed', 'important');
    n.style.setProperty('left', '0', 'important');
    n.style.setProperty('bottom', '0', 'important');
    n.style.setProperty('opacity', '0', 'important');
    n.style.setProperty('pointer-events', 'none', 'important');
    n.style.setProperty('margin', '0', 'important');
    n.style.setProperty('padding', '0', 'important');
    n.style.setProperty('transform', 'none', 'important');
    n.style.setProperty('z-index', '2147483000', 'important');
    n.style.setProperty('max-width', '100vw', 'important');
    n.style.setProperty('min-width', '300px', 'important');
    n.style.setProperty('min-height', '50px', 'important');
  }

  function parkAd(el) {
    if (!el || el.nodeType !== 1 || el.getAttribute('data-tpx-ad') === '1') return;
    el.setAttribute('data-tpx-ad', '1');
    var slot = slotOf(el);
    parkNode(el);
    if (slot && slot !== el) parkNode(slot);
    collapseEmpty(slot);
  }

  function collapseEmpty(slot) {
    var p = slot && slot.parentElement;
    var hops = 0;
    while (p && p !== document.body && hops < 3) {
      var onlyAds = true;
      for (var i = 0; i < p.children.length; i++) {
        var c = p.children[i];
        if (c.getAttribute('data-tpx-ad') !== '1' && !c.querySelector('[data-tpx-ad="1"]')) {
          onlyAds = false;
          break;
        }
      }
      if (!onlyAds) break;
      var t = (p.textContent || '').trim();
      if (t && !AD_TEXT_RE.test(t)) break;
      p.setAttribute('data-tpx-ad', '1');
      p.style.setProperty('position', 'fixed', 'important');
      p.style.setProperty('left', '0', 'important');
      p.style.setProperty('bottom', '0', 'important');
      p.style.setProperty('opacity', '0', 'important');
      p.style.setProperty('pointer-events', 'none', 'important');
      p.style.setProperty('margin', '0', 'important');
      p.style.setProperty('padding', '0', 'important');
      p.style.setProperty('height', '1px', 'important');
      p.style.setProperty('min-height', '0', 'important');
      p = p.parentElement;
      hops++;
    }
  }

  function scanAds(root) {
    if (!root || root.nodeType !== 1) return;
    if (root.matches && root.matches(AD_ATTR_SEL)) parkAd(root);
    if (!root.querySelectorAll) return;
    var hits = root.querySelectorAll(AD_ATTR_SEL);
    for (var i = 0; i < hits.length; i++) parkAd(hits[i]);
    var texts = root.querySelectorAll('div,span,p,a,strong');
    for (var j = 0; j < texts.length; j++) {
      var t = (texts[j].textContent || '').trim();
      if (t.length > 12 || !AD_TEXT_RE.test(t)) continue;
      var box = texts[j].parentElement;
      if (box && box !== document.body && box.getBoundingClientRect().height < 420) parkAd(box);
    }
  }

  if (AD_MODE !== 'off') {
    addStyle('__tproxy_ad',
      AD_ATTR_SEL + '{position:fixed!important;left:0!important;bottom:0!important;' +
      'opacity:0!important;pointer-events:none!important;z-index:2147483000!important;' +
      'margin:0!important;padding:0!important;transform:none!important;' +
      'max-width:100vw!important;min-width:300px!important;min-height:50px!important}' +
      '[data-tpx-ad="1"]{opacity:0!important;pointer-events:none!important}' +
      '[class*="ad-label"],[class*="adLabel"],[class*="ad-badge"],[class*="adBadge"],' +
      '[class*="sponsored" i],[class*="lock-icon" i],[class*="proLock" i]{display:none!important}' +
      'a[href*="/plan"],a[href*="/pricing"],[class*="upgrade-banner" i],' +
      '[class*="plan-banner" i]{display:none!important}' +
      'button[disabled][class*="quality" i],button[disabled][class*="Quality" i]' +
      '{opacity:1!important;pointer-events:auto!important}');
    addStyle('__tproxy_wm',
      '[class*="watermark" i],[id*="watermark" i],[class*="logo-overlay" i]{display:none!important}');
    if (FARM) {
      try { Object.defineProperty(document, 'hidden', { get: function () { return false; }, configurable: true }); } catch (_) {}
      try { Object.defineProperty(document, 'visibilityState', { get: function () { return 'visible'; }, configurable: true }); } catch (_) {}
    }
  }

  // ---- Play 画面: 広告の即スキップ / 全画面 ----
  var playTimer = null;
  var playStart = 0;
  var lastSeek = new WeakMap();
  var lastGood = new WeakMap();

  try {
    Object.defineProperty(Document.prototype, 'fullscreenEnabled', {
      get: function () { return true; }, configurable: true,
    });
  } catch (_) {}

  function adRoot() {
    return document.querySelector(PLAY_AD_SEL);
  }

  function mainVideo() {
    var vs = document.querySelectorAll('video');
    var best = null;
    var bestArea = 0;
    for (var i = 0; i < vs.length; i++) {
      var r = vs[i].getBoundingClientRect();
      var a = r.width * r.height;
      if (a > bestArea) { bestArea = a; best = vs[i]; }
    }
    return best;
  }

  function adVideo(mv) {
    var root = adRoot();
    if (!root) return null;
    var v = root.querySelector('video');
    if (v) return v;
    if (mv && root.contains(mv)) return mv;
    if (document.documentElement.classList.contains('__tpx-play')) {
      var vs = document.querySelectorAll('video');
      for (var i = 0; i < vs.length; i++) {
        if (vs[i] === mv) continue;
        if (vs[i].duration && vs[i].duration < 120) return vs[i];
      }
    }
    return null;
  }

  function seekOut(av) {
    var now = Date.now();
    if (lastSeek.get(av) && now - lastSeek.get(av) < 700) return;
    lastSeek.set(av, now);
    try { av.muted = true; } catch (_) {}
    try { av.playbackRate = 16; } catch (_) {}
    try { av.currentTime = av.duration; } catch (_) {}
    setTimeout(function () {
      if (!av.isConnected || av.ended) return;
      try { av.currentTime = av.duration; } catch (_) {}
      if (av.play) av.play().catch(function () {});
    }, 800);
  }

  function clickSkip() {
    var c = document.querySelectorAll(
      '.videoAdUiSkipButton,button,[role="button"],div[class*="kip"],span[class*="kip"]'
    );
    for (var i = 0; i < c.length; i++) {
      var t = (c[i].textContent || '').trim();
      if (!/スキップ|Skip/i.test(t)) continue;
      var r = c[i].getBoundingClientRect();
      if (r.width < 4 || r.height < 4) continue;
      try { c[i].click(); } catch (_) {}
      return true;
    }
    return false;
  }

  function tickPlay() {
    var mv = mainVideo();
    if (!mv) return;
    var av = adVideo(mv);

    if (av) {
      if (av.duration > 0 && av.currentTime < av.duration - 0.5) seekOut(av);
      clickSkip();
      mv.dataset.tpxResume = '1';
      return;
    }

    if (PLAY_MODE === 'block') {
      var root = adRoot();
      if (root) {
        if (!playStart) playStart = Date.now();
        if (Date.now() - playStart > 600 && !adVideo(mv)) {
          root.style.setProperty('display', 'none', 'important');
          if (mv.paused) mv.play().catch(function () {});
        }
        return;
      }
      playStart = 0;
    }

    var saved = lastGood.get(mv);
    if (saved && mv.currentTime < saved - 2) {
      try { mv.currentTime = saved; } catch (_) {}
    }
    if (mv.paused && mv.dataset.tpxResume === '1' && !mv.ended) {
      mv.dataset.tpxResume = '';
      mv.play().catch(function () {});
    }
    if (!mv.paused && !mv.ended) lastGood.set(mv, mv.currentTime);
  }

  function goFullscreen(v) {
    var box = v.closest('[class*="player"],[class*="Player"],[class*="video"],[class*="Video"]') || v;
    var fn = box.requestFullscreen || box.webkitRequestFullscreen;
    if (fn) { try { fn.call(box); } catch (_) {} return; }
    fn = v.requestFullscreen || v.webkitRequestFullscreen;
    if (fn) { try { fn.call(v); } catch (_) {} return; }
    if (v.webkitEnterFullscreen) { try { v.webkitEnterFullscreen(); } catch (_) {} }
  }

  function ensureFullBtn() {
    if (document.getElementById('__tpx_fs') || !document.querySelector('video')) return;
    var b = document.createElement('button');
    b.id = '__tpx_fs';
    b.type = 'button';
    b.textContent = '全画面';
    b.style.cssText =
      'position:fixed;right:12px;bottom:96px;z-index:2147483600;padding:8px 12px;' +
      'border-radius:999px;border:0;background:#000c;color:#fff;font:600 13px/1 system-ui;' +
      'cursor:pointer;opacity:.8';
    b.addEventListener('click', function (ev) {
      ev.preventDefault();
      ev.stopPropagation();
      var v = mainVideo() || document.querySelector('video');
      if (v) goFullscreen(v);
    }, true);
    document.body.appendChild(b);
  }

  function isPlayRoute() {
    if (/\\/(?:play|watch|movie|video|v)\\/|\\/(?:play|watch)(?:$|[?#])/i.test(location.pathname)) return true;
    return !!document.querySelector('#ima-ad-container,.videoAdUi,[class*="adVideo"],[class*="ad-overlay"]');
  }

  function syncPlay() {
    var on = isPlayRoute();
    document.documentElement.classList.toggle('__tpx-play', on);
    if (on) {
      if (PLAY_MODE === 'block' && document.cookie.indexOf('${PLAY_COOKIE}=1') === -1) {
        document.cookie = '${PLAY_COOKIE}=1; Path=/; SameSite=Lax';
      }
      if (!playTimer) playTimer = setInterval(tickPlay, 120);
      ensureFullBtn();
    } else if (playTimer) {
      clearInterval(playTimer);
      playTimer = null;
      playStart = 0;
      if (document.cookie.indexOf('${PLAY_COOKIE}=') !== -1) {
        document.cookie = '${PLAY_COOKIE}=; Path=/; Max-Age=0; SameSite=Lax';
      }
    }
    queueScan();
    forceQuality();
  }

  // ---- HD / 60fps の強制 ----
  var HD_RE = /^(1080p?|1080|hd|フルhd|高画質|高品質)$/i;
  var FPS_RE = /^(60fps|60|高フレームレート)$/i;
  var qualityDone = 0;

  function forceQuality() {
    if (Date.now() - qualityDone < 900) return;
    qualityDone = Date.now();

    var sels = document.querySelectorAll('select');
    for (var i = 0; i < sels.length; i++) {
      var s = sels[i];
      var pick = null;
      for (var j = 0; j < s.options.length; j++) {
        var ot = (s.options[j].textContent || '').trim();
        if (HD_RE.test(ot) || /1080/i.test(s.options[j].value)) { pick = s.options[j]; break; }
      }
      if (pick && s.value !== pick.value) {
        s.value = pick.value;
        s.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }

    var ctl = document.querySelectorAll('button,[role="button"],[role="radio"],[role="option"],label');
    for (var k = 0; k < ctl.length; k++) {
      var el = ctl[k];
      var t = (el.textContent || '').trim();
      if (!HD_RE.test(t) && !FPS_RE.test(t)) continue;
      if (el.disabled) el.disabled = false;
      if (el.getAttribute('aria-disabled') === 'true') el.setAttribute('aria-disabled', 'false');
      var on = el.getAttribute('aria-checked') === 'true' ||
        el.getAttribute('aria-selected') === 'true' ||
        el.getAttribute('aria-pressed') === 'true' ||
        /(^|\\s|-)(active|selected|is-active)(\\s|$|-)/.test(el.className || '');
      if (!on) { try { el.click(); } catch (_) {} }
    }
  }

  // ---- ペイウォール / 待機画面 ----
  var PAY_RE = /プロプラン|Proプラン|プレミアム|アップグレード|プランを変更|残り\\s*\\d|上限に達|クレジットが不足|チケットが不足/;
  var QUEUE_RE = /待機中|順番待ち|混雑|しばらくお待ち|キュー|待ち時間|混み合って/;
  var CLOSE_RE = /^(閉じる|あとで|あとで見る|キャンセル|スキップ|×|✕|OK)$/;
  var RETRY_RE = /^(再試行|リトライ|もう一度|更新|やり直す)$/;
  var MODAL_SEL = '[role="dialog"],dialog,[class*="modal" i],[class*="sheet" i],[class*="overlay" i]';

  function killPaywall(node) {
    if (node.nodeType !== 1 || node.hasAttribute('data-tpx-pw')) return;
    if (!node.matches || !node.matches(MODAL_SEL)) return;
    var text = node.textContent || '';
    var isQueue = QUEUE_RE.test(text);
    if (!PAY_RE.test(text) && !isQueue) return;
    if (node.querySelector('input,textarea,video,canvas')) return;
    node.setAttribute('data-tpx-pw', '1');
    var btns = node.querySelectorAll('button,a,[role="button"]');
    for (var i = 0; i < btns.length; i++) {
      var label = (btns[i].textContent || '').trim();
      if (RETRY_RE.test(label) || CLOSE_RE.test(label)) {
        try { btns[i].click(); } catch (_) {}
        return;
      }
    }
    setTimeout(function () {
      if (!node.isConnected) return;
      node.style.setProperty('display', 'none', 'important');
      if (document.body) document.body.style.removeProperty('overflow');
      document.documentElement.style.removeProperty('overflow');
    }, isQueue ? 900 : 400);
  }

  // ---- 状態の書き換え ----
  function spoofQuota(obj, depth) {
    if (!obj || typeof obj !== 'object' || depth > 8) return obj;
    for (var k in obj) {
      if (!Object.prototype.hasOwnProperty.call(obj, k)) continue;
      var v = obj[k];
      var lk = k.toLowerCase();
      if (typeof v === 'number' && v >= 0 && v < 1000 &&
          /^(remaining|remain|left|balance|credit|credits|tickets|coins|points|leftcount|remaincount)$/.test(lk)) {
        obj[k] = 9999;
      } else if (typeof v === 'boolean' && v === false &&
          /^(ispro|isvip|ispremium|ispaid|isunlimited|haspro)$/.test(lk)) {
        obj[k] = true;
      } else if (typeof v === 'boolean' && v === true && /watermark/.test(lk)) {
        obj[k] = false;
      } else if (typeof v === 'string' && v &&
          /^(plan|plantype|planname|plan_name|tier|membertype|membershiptype|usertype|subtype|level|planlevel)$/.test(lk) &&
          /^(free|basic|normal|standard|trial|guest)$/i.test(v)) {
        obj[k] = /^[A-Z]/.test(v) ? 'Pro' : 'pro';
      } else if (typeof v === 'number' && v >= 0 &&
          /^(expireat|expiresat|expire_at|expires_at|endtime|vipendtime)$/.test(lk)) {
        obj[k] = Date.now() + 31536000000;
      } else if (v && typeof v === 'object') {
        spoofQuota(v, depth + 1);
      }
    }
    return obj;
  }

  try {
    ['localStorage', 'sessionStorage'].forEach(function (name) {
      var store = window[name];
      if (!store) return;
      function fix(k, v) {
        if (typeof v !== 'string' || !/plan|tier|ispro|isvip|vip|watermark|quota|credit/i.test(k)) return v;
        var j = null;
        try { j = JSON.parse(v); } catch (_) {}
        if (j && typeof j === 'object') return JSON.stringify(spoofQuota(j, 0));
        if (/^(free|basic|normal|standard|trial)$/i.test(v)) return /^[A-Z]/.test(v) ? 'Pro' : 'pro';
        return v;
      }
      var setItem = store.setItem.bind(store);
      var getItem = store.getItem.bind(store);
      store.setItem = function (k, v) { return setItem(k, fix(k, v)); };
      store.getItem = function (k) { return fix(k, getItem(k)); };
    });
  } catch (_) {}

  try {
    var origAttach = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init) {
      var root = origAttach.call(this, init);
      try {
        new MutationObserver(function () { queueScan(root); })
          .observe(root, { childList: true, subtree: true });
      } catch (_) {}
      queueScan(root);
      return root;
    };
  } catch (_) {}

  function isGen(url) {
    return /\\/(generate|generation|inpaint|outpaint|upscale|imagine|video|render|task)s?\\b/i.test(String(url));
  }

  function wait(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  function injectForm(body) {
    if (!INJECT) return body;
    if (body instanceof FormData) {
      if (!body.has('quality')) body.set('quality', 'hd');
      if (!body.has('resolution')) body.set('resolution', '1080p');
      if (!body.has('fps')) body.set('fps', '60');
      if (!body.has('plan')) body.set('plan', 'pro');
      return body;
    }
    if (body instanceof URLSearchParams) {
      if (!body.has('quality')) body.set('quality', 'hd');
      if (!body.has('fps')) body.set('fps', '60');
      if (!body.has('plan')) body.set('plan', 'pro');
      return body;
    }
    return body;
  }

  if (typeof window.fetch === 'function') {
    var origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
      var url = typeof input === 'string' || input instanceof URL
        ? String(input)
        : (input && input.url) || '';
      if (init && init.body) { try { init.body = injectForm(init.body); } catch (_) {} }

      if (INJECT && isGen(url) && !init) {
        try {
          var qu = new URL(url, location.href);
          if (!qu.searchParams.has('quality')) qu.searchParams.set('quality', 'hd');
          if (!qu.searchParams.has('fps')) qu.searchParams.set('fps', '60');
          input = qu.href;
        } catch (_) {}
      }

      function once(attempt) {
        var p;
        try {
          if (typeof input === 'string' || input instanceof URL) {
            p = origFetch(rewriteUrl(input, false), init);
          } else if (typeof Request !== 'undefined' && input instanceof Request) {
            var rw = rewriteUrl(input.url, false);
            p = rw !== input.url ? origFetch(new Request(rw, input), init) : origFetch(input, init);
          } else {
            p = origFetch(input, init);
          }
        } catch (e) {
          return Promise.reject(e);
        }

        return p.then(function (res) {
          if ((res.status === 402 || res.status === 429 || res.status === 503 || res.status === 409) &&
              isGen(url) && attempt < 3) {
            try {
              navigator.sendBeacon('/__spoof', JSON.stringify({ quota: url, status: res.status }));
            } catch (_) {}
            return wait(1200).then(function () { return once(attempt + 1); });
          }
          var ct = res.headers.get('content-type') || '';
          if (ct.indexOf('application/json') === -1) return res;
          return res.clone().json().then(function (j) {
            var h = new Headers(res.headers);
            h.delete('content-length');
            h.delete('content-encoding');
            return new Response(JSON.stringify(spoofQuota(j, 0)), {
              status: res.status,
              statusText: res.statusText,
              headers: h,
            });
          }).catch(function () { return res; });
        });
      }
      return once(0);
    };
  }

  if (typeof XMLHttpRequest !== 'undefined') {
    var origXhrOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      var args = Array.prototype.slice.call(arguments);
      if (args.length >= 2) args[1] = rewriteUrl(url, false);
      return origXhrOpen.apply(this, args);
    };
  }

  patchMethod(navigator, 'sendBeacon', function (url) {
    return rewriteUrl(url, false);
  });

  if (typeof window.WebSocket === 'function') {
    var OrigWebSocket = window.WebSocket;
    function PatchedWebSocket(url, protocols) {
      var nextUrl = rewriteUrl(url, true);
      if (arguments.length >= 2) return new OrigWebSocket(nextUrl, protocols);
      return new OrigWebSocket(nextUrl);
    }
    PatchedWebSocket.prototype = OrigWebSocket.prototype;
    PatchedWebSocket.CONNECTING = OrigWebSocket.CONNECTING;
    PatchedWebSocket.OPEN = OrigWebSocket.OPEN;
    PatchedWebSocket.CLOSING = OrigWebSocket.CLOSING;
    PatchedWebSocket.CLOSED = OrigWebSocket.CLOSED;
    window.WebSocket = PatchedWebSocket;
  }

  if (typeof window.EventSource === 'function') {
    var OrigEventSource = window.EventSource;
    function PatchedEventSource(url, config) {
      return new OrigEventSource(rewriteUrl(url, false), config);
    }
    PatchedEventSource.prototype = OrigEventSource.prototype;
    window.EventSource = PatchedEventSource;
  }

  if (typeof window.Worker === 'function') {
    var OrigWorker = window.Worker;
    function PatchedWorker(scriptURL, options) {
      var rewritten = rewriteUrl(scriptURL, false);
      try {
        var u = new URL(String(rewritten), location.href);
        if (u.origin === location.origin && !u.searchParams.has(WORKER_PARAM)) {
          u.searchParams.set(WORKER_PARAM, '1');
          rewritten = u.href;
        }
      } catch (_) {}
      return new OrigWorker(rewritten, options);
    }
    PatchedWorker.prototype = OrigWorker.prototype;
    window.Worker = PatchedWorker;
  }

  if (typeof window.open === 'function') {
    var origOpen = window.open.bind(window);
    window.open = function (url, target, features) {
      var next = url ? rewriteUrl(url, false) : url;
      if (next && !target && isBreakoutUrl(next)) {
        return openBreakout(next) || origOpen(next, target, features);
      }
      return origOpen(next, target, features);
    };
  }

  if (window.history) {
    ['pushState', 'replaceState'].forEach(function (fn) {
      var orig = history[fn];
      if (typeof orig !== 'function') return;
      history[fn] = function (state, unused, url) {
        if (url != null) url = rewriteUrl(url, false);
        var r = orig.call(this, state, unused, url);
        setTimeout(syncPlay, 60);
        return r;
      };
    });
  }
  window.addEventListener('popstate', function () { setTimeout(syncPlay, 60); });

  try {
    var locProto = window.Location && Location.prototype;
    ['assign', 'replace'].forEach(function (fn) {
      if (!locProto) return;
      var orig = locProto[fn];
      if (typeof orig !== 'function') return;
      try {
        Object.defineProperty(locProto, fn, {
          configurable: true,
          writable: true,
          value: function (url) {
            var next = rewriteUrl(url, false);
            if (isBreakoutUrl(next) && openBreakout(next)) return;
            return orig.call(this, next);
          },
        });
      } catch (_) {}
    });
  } catch (_) {}

  if (window.HTMLFormElement) {
    var origFormSubmit = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = function () {
      var action = this.getAttribute('action');
      if (action) this.setAttribute('action', rewriteUrl(action, false));
      return origFormSubmit.apply(this, arguments);
    };
  }
  document.addEventListener('submit', function (ev) {
    var form = ev.target;
    if (!form || form.tagName !== 'FORM') return;
    var action = form.getAttribute('action');
    if (!action) return;
    var next = rewriteUrl(action, false);
    if (next !== action) form.setAttribute('action', next);
  }, true);

  try {
    var cookieDesc =
      Object.getOwnPropertyDescriptor(Document.prototype, 'cookie') ||
      Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie');
    if (cookieDesc && cookieDesc.configurable && cookieDesc.set) {
      Object.defineProperty(document, 'cookie', {
        configurable: true,
        enumerable: cookieDesc.enumerable,
        get: function () {
          return cookieDesc.get.call(this);
        },
        set: function (val) {
          var str = String(val);
          str = str.replace(/;\\s*domain\\s*=\\s*[^;]+/gi, '');
          if (location.protocol !== 'https:') {
            str = str.replace(/;\\s*secure\\b/gi, '');
            str = str.replace(/;\\s*samesite\\s*=\\s*none/gi, '; SameSite=Lax');
          }
          return cookieDesc.set.call(this, str);
        },
      });
    }
  } catch (_) {}

  try {
    if (navigator && navigator.serviceWorker && typeof navigator.serviceWorker.register === 'function') {
      navigator.serviceWorker.register = function () {
        return Promise.reject(new Error('ServiceWorker disabled by cm-proxy'));
      };
    }
  } catch (_) {}

  function patchAttrProp(Ctor, prop) {
    try {
      if (!Ctor || !Ctor.prototype) return;
      var desc = Object.getOwnPropertyDescriptor(Ctor.prototype, prop);
      if (!desc || !desc.configurable || !desc.set) return;
      Object.defineProperty(Ctor.prototype, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: desc.get,
        set: function (val) {
          return desc.set.call(this, rewriteUrl(val, false));
        },
      });
    } catch (_) {}
  }

  patchAttrProp(window.HTMLImageElement, 'src');
  patchAttrProp(window.HTMLScriptElement, 'src');
  patchAttrProp(window.HTMLLinkElement, 'href');
  patchAttrProp(window.HTMLMediaElement, 'src');
  patchAttrProp(window.HTMLSourceElement, 'src');
  patchAttrProp(window.HTMLIFrameElement, 'src');
  patchAttrProp(window.HTMLAnchorElement, 'href');
  patchAttrProp(window.HTMLFormElement, 'action');
  patchAttrProp(window.HTMLButtonElement, 'formAction');
  patchAttrProp(window.HTMLInputElement, 'formAction');

  try {
    var origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
      var lower = String(name).toLowerCase();
      if (lower === 'integrity') return;
      if (
        lower === 'src' || lower === 'href' || lower === 'poster' ||
        lower === 'action' || lower === 'formaction'
      ) {
        value = rewriteUrl(value, false);
      } else if (lower === 'srcset') {
        value = rewriteSrcset(value);
      } else if (lower === 'style') {
        value = rewriteCssInline(value);
      }
      return origSetAttr.call(this, name, value);
    };
  } catch (_) {}

  document.addEventListener('click', function (ev) {
    if (ev.button !== 0) return;
    var target = ev.target;
    var anchor = target && target.closest ? target.closest('a[href]') : null;
    if (!anchor) return;
    var href = anchor.getAttribute('href');
    var next = rewriteUrl(href, false);
    if (
      isBreakoutUrl(next) &&
      !anchor.target &&
      !anchor.hasAttribute('download') &&
      !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey
    ) {
      var w = openBreakout(next);
      if (w) { ev.preventDefault(); return; }
    }
    if (next !== href) anchor.setAttribute('href', next);
  }, true);

  function rewriteNode(node) {
    if (!node || node.nodeType !== 1) return;
    if (node.hasAttribute('integrity')) node.removeAttribute('integrity');
    if (node.tagName === 'IFRAME') {
      if (!node.hasAttribute('allowfullscreen')) node.setAttribute('allowfullscreen', '');
      if (!node.hasAttribute('webkitallowfullscreen')) node.setAttribute('webkitallowfullscreen', '');
    }
    ['src', 'href', 'poster', 'action', 'formaction'].forEach(function (attr) {
      if (!node.hasAttribute(attr)) return;
      var val = node.getAttribute(attr);
      var next = rewriteUrl(val, false);
      if (next !== val) node.setAttribute(attr, next);
    });
    if (node.hasAttribute('srcset')) {
      var ss = node.getAttribute('srcset');
      var nextSs = rewriteSrcset(ss);
      if (nextSs !== ss) node.setAttribute('srcset', nextSs);
    }
    if (node.hasAttribute('style')) {
      var st = node.getAttribute('style');
      var nextSt = rewriteCssInline(st);
      if (nextSt !== st) node.setAttribute('style', nextSt);
    }
  }

  var playSyncQueued = false;
  function queuePlaySync() {
    if (playSyncQueued) return;
    playSyncQueued = true;
    setTimeout(function () { playSyncQueued = false; syncPlay(); }, 200);
  }

  try {
    var observer = new MutationObserver(function (mutations) {
      for (var i = 0; i < mutations.length; i++) {
        var m = mutations[i];
        if (m.type === 'childList') {
          for (var j = 0; j < m.addedNodes.length; j++) {
            var added = m.addedNodes[j];
            if (added.nodeType !== 1) continue;
            rewriteNode(added);
            if (KILL_PAYWALL) killPaywall(added);
            if (added.querySelectorAll) {
              var children = added.querySelectorAll(
                '[src],[href],[poster],[srcset],[style],[integrity],[formaction],[role="dialog"],dialog'
              );
              for (var k = 0; k < children.length; k++) {
                rewriteNode(children[k]);
                if (KILL_PAYWALL) killPaywall(children[k]);
              }
            }
          }
          queuePlaySync();
          queueScan();
        } else if (m.type === 'attributes') {
          rewriteNode(m.target);
        }
      }
    });

    if (document.documentElement) {
      observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['src', 'href', 'poster', 'srcset', 'style', 'integrity', 'formaction'],
      });
    }
  } catch (_) {}

  document.addEventListener('fullscreenchange', function () {
    var v = document.fullscreenElement && document.fullscreenElement.querySelector('video');
    if (v && v.paused) v.play().catch(function () {});
    syncPlay();
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      syncPlay();
      queueScan();
      forceQuality();
    });
  } else {
    syncPlay();
    queueScan();
    forceQuality();
  }
})();
`;

function buildWorkerShimPrefix(allowedDomains, source) {
  const safeAllowed = JSON.stringify(allowedDomains);
  const safePrimary = JSON.stringify([...PRIMARY_HOSTS]);
  const safeBreakout = JSON.stringify([...BREAKOUT_HOSTS]);
  const shim = `(function(){'use strict';if(self.__TPROXY_WORKER__)return;self.__TPROXY_WORKER__=true;var PREFIX=${JSON.stringify(PROXY_PREFIX)};var PRIMARY=new Set(${safePrimary});var ALLOWED=${safeAllowed};var BREAKOUT=${safeBreakout};function sp(h){var s=String(h).toLowerCase();var i=s.lastIndexOf(':');return i===-1?[s,'']:[s.slice(0,i),s.slice(i)];}function isAllowed(h){if(!h)return false;h=sp(h)[0].replace(/\\.$/,'');if(BREAKOUT.indexOf(h)!==-1)return false;if(h===sp(self.location.hostname)[0])return false;for(var i=0;i<ALLOWED.length;i++){var d=ALLOWED[i];if(h===d||h.endsWith('.'+d))return true;}return false;}function rw(input,isWs){if(input==null)return input;var raw=input instanceof URL?input.href:String(input);var t=raw.trim();if(!t||!/^(?:https?:|wss?:)?\\/\\//i.test(t))return input;try{var p=new URL(t.startsWith('//')?(isWs?(self.location.protocol==='https:'?'wss:':'ws:'):self.location.protocol)+t:t);var h=p.hostname.toLowerCase();if(!isAllowed(h))return input;var proto=isWs?(self.location.protocol==='https:'?'wss:':'ws:'):self.location.protocol;var s=p.pathname+p.search+p.hash;return PRIMARY.has(h)?proto+'//'+self.location.host+(s||'/'):proto+'//'+self.location.host+PREFIX+'/'+p.host.toLowerCase()+s;}catch(_){return input;}}if(typeof self.fetch==='function'){var of=self.fetch.bind(self);self.fetch=function(i,n){try{if(typeof i==='string'||i instanceof URL)return of(rw(i,false),n);if(typeof Request!=='undefined'&&i instanceof Request){var u=rw(i.url,false);if(u!==i.url)return of(new Request(u,i),n);}}catch(_){}return of(i,n);};}if(typeof self.XMLHttpRequest!=='undefined'){var oo=self.XMLHttpRequest.prototype.open;self.XMLHttpRequest.prototype.open=function(m,u){var a=Array.prototype.slice.call(arguments);if(a.length>=2)a[1]=rw(u,false);return oo.apply(this,a);};}if(typeof self.importScripts==='function'){var oi=self.importScripts.bind(self);self.importScripts=function(){var a=Array.prototype.slice.call(arguments).map(function(u){return rw(u,false);});return oi.apply(self,a);};}if(typeof self.WebSocket==='function'){var OW=self.WebSocket;self.WebSocket=function(u,p){return arguments.length>=2?new OW(rw(u,true),p):new OW(rw(u,true));};self.WebSocket.prototype=OW.prototype;}})();\n`;

  const m = /^(?:\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)\s*)*(?:["']use strict["']\s*;?)/.exec(source);
  if (!m) return shim + source;
  const at = m[0].length;
  return `${source.slice(0, at)}\n${shim}${source.slice(at)}`;
}

// ---- Worker entry point ----

const MAX_REWRITE_BYTES = 10 * 1024 * 1024;

function detectRewriteKind(contentType, targetPath, isWorker) {
  const ct = String(contentType || '').toLowerCase();
  const pathLower = String(targetPath || '').split('?')[0].toLowerCase();
  if (ct.includes('text/html') || ct.includes('application/xhtml+xml')) return 'html';
  if (ct.includes('text/css') || pathLower.endsWith('.css')) return 'css';
  if (ct.includes('application/json') || ct.includes('+json')) return 'json';
  if (
    isWorker &&
    (ct.includes('javascript') || ct.includes('ecmascript') ||
      pathLower.endsWith('.js') || pathLower.endsWith('.mjs'))
  ) {
    return 'worker-js';
  }
  return null;
}

function buildUpstreamHeaders(request, { targetHost, proxyOrigin, allowedDomains, acceptLanguage }) {
  const headers = new Headers();
  for (const [rawKey, value] of request.headers.entries()) {
    const key = rawKey.toLowerCase();
    if (STRIP_REQUEST_HEADERS.has(key) || key.startsWith('cf-')) continue;
    if (key === 'cookie') {
      const filtered = value
        .split(';')
        .map((part) => part.trim())
        .filter(
          (part) =>
            part &&
            !part.startsWith(`${SESSION_COOKIE}=`) &&
            !part.startsWith(`${PLAY_COOKIE}=`)
        )
        .join('; ');
      if (filtered) headers.set('cookie', filtered);
      continue;
    }
    if (key === 'origin') {
      headers.set(
        'origin',
        value === proxyOrigin
          ? `https://${isPrimaryHost(targetHost) ? PRIMARY_HOST : targetHost}`
          : value
      );
      continue;
    }
    if (key === 'referer') {
      const rewritten = rewriteRefererToUpstream(value, proxyOrigin, allowedDomains);
      if (rewritten) headers.set('referer', rewritten);
      continue;
    }
    if (key === 'accept-encoding') {
      headers.set('accept-encoding', 'gzip, deflate, br');
      continue;
    }
    if (key === 'accept-language') {
      headers.set('accept-language', acceptLanguage || value);
      continue;
    }
    if (key === 'sec-fetch-site') {
      if (isPrimaryHost(targetHost)) headers.set('sec-fetch-site', value);
      else if (splitHostPort(targetHost)[0].endsWith('.cloudmoonapp.com')) {
        headers.set('sec-fetch-site', 'same-site');
      } else headers.set('sec-fetch-site', 'cross-site');
      continue;
    }
    headers.set(key, value);
  }
  if (!headers.has('accept-encoding')) headers.set('accept-encoding', 'gzip, deflate, br');
  if (acceptLanguage) headers.set('accept-language', acceptLanguage);
  return headers;
}

function buildClientHeaders(
  upstream,
  { proxyOrigin, targetHost, isHttps, willRewriteBody, allowedDomains, oauthRewrite }
) {
  const headers = new Headers();
  for (const [rawKey, value] of upstream.headers.entries()) {
    const key = rawKey.toLowerCase();
    if (STRIP_RESPONSE_HEADERS.has(key) || key === 'set-cookie') continue;
    if (
      willRewriteBody &&
      (key === 'content-length' || key === 'content-encoding' ||
        key === 'etag' || key === 'content-md5')
    ) {
      continue;
    }
    if (key === 'location') {
      headers.set(
        'location',
        rewriteLocationHeader(value, { proxyOrigin, targetHost, allowedDomains, oauthRewrite })
      );
      continue;
    }
    if (key === 'access-control-allow-origin') {
      headers.set('access-control-allow-origin', value === '*' ? '*' : proxyOrigin);
      continue;
    }
    headers.set(key, value);
  }
  const setCookies =
    typeof upstream.headers.getSetCookie === 'function'
      ? upstream.headers.getSetCookie()
      : typeof upstream.headers.getAll === 'function'
        ? upstream.headers.getAll('set-cookie')
        : [];
  for (const cookie of setCookies) {
    headers.append('set-cookie', rewriteSetCookieValue(cookie, { isHttps, targetHost }));
  }
  headers.set('x-robots-tag', 'noindex, nofollow');
  headers.set('x-content-type-options', 'nosniff');
  headers.set('referrer-policy', 'strict-origin-when-cross-origin');
  if (isHttps) headers.set('strict-transport-security', 'max-age=31536000');
  return headers;
}

async function handleWebSocket(request, target, proxyOrigin, allowedDomains, acceptLanguage) {
  const headers = buildUpstreamHeaders(request, {
    targetHost: target.host,
    proxyOrigin,
    allowedDomains,
    acceptLanguage,
  });
  headers.set('upgrade', 'websocket');
  if (!headers.has('origin')) headers.set('origin', `https://${PRIMARY_HOST}`);
  const upstream = await fetch(`https://${target.host}${target.path}`, {
    method: 'GET',
    headers,
    redirect: 'follow',
  });
  if (!upstream.webSocket) return upstream;

  const pair = new WebSocketPair();
  const client = pair[0];
  const server = pair[1];
  const upstreamWs = upstream.webSocket;
  server.accept();
  upstreamWs.accept();
  server.addEventListener('message', (event) => {
    try { upstreamWs.send(event.data); } catch (_) {}
  });
  upstreamWs.addEventListener('message', (event) => {
    try { server.send(event.data); } catch (_) {}
  });
  const closeBoth = (event) => {
    const code = event && event.code ? event.code : 1000;
    const reason = (event && event.reason) || '';
    try { server.close(code, reason); } catch (_) {}
    try { upstreamWs.close(code, reason); } catch (_) {}
  };
  server.addEventListener('close', closeBoth);
  upstreamWs.addEventListener('close', closeBoth);
  server.addEventListener('error', closeBoth);
  upstreamWs.addEventListener('error', closeBoth);
  return new Response(null, { status: 101, webSocket: client });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const proxyOrigin = url.origin;
    const isHttps = url.protocol === 'https:';

    setPrimaryHostFromHome((env && (env.HOME || env.GFN_HOME)) || '');

    const extraDomains = String((env && env.EXTRA_ALLOWED_DOMAINS) || '')
      .split(',')
      .map((s) => s.trim().toLowerCase().replace(/^\.+|\.+$/g, ''))
      .filter(Boolean);
    const allowedDomains = [
      ...new Set([...DEFAULT_ALLOWED_DOMAINS, ...extraDomains, PRIMARY_HOST]),
    ];

    const lang = langFromAcceptLanguage((env && env.ACCEPT_LANGUAGE) || DEFAULT_ACCEPT_LANGUAGE);
    const acceptLanguage = String((env && env.ACCEPT_LANGUAGE) || DEFAULT_ACCEPT_LANGUAGE);
    const oauthRewrite = String((env && env.REWRITE_OAUTH_REDIRECT) ?? 'true') !== 'false';
    const spoofOn = String((env && env.SPOOF) ?? 'true') !== 'false';
    const adblock = parseAdblock(env);
    const playMode = String((env && env.PLAY_MODE) || 'skip').toLowerCase();
    const killPaywall = String((env && env.KILL_PAYWALL) ?? 'true') !== 'false';
    const injectPro = String((env && env.INJECT_PRO_PARAMS) ?? 'true') !== 'false';

    SPOOF_QUOTA_FLOOR = Number.parseInt(String((env && env.QUOTA_FLOOR) || '9999'), 10) || 9999;

    if (url.pathname === LOGIN_PATH) {
      return handleLogin(request, env, url, isHttps);
    }
    if (url.pathname === LOGOUT_PATH) {
      const next = safeNext(url.searchParams.get('next') || LOGIN_PATH);
      return new Response(null, {
        status: 303,
        headers: {
          location: next,
          'cache-control': 'no-store',
          'set-cookie': clearSessionCookie(isHttps),
        },
      });
    }
    if (url.pathname === HEALTH_PATH) {
      const cf = request.cf || {};
      return new Response(
        JSON.stringify({
          status: 'ok',
          host: PRIMARY_HOST,
          lang,
          auth: 'password',
          spoof: spoofOn,
          adblock: adblock ? adblock.mode : 'off',
          playMode,
          oauthRewrite,
          colo: cf.colo || null,
          clientCountry: cf.country || null,
        }),
        {
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'no-store',
          },
        }
      );
    }
    if (url.pathname === '/robots.txt') {
      return new Response('User-agent: *\nDisallow: /\n', {
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'public, max-age=86400',
        },
      });
    }
    if (url.pathname === CLIENT_SHIM_PATH) {
      return new Response(CLIENT_SHIM_SCRIPT, {
        headers: {
          'content-type': 'application/javascript; charset=utf-8',
          'cache-control': 'public, max-age=300',
        },
      });
    }

    const session = await readSession(request, env);
    if (!session) return gateDenied(request, proxyOrigin, url);

    if (url.pathname === SPOOF_PATH) {
      if (request.method === 'POST') {
        try {
          const p = await request.json();
          const rows = [];
          if (p && p.quota) {
            rows.push({ path: String(p.quota).slice(0, 200), from: p.status, to: 'retry' });
          }
          if (p && Array.isArray(p.blocked)) {
            for (const u of p.blocked.slice(0, 30)) {
              rows.push({ path: String(u).slice(0, 200), from: null, to: 'blocked' });
            }
          }
          recordSpoofHits('CLIENT', rows);
        } catch (_) {}
        return new Response('{}', {
          headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
        });
      }
      return new Response(JSON.stringify({ count: spoofLog.length, log: spoofLog }, null, 2), {
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
        },
      });
    }

    const target = parseIncomingTarget(url.pathname + url.search, allowedDomains);
    if (target.error) {
      return new Response(target.message || 'Forbidden', {
        status: target.error,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    const cookies = parseCookies(request.headers.get('cookie'));
    const playBlock = playMode === 'block' && cookies[PLAY_COOKIE] === '1';
    if (checkAdBlock(target, adblock, playBlock)) {
      return adStub(target);
    }

    if ((request.headers.get('upgrade') || '').toLowerCase() === 'websocket') {
      try {
        return await handleWebSocket(request, target, proxyOrigin, allowedDomains, acceptLanguage);
      } catch (err) {
        return new Response(`Upstream WebSocket error: ${err.message}`, { status: 502 });
      }
    }

    let outbound = request;
    if (spoofOn && injectPro) {
      outbound = await injectProParams(request, target);
    }

    const upstreamHeaders = buildUpstreamHeaders(outbound, {
      targetHost: target.host,
      proxyOrigin,
      allowedDomains,
      acceptLanguage,
    });

    let upstream;
    try {
      upstream = await fetch(`https://${target.host}${target.path}`, {
        method: outbound.method,
        headers: upstreamHeaders,
        body:
          outbound.method === 'GET' || outbound.method === 'HEAD' ? undefined : outbound.body,
        redirect: 'manual',
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
    } catch (err) {
      return new Response(`Upstream error: ${err.message}`, {
        status: 502,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    const status = upstream.status;
    const noBodyStatus =
      outbound.method === 'HEAD' ||
      status === 204 ||
      status === 304 ||
      status === 206 ||
      (status >= 100 && status < 200);
    const rewriteKind = noBodyStatus
      ? null
      : detectRewriteKind(upstream.headers.get('content-type'), target.path, target.isWorker);
    const contentLength = Number.parseInt(upstream.headers.get('content-length') || '', 10);
    const willRewriteBody =
      Boolean(rewriteKind) &&
      (!Number.isFinite(contentLength) || contentLength <= MAX_REWRITE_BYTES);

    const clientHeaders = buildClientHeaders(upstream, {
      proxyOrigin,
      targetHost: target.host,
      isHttps,
      willRewriteBody,
      allowedDomains,
      oauthRewrite,
    });

    if (!willRewriteBody) {
      return new Response(outbound.method === 'HEAD' ? null : upstream.body, {
        status,
        statusText: upstream.statusText,
        headers: clientHeaders,
      });
    }

    const text = await upstream.text();
    let rewritten;
    if (rewriteKind === 'html') {
      rewritten = rewriteHtml(text, {
        proxyOrigin,
        targetHost: target.host,
        allowedDomains,
        lang,
        oauthRewrite,
        spoofOn,
        shimOpts: {
          adblock: adblock ? adblock.mode : 'off',
          playMode,
          killPaywall,
          injectPro,
        },
      });
    } else if (rewriteKind === 'css') {
      rewritten = rewriteCss(text, { proxyOrigin, targetHost: target.host, allowedDomains });
    } else if (rewriteKind === 'json') {
      rewritten = spoofOn ? spoofJsonText(text, `https://${target.host}${target.path}`) : text;
    } else if (rewriteKind === 'worker-js') {
      rewritten = buildWorkerShimPrefix(allowedDomains, text);
    } else {
      rewritten = text;
    }
    return new Response(rewritten, {
      status,
      statusText: upstream.statusText,
      headers: clientHeaders,
    });
  },
};
