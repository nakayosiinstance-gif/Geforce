// CloudMoon reverse proxy — single-file Cloudflare Worker.
//
// Access gate: 共通パスワード (PASSWORD, 既定 Hayabo1123)。
// 成功すると HMAC 署名付きトークンが HttpOnly セッション Cookie に入る。KV 不要。
//
// Spoof: 上流の JSON 応答から plan / isPro / fps / 期限系のフィールドを見つけて
// Pro 相当に書き換える。当たったパスは /__spoof にリングバッファで残るので、
// 実際のスキーマに合わせて SPOOF_* を調整する。
//
// Google OAuth: redirect_uri は登録値と照合されるので書き換えない。
// accounts.google.com は BREAKOUT で実ホストのまま流す。
//
// Deploy: wrangler deploy, then open https://<worker>.workers.dev/

const PROXY_PREFIX = '/__proxy';
const CLIENT_SHIM_PATH = '/__tproxy_client.js';
const HEALTH_PATH = '/__health';
const SPOOF_PATH = '/__spoof';
const LOGIN_PATH = '/__login';
const LOGOUT_PATH = '/__logout';
const WORKER_QUERY_PARAM = '__tproxy_worker';
const SESSION_COOKIE = '__tproxy_session';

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

let PRIMARY_HOST = DEFAULT_PRIMARY_HOST;
let PRIMARY_HOSTS = new Set([DEFAULT_PRIMARY_HOST]);

function langFromAcceptLanguage(acceptLanguage) {
  const first = String(acceptLanguage || '').split(',')[0].trim();
  const base = first.split(/[-;]/)[0].toLowerCase();
  return /^[a-z]{2}$/.test(base) ? base : 'ja';
}

// ---- URL rewriting ----
const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function normalizeHostname(host) {
  if (!host || typeof host !== 'string') return '';
  return host.trim().toLowerCase().replace(/\.$/, '');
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
  return PRIMARY_HOSTS.has(normalizeHostname(hostname));
}

function isBreakoutHost(hostname) {
  return BREAKOUT_HOSTS.has(normalizeHostname(hostname));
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

    const normalizedHost = normalizeHostname(hostPart);
    if (!isAllowedHost(normalizedHost, allowedDomains)) {
      return { error: 403, message: `Host not allowed: ${hostPart}` };
    }

    return {
      host: normalizedHost,
      path: targetPath,
      isPrimary: isPrimaryHost(normalizedHost),
      isWorker,
    };
  }

  return {
    host: PRIMARY_HOST,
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

  if (protocolRelative && relative) {
    return `${PROXY_PREFIX}/${hostname}${suffix}`;
  }

  return `${originPrefix}${PROXY_PREFIX}/${hostname}${suffix}`;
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

function buildShimTags(allowedDomains, lang, oauthRewrite) {
  const clientConfig = {
    prefix: PROXY_PREFIX,
    primaryHosts: [...PRIMARY_HOSTS],
    allowedDomains,
    breakoutHosts: [...BREAKOUT_HOSTS],
    workerParam: WORKER_QUERY_PARAM,
    lang,
    oauthRewrite,
  };
  const safeJson = JSON.stringify(clientConfig).replace(/</g, '\\u003c');
  return `<script>window.__TPROXY_CONFIG__=${safeJson};</script><script src="${CLIENT_SHIM_PATH}"></script>`;
}

const ABS_URL_RE = /https?:\/\/([a-z0-9.-]+)(?=\/|["'\s<>),\\]|$)/gi;
const ESCAPED_ABS_URL_RE = /https?:\\\/\\\/([a-z0-9.-]+)(?=\\\/|["'\s<>),]|$)/gi;
const PROTO_REL_ATTR_RE =
  /(\b(?:src|href|poster|action|content)\s*=\s*["'])\/\/([a-z0-9.-]+)(\/[^"']*)?(["'])/gi;
const META_CSP_RE =
  /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy(?:-report-only)?["']?[^>]*>/gi;
const INTEGRITY_ATTR_RE =
  /(<(?:script|link)\b[^>]*?)\s+integrity\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
const HTML_LANG_RE = /(<html\b[^>]*\slang\s*=\s*["'])[^"']*(["'])/i;
const BASE_HREF_RE = /(<base\b[^>]*\bhref\s*=\s*["'])([^"']*)(["'])/i;

function rewriteHtml(
  html,
  {
    proxyOrigin,
    targetHost,
    allowedDomains = DEFAULT_ALLOWED_DOMAINS,
    lang = '',
    oauthRewrite = true,
  }
) {
  let out = html;

  out = out.replace(META_CSP_RE, '');
  out = out.replace(INTEGRITY_ATTR_RE, '$1');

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
    const clean = normalizeHostname(host);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isBreakoutHost(clean)) return match;
    if (isPrimaryHost(clean)) return proxyOrigin;
    return `${proxyOrigin}${PROXY_PREFIX}/${clean}`;
  });

  const escapedOrigin = proxyOrigin.replace(/\//g, '\\/');
  out = out.replace(ESCAPED_ABS_URL_RE, (match, host) => {
    const clean = normalizeHostname(host);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isBreakoutHost(clean)) return match;
    if (isPrimaryHost(clean)) return escapedOrigin;
    return `${escapedOrigin}\\/__proxy\\/${clean}`;
  });

  out = out.replace(PROTO_REL_ATTR_RE, (match, prefix, host, rest = '', quote) => {
    const clean = normalizeHostname(host);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isBreakoutHost(clean)) return match;
    if (isPrimaryHost(clean)) {
      return `${prefix}${proxyOrigin}${rest}${quote}`;
    }
    return `${prefix}${proxyOrigin}${PROXY_PREFIX}/${clean}${rest}${quote}`;
  });

  if (targetHost && !isPrimaryHost(targetHost) && !isBreakoutHost(targetHost)) {
    out = out.replace(
      /(\b(?:src|href|action|poster|formaction)\s*=\s*["'])\/(?!\/|__proxy\/|__tproxy_)/gi,
      `$1${PROXY_PREFIX}/${targetHost}/`
    );
  }

  out = rewriteOauthParams(out, proxyOrigin, allowedDomains, oauthRewrite);

  const shimTags = buildShimTags(allowedDomains, lang, oauthRewrite);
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

// ---- Pro spoof ----
// 上流 JSON のフィールド名で判定する。スキーマが変わったらここを直す。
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
  level: ['free', 'basic'],
  tier: ['free', 'basic'],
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
  if (SPOOF_BOOL_KEYS.has(k) && value === false) {
    return { value: true };
  }
  if (SPOOF_EXPIRY_KEYS.has(k) && typeof value === 'string') {
    const t = Date.parse(value);
    if (Number.isFinite(t) && t < Date.now()) {
      return { value: new Date(Date.now() + SPOOF_YEAR_MS).toISOString() };
    }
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
    if (isAllowedHost(host, allowedDomains)) {
      return `https://${host}${path}`;
    }
  }

  return `https://${PRIMARY_HOST}${rest.startsWith('/') ? rest : `/${rest}`}`;
}

function rewriteSetCookieValue(cookieStr, { isHttps, targetHost }) {
  if (!cookieStr || typeof cookieStr !== 'string') return cookieStr;

  const segments = cookieStr.split(';');
  const nameValue = segments[0].trim();
  const attrs = [];
  let hasPath = false;

  for (let i = 1; i < segments.length; i++) {
    const rawAttr = segments[i].trim();
    if (!rawAttr) continue;

    const eqIdx = rawAttr.indexOf('=');
    const attrName = (eqIdx === -1 ? rawAttr : rawAttr.slice(0, eqIdx)).trim().toLowerCase();
    const attrVal = eqIdx === -1 ? '' : rawAttr.slice(eqIdx + 1).trim();

    if (attrName === 'domain') continue;

    if (!isHttps && attrName === 'secure') continue;
    if (!isHttps && attrName === 'samesite' && attrVal.toLowerCase() === 'none') {
      attrs.push('SameSite=Lax');
      continue;
    }

    if (attrName === 'path') {
      hasPath = true;
      if (targetHost && !isPrimaryHost(targetHost) && !isBreakoutHost(targetHost)) {
        attrs.push('Path=/');
      } else {
        attrs.push(`Path=${attrVal || '/'}`);
      }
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
  var PRIMARY = new Set(cfg.primaryHosts || ${JSON.stringify([...PRIMARY_HOSTS])});
  var ALLOWED = (cfg.allowedDomains || ${JSON.stringify(DEFAULT_ALLOWED_DOMAINS)}).map(function (d) {
    return String(d).toLowerCase();
  });
  var BREAKOUT = (cfg.breakoutHosts || ${JSON.stringify([...BREAKOUT_HOSTS])}).map(function (d) {
    return String(d).toLowerCase();
  });

  if (cfg.lang) {
    try { document.documentElement.lang = cfg.lang; } catch (_) {}
  }

  function isAllowedHost(hostname) {
    if (!hostname) return false;
    var h = String(hostname).toLowerCase().replace(/\\.$/, '');
    if (BREAKOUT.indexOf(h) !== -1) return false;
    if (h === location.hostname.toLowerCase()) return false;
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
    return proto + '//' + location.host + PREFIX + '/' + host + suffix;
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

  if (typeof window.fetch === 'function') {
    var origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
      try {
        if (typeof input === 'string' || input instanceof URL) {
          return origFetch(rewriteUrl(input, false), init);
        }
        if (typeof Request !== 'undefined' && input instanceof Request) {
          var rewritten = rewriteUrl(input.url, false);
          if (rewritten !== input.url) {
            return origFetch(new Request(rewritten, input), init);
          }
        }
      } catch (_) {}
      return origFetch(input, init);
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
        return orig.call(this, state, unused, url);
      };
    });
  }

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
  document.addEventListener(
    'submit',
    function (ev) {
      var form = ev.target;
      if (!form || form.tagName !== 'FORM') return;
      var action = form.getAttribute('action');
      if (!action) return;
      var next = rewriteUrl(action, false);
      if (next !== action) form.setAttribute('action', next);
    },
    true
  );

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

  document.addEventListener(
    'click',
    function (ev) {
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
        ev.preventDefault();
        openBreakout(next);
        return;
      }
      if (next !== href) anchor.setAttribute('href', next);
    },
    true
  );

  function rewriteNode(node) {
    if (!node || node.nodeType !== 1) return;
    if (node.hasAttribute('integrity')) node.removeAttribute('integrity');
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

  try {
    var observer = new MutationObserver(function (mutations) {
      for (var i = 0; i < mutations.length; i++) {
        var m = mutations[i];
        if (m.type === 'childList') {
          for (var j = 0; j < m.addedNodes.length; j++) {
            var added = m.addedNodes[j];
            if (added.nodeType !== 1) continue;
            rewriteNode(added);
            if (added.querySelectorAll) {
              var children = added.querySelectorAll(
                '[src],[href],[poster],[srcset],[style],[integrity],[formaction]'
              );
              for (var k = 0; k < children.length; k++) rewriteNode(children[k]);
            }
          }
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
})();
`;

function buildWorkerShimPrefix(allowedDomains = DEFAULT_ALLOWED_DOMAINS) {
  const safeAllowed = JSON.stringify(allowedDomains);
  const safePrimary = JSON.stringify([...PRIMARY_HOSTS]);
  const safeBreakout = JSON.stringify([...BREAKOUT_HOSTS]);
  return `(function(){'use strict';if(self.__TPROXY_WORKER__)return;self.__TPROXY_WORKER__=true;var PREFIX=${JSON.stringify(PROXY_PREFIX)};var PRIMARY=new Set(${safePrimary});var ALLOWED=${safeAllowed};var BREAKOUT=${safeBreakout};function isAllowed(h){if(!h)return false;h=String(h).toLowerCase().replace(/\\.$/,'');if(BREAKOUT.indexOf(h)!==-1)return false;if(h===self.location.hostname.toLowerCase())return false;for(var i=0;i<ALLOWED.length;i++){var d=ALLOWED[i];if(h===d||h.endsWith('.'+d))return true;}return false;}function rw(input,isWs){if(input==null)return input;var raw=input instanceof URL?input.href:String(input);var t=raw.trim();if(!t||!/^(?:https?:|wss?:)?\\/\\//i.test(t))return input;try{var p=new URL(t.startsWith('//')?(isWs?(self.location.protocol==='https:'?'wss:':'ws:'):self.location.protocol)+t:t);var h=p.hostname.toLowerCase();if(!isAllowed(h))return input;var proto=isWs?(self.location.protocol==='https:'?'wss:':'ws:'):self.location.protocol;var s=p.pathname+p.search+p.hash;return PRIMARY.has(h)?proto+'//'+self.location.host+(s||'/'):proto+'//'+self.location.host+PREFIX+'/'+h+s;}catch(_){return input;}}if(typeof self.fetch==='function'){var of=self.fetch.bind(self);self.fetch=function(i,n){try{if(typeof i==='string'||i instanceof URL)return of(rw(i,false),n);if(typeof Request!=='undefined'&&i instanceof Request){var u=rw(i.url,false);if(u!==i.url)return of(new Request(u,i),n);}}catch(_){}return of(i,n);};}if(typeof self.XMLHttpRequest!=='undefined'){var oo=self.XMLHttpRequest.prototype.open;self.XMLHttpRequest.prototype.open=function(m,u){var a=Array.prototype.slice.call(arguments);if(a.length>=2)a[1]=rw(u,false);return oo.apply(this,a);};}if(typeof self.importScripts==='function'){var oi=self.importScripts.bind(self);self.importScripts=function(){var a=Array.prototype.slice.call(arguments).map(function(u){return rw(u,false);});return oi.apply(self,a);};}if(typeof self.WebSocket==='function'){var OW=self.WebSocket;self.WebSocket=function(u,p){return arguments.length>=2?new OW(rw(u,true),p):new OW(rw(u,true));};self.WebSocket.prototype=OW.prototype;}})();\n`;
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
        .filter((part) => part && !part.startsWith(`${SESSION_COOKIE}=`))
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
      else if (targetHost.endsWith('.cloudmoonapp.com')) headers.set('sec-fetch-site', 'same-site');
      else headers.set('sec-fetch-site', 'cross-site');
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
    redirect: 'manual',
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
    if (url.pathname === SPOOF_PATH) {
      return new Response(JSON.stringify({ count: spoofLog.length, log: spoofLog }, null, 2), {
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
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

    const target = parseIncomingTarget(url.pathname + url.search, allowedDomains);
    if (target.error) {
      return new Response(target.message || 'Forbidden', {
        status: target.error,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    if ((request.headers.get('upgrade') || '').toLowerCase() === 'websocket') {
      try {
        return await handleWebSocket(request, target, proxyOrigin, allowedDomains, acceptLanguage);
      } catch (err) {
        return new Response(`Upstream WebSocket error: ${err.message}`, { status: 502 });
      }
    }

    const upstreamHeaders = buildUpstreamHeaders(request, {
      targetHost: target.host,
      proxyOrigin,
      allowedDomains,
      acceptLanguage,
    });

    let upstream;
    try {
      upstream = await fetch(`https://${target.host}${target.path}`, {
        method: request.method,
        headers: upstreamHeaders,
        body:
          request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body,
        redirect: 'manual',
      });
    } catch (err) {
      return new Response(`Upstream error: ${err.message}`, {
        status: 502,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    const status = upstream.status;
    const noBodyStatus =
      request.method === 'HEAD' ||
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
      return new Response(request.method === 'HEAD' ? null : upstream.body, {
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
      });
    } else if (rewriteKind === 'css') {
      rewritten = rewriteCss(text, { proxyOrigin, targetHost: target.host, allowedDomains });
    } else if (rewriteKind === 'json') {
      rewritten = spoofOn ? spoofJsonText(text, `https://${target.host}${target.path}`) : text;
    } else if (rewriteKind === 'worker-js') {
      rewritten = buildWorkerShimPrefix(allowedDomains) + text;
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
