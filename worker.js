// GeForce NOW reverse proxy — single-file Cloudflare Worker.
//
// The Worker origin itself serves the HOME host (default play.geforcenow.com).
// Other allowed hosts (login.nvidia.com, assets.nvidiagrid.net, ...) are served
// under /__proxy/<host>/... and URLs in HTML/CSS plus runtime
// fetch/XHR/WebSocket/Worker calls are rewritten to stay on this origin, so the
// browser never talks to NVIDIA hosts directly.
//
// Login: OAuth redirect_uri / post_logout_redirect_uri values are rewritten to
// this origin, otherwise the IdP would bounce the browser back to the real host
// and the proxied session would be lost. Toggle with REWRITE_OAUTH_REDIRECT.
//
// Streaming media is WebRTC and flows peer-to-peer, not through the Worker;
// only the CloudMatch signaling WebSocket is proxied.
//
// Deploy: wrangler deploy, then open https://<worker>.workers.dev/

const PROXY_PREFIX = '/__proxy';
const CLIENT_SHIM_PATH = '/__tproxy_client.js';
const HEALTH_PATH = '/__health';
const WORKER_QUERY_PARAM = '__tproxy_worker';
const DEFAULT_PRIMARY_HOST = 'play.geforcenow.com';
const DEFAULT_ALLOWED_DOMAINS = [
  'geforcenow.com',
  'nvidia.com',
  'nvidiagrid.net',
  'nvidiagrid.com',
];

const DEFAULT_ACCEPT_LANGUAGE = 'ja-JP,ja;q=0.9,en-US;q=0.7,en;q=0.5';

// Resolved per request from HOME / GFN_HOME. All requests in an isolate share
// the same env, so a module-level value is safe here.
let PRIMARY_HOST = DEFAULT_PRIMARY_HOST;
let PRIMARY_HOSTS = new Set([DEFAULT_PRIMARY_HOST]);

function langFromAcceptLanguage(acceptLanguage) {
  const first = String(acceptLanguage || '').split(',')[0].trim();
  const base = first.split(/[-;]/)[0].toLowerCase();
  return /^[a-z]{2}$/.test(base) ? base : 'ja';
}

// No access gate in this build: cookies pass through unchanged.
function stripAuthCookie(cookieHeader) {
  return cookieHeader || undefined;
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
  if (!isAllowedHost(hostname, allowedDomains)) {
    return rawUrl;
  }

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
  /([?&]|&amp;)(redirect_uri|post_logout_redirect_uri|returnTo|return_to)=([^&"'\s<>]+)/g;

function rewriteOauthParams(text, proxyOrigin, allowedDomains, enabled) {
  if (!enabled || !text || typeof text !== 'string') return text;
  if (!/redirect_uri=|post_logout_redirect_uri=|returnTo=|return_to=/.test(text)) return text;

  return text.replace(OAUTH_PARAM_RE, (match, sep, key, rawVal) => {
    let decoded;
    try {
      decoded = decodeURIComponent(rawVal);
    } catch {
      return match;
    }
    if (!/^https?:\/\//i.test(decoded)) return match;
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
    workerParam: WORKER_QUERY_PARAM,
    lang,
    oauthRewrite,
  };
  const safeJson = JSON.stringify(clientConfig).replace(/</g, '\\u003c');
  return `<script>window.__TPROXY_CONFIG__=${safeJson};</script><script src="${CLIENT_SHIM_PATH}"></script>`;
}

// Match full URLs to allowed domains in HTML text/attributes
const ABS_URL_RE = /https?:\/\/([a-z0-9.-]+)(?=\/|["'\s<>),\\]|$)/gi;
const ESCAPED_ABS_URL_RE = /https?:\\\/\\\/([a-z0-9.-]+)(?=\\\/|["'\s<>),]|$)/gi;
const PROTO_REL_ATTR_RE =
  /(\b(?:src|href|poster|action|content)\s*=\s*["'])\/\/([a-z0-9.-]+)(\/[^"']*)?(["'])/gi;
const META_CSP_RE =
  /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy(?:-report-only)?["']?[^>]*>/gi;
const INTEGRITY_ATTR_RE =
  /(<(?:script|link)\b[^>]*?)\s+integrity\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
const HTML_LANG_RE = /(<html\b[^>]*\slang\s*=\s*["'])[^"']*(["'])/i;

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

  // 1. Strip meta CSP tags so injected shim & rewritten URLs aren't blocked
  out = out.replace(META_CSP_RE, '');

  // 2. Strip Subresource Integrity attributes on script/link tags
  out = out.replace(INTEGRITY_ATTR_RE, '$1');

  // 3. Force document language
  if (lang) {
    out = out.replace(HTML_LANG_RE, `$1${lang}$2`);
  }

  // 4. Rewrite absolute URLs (https://host/...)
  out = out.replace(ABS_URL_RE, (match, host) => {
    const clean = normalizeHostname(host);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isPrimaryHost(clean)) return proxyOrigin;
    return `${proxyOrigin}${PROXY_PREFIX}/${clean}`;
  });

  // 5. Rewrite JSON-escaped absolute URLs (https:\/\/host\/...)
  const escapedOrigin = proxyOrigin.replace(/\//g, '\\/');
  out = out.replace(ESCAPED_ABS_URL_RE, (match, host) => {
    const clean = normalizeHostname(host);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isPrimaryHost(clean)) return escapedOrigin;
    return `${escapedOrigin}\\/__proxy\\/${clean}`;
  });

  // 6. Rewrite protocol-relative attributes (src="//assets.nvidiagrid.net/...")
  out = out.replace(PROTO_REL_ATTR_RE, (match, prefix, host, rest = '', quote) => {
    const clean = normalizeHostname(host);
    if (!isAllowedHost(clean, allowedDomains)) return match;
    if (isPrimaryHost(clean)) {
      return `${prefix}${proxyOrigin}${rest}${quote}`;
    }
    return `${prefix}${proxyOrigin}${PROXY_PREFIX}/${clean}${rest}${quote}`;
  });

  // 7. If HTML came from a non-primary host, rewrite root-relative asset attributes
  if (targetHost && !isPrimaryHost(targetHost)) {
    out = out.replace(
      /(\b(?:src|href|action|poster)\s*=\s*["'])\/(?!\/|__proxy\/|__tproxy_)/gi,
      `$1${PROXY_PREFIX}/${targetHost}/`
    );
  }

  // 8. Point OAuth redirect targets back at this origin
  out = rewriteOauthParams(out, proxyOrigin, allowedDomains, oauthRewrite);

  // 9. Inject client runtime interceptor at the very start of <head>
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
    !isPrimaryHost(targetHost)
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
    const rewritten = rewriteCssTarget(target, {
      proxyOrigin,
      targetHost,
      allowedDomains,
    });
    return `url(${quote}${rewritten}${quote})`;
  });

  out = out.replace(CSS_IMPORT_RE, (match, quote, target) => {
    const rewritten = rewriteCssTarget(target, {
      proxyOrigin,
      targetHost,
      allowedDomains,
    });
    return `@import ${quote}${rewritten}${quote}`;
  });

  return out;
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
    const attrName = (eqIdx === -1 ? rawAttr : rawAttr.slice(0, eqIdx))
      .trim()
      .toLowerCase();
    const attrVal = eqIdx === -1 ? '' : rawAttr.slice(eqIdx + 1).trim();

    // Always strip Domain so cookie binds to proxy host
    if (attrName === 'domain') continue;

    // On plain HTTP (local dev), strip Secure and downgrade SameSite=None
    if (!isHttps && attrName === 'secure') continue;
    if (!isHttps && attrName === 'samesite' && attrVal.toLowerCase() === 'none') {
      attrs.push('SameSite=Lax');
      continue;
    }

    if (attrName === 'path') {
      hasPath = true;
      // Ensure cookies from login.nvidia.com / CDN sub-hosts stay shared across root & /__proxy/*
      if (targetHost && !isPrimaryHost(targetHost)) {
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

  if (cfg.lang) {
    try { document.documentElement.lang = cfg.lang; } catch (_) {}
  }

  function isAllowedHost(hostname) {
    if (!hostname) return false;
    var h = String(hostname).toLowerCase().replace(/\\.$/, '');
    if (h === location.hostname.toLowerCase()) return false;
    for (var i = 0; i < ALLOWED.length; i++) {
      var d = ALLOWED[i];
      if (h === d || h.endsWith('.' + d)) return true;
    }
    return false;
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
      // Relative path — already targets current proxy origin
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
      /([?&])(redirect_uri|post_logout_redirect_uri|returnTo|return_to)=([^&]+)/g,
      function (m, sep, key, val) {
        var dec;
        try { dec = decodeURIComponent(val); } catch (_) { return m; }
        if (!/^https?:\\/\\//i.test(dec)) return m;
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

  // 1. Patch fetch
  if (typeof window.fetch === 'function') {
    var origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
      try {
        if (typeof input === 'string' || input instanceof URL) {
          var nextUrl = rewriteUrl(input, false);
          return origFetch(nextUrl, init);
        }
        if (typeof Request !== 'undefined' && input instanceof Request) {
          var rewritten = rewriteUrl(input.url, false);
          if (rewritten !== input.url) {
            var nextReq = new Request(rewritten, input);
            return origFetch(nextReq, init);
          }
        }
      } catch (_) {
        // Fallback to original
      }
      return origFetch(input, init);
    };
  }

  // 2. Patch XMLHttpRequest.prototype.open
  if (typeof XMLHttpRequest !== 'undefined') {
    var origXhrOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      var args = Array.prototype.slice.call(arguments);
      if (args.length >= 2) {
        args[1] = rewriteUrl(url, false);
      }
      return origXhrOpen.apply(this, args);
    };
  }

  // 3. Patch navigator.sendBeacon
  if (navigator && typeof navigator.sendBeacon === 'function') {
    var origBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url, data) {
      return origBeacon(rewriteUrl(url, false), data);
    };
  }

  // 4. Patch WebSocket (CloudMatch signaling)
  if (typeof window.WebSocket === 'function') {
    var OrigWebSocket = window.WebSocket;
    function PatchedWebSocket(url, protocols) {
      var nextUrl = rewriteUrl(url, true);
      if (arguments.length >= 2) {
        return new OrigWebSocket(nextUrl, protocols);
      }
      return new OrigWebSocket(nextUrl);
    }
    PatchedWebSocket.prototype = OrigWebSocket.prototype;
    PatchedWebSocket.CONNECTING = OrigWebSocket.CONNECTING;
    PatchedWebSocket.OPEN = OrigWebSocket.OPEN;
    PatchedWebSocket.CLOSING = OrigWebSocket.CLOSING;
    PatchedWebSocket.CLOSED = OrigWebSocket.CLOSED;
    window.WebSocket = PatchedWebSocket;
  }

  // 5. Patch EventSource
  if (typeof window.EventSource === 'function') {
    var OrigEventSource = window.EventSource;
    function PatchedEventSource(url, config) {
      return new OrigEventSource(rewriteUrl(url, false), config);
    }
    PatchedEventSource.prototype = OrigEventSource.prototype;
    window.EventSource = PatchedEventSource;
  }

  // 6. Patch Worker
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

  // 7. Patch window.open (OAuth popups)
  if (typeof window.open === 'function') {
    var origOpen = window.open.bind(window);
    window.open = function (url, target, features) {
      return origOpen(url ? rewriteUrl(url, false) : url, target, features);
    };
  }

  // 8. Patch History.pushState / replaceState to avoid cross-origin SecurityError
  if (window.history) {
    ['pushState', 'replaceState'].forEach(function (fn) {
      var orig = history[fn];
      if (typeof orig !== 'function') return;
      history[fn] = function (state, unused, url) {
        if (url != null) {
          url = rewriteUrl(url, false);
        }
        return orig.call(this, state, unused, url);
      };
    });
  }

  // 9. Patch document.cookie setter so NVIDIA JS can set cookies without Domain rejection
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
          // Strip domain=.nvidia.com / domain=.geforcenow.com / domain=.nvidiagrid.net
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

  // 10. Disable ServiceWorker registration so NVIDIA's sw.js doesn't bypass the proxy
  try {
    if (navigator && navigator.serviceWorker && typeof navigator.serviceWorker.register === 'function') {
      navigator.serviceWorker.register = function () {
        return Promise.reject(new Error('ServiceWorker disabled by gfn-proxy'));
      };
    }
  } catch (_) {}

  // 11. Patch DOM element URL setters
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

  // 12. Patch Element.prototype.setAttribute
  try {
    var origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
      var lower = String(name).toLowerCase();
      if (lower === 'integrity') return;
      if (lower === 'src' || lower === 'href' || lower === 'poster' || lower === 'action') {
        value = rewriteUrl(value, false);
      } else if (lower === 'srcset') {
        value = rewriteSrcset(value);
      } else if (lower === 'style') {
        value = rewriteCssInline(value);
      }
      return origSetAttr.call(this, name, value);
    };
  } catch (_) {}

  // 13. Rewrite anchor clicks in capture phase
  document.addEventListener(
    'click',
    function (ev) {
      var target = ev.target;
      var anchor = target && target.closest ? target.closest('a[href]') : null;
      if (!anchor) return;
      var href = anchor.getAttribute('href');
      var rewritten = rewriteUrl(href, false);
      if (rewritten !== href) {
        anchor.setAttribute('href', rewritten);
      }
    },
    true
  );

  // 14. MutationObserver fallback for dynamically inserted elements & inline styles
  function rewriteNode(node) {
    if (!node || node.nodeType !== 1) return;
    if (node.hasAttribute('integrity')) node.removeAttribute('integrity');
    ['src', 'href', 'poster', 'action'].forEach(function (attr) {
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
              var children = added.querySelectorAll('[src],[href],[poster],[srcset],[style],[integrity]');
              for (var k = 0; k < children.length; k++) {
                rewriteNode(children[k]);
              }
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
        attributeFilter: ['src', 'href', 'poster', 'srcset', 'style', 'integrity'],
      });
    }
  } catch (_) {}
})();
`;

function buildWorkerShimPrefix(allowedDomains = DEFAULT_ALLOWED_DOMAINS) {
  const safeAllowed = JSON.stringify(allowedDomains);
  const safePrimary = JSON.stringify([...PRIMARY_HOSTS]);
  return `(function(){'use strict';if(self.__TPROXY_WORKER__)return;self.__TPROXY_WORKER__=true;var PREFIX=${JSON.stringify(PROXY_PREFIX)};var PRIMARY=new Set(${safePrimary});var ALLOWED=${safeAllowed};function isAllowed(h){if(!h)return false;h=String(h).toLowerCase().replace(/\\.$/,'');if(h===self.location.hostname.toLowerCase())return false;for(var i=0;i<ALLOWED.length;i++){var d=ALLOWED[i];if(h===d||h.endsWith('.'+d))return true;}return false;}function rw(input,isWs){if(input==null)return input;var raw=input instanceof URL?input.href:String(input);var t=raw.trim();if(!t||!/^(?:https?:|wss?:)?\\/\\//i.test(t))return input;try{var p=new URL(t.startsWith('//')?(isWs?(self.location.protocol==='https:'?'wss:':'ws:'):self.location.protocol)+t:t);var h=p.hostname.toLowerCase();if(!isAllowed(h))return input;var proto=isWs?(self.location.protocol==='https:'?'wss:':'ws:'):self.location.protocol;var s=p.pathname+p.search+p.hash;return PRIMARY.has(h)?proto+'//'+self.location.host+(s||'/'):proto+'//'+self.location.host+PREFIX+'/'+h+s;}catch(_){return input;}}if(typeof self.fetch==='function'){var of=self.fetch.bind(self);self.fetch=function(i,n){try{if(typeof i==='string'||i instanceof URL)return of(rw(i,false),n);if(typeof Request!=='undefined'&&i instanceof Request){var u=rw(i.url,false);if(u!==i.url)return of(new Request(u,i),n);}}catch(_){}return of(i,n);};}if(typeof self.XMLHttpRequest!=='undefined'){var oo=self.XMLHttpRequest.prototype.open;self.XMLHttpRequest.prototype.open=function(m,u){var a=Array.prototype.slice.call(arguments);if(a.length>=2)a[1]=rw(u,false);return oo.apply(this,a);};}if(typeof self.importScripts==='function'){var oi=self.importScripts.bind(self);self.importScripts=function(){var a=Array.prototype.slice.call(arguments).map(function(u){return rw(u,false);});return oi.apply(self,a);};}if(typeof self.WebSocket==='function'){var OW=self.WebSocket;self.WebSocket=function(u,p){return arguments.length>=2?new OW(rw(u,true),p):new OW(rw(u,true));};self.WebSocket.prototype=OW.prototype;}})();\n`;
}

// ---- Worker entry point ----

const MAX_REWRITE_BYTES = 10 * 1024 * 1024;

function detectRewriteKind(contentType, targetPath, isWorker) {
  const ct = String(contentType || '').toLowerCase();
  const pathLower = String(targetPath || '').split('?')[0].toLowerCase();
  if (ct.includes('text/html') || ct.includes('application/xhtml+xml')) return 'html';
  if (ct.includes('text/css') || pathLower.endsWith('.css')) return 'css';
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
    if (key === 'origin') {
      headers.set('origin', value === proxyOrigin ? `https://${PRIMARY_HOST}` : value);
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
      else if (targetHost.endsWith('.geforcenow.com') || targetHost.endsWith('.nvidia.com')) {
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
  if (!upstream.webSocket) {
    return upstream;
  }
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
  const closeBoth = () => {
    try { server.close(); } catch (_) {}
    try { upstreamWs.close(); } catch (_) {}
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

    if (url.pathname === HEALTH_PATH) {
      const cf = request.cf || {};
      return new Response(
        JSON.stringify({
          status: 'ok',
          host: PRIMARY_HOST,
          lang,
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
          request.method === 'GET' || request.method === 'HEAD'
            ? undefined
            : request.body,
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
