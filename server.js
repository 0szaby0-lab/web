require('dotenv').config();

const express = require('express');
const axios = require('axios');
const compression = require('compression');
const path = require('path');
const fs = require('fs');
const net = require('net');
const crypto = require('crypto');
const JavaScriptObfuscator = require('javascript-obfuscator');
const { SocksProxyAgent } = require('socks-proxy-agent');
const QRCode = require('qrcode');
const {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse
} = require('@simplewebauthn/server');

const app = express();
const VERSION = '2.0.0';

// Render (és hasonló hoszting) egy proxy mögött fut: alapból 1 ugrást bízunk meg,
// így az X-Forwarded-For fejlécet nem lehet tetszőlegesen hamisítani.
const TRUST_PROXY_HOPS = parseInt(process.env.TRUST_PROXY_HOPS || '1', 10);
app.set('trust proxy', Number.isNaN(TRUST_PROXY_HOPS) ? 1 : TRUST_PROXY_HOPS);
app.disable('x-powered-by');

// ==========================================
// KONFIGURÁCIÓ (környezeti változók)
// ==========================================
const PORT = process.env.PORT || 3000;
// A fontos env változók betű-előtagot kaptak (A_, B_, C_ ...), hogy a Render
// Environment oldalán ábécérendben is a kívánt sorrendben jelenjenek meg:
// látogató, VPN, tiltás, riasztás, támadás, proxy, admin, saját IP, kulcs.
// A régi, előtag nélküli nevek visszafelé kompatibilisen továbbra is működnek.
const MAIN_WEBHOOK = process.env.A_MAIN_WEBHOOK || process.env.MAIN_WEBHOOK;
const ALERT_WEBHOOK = process.env.D_ALERT_WEBHOOK || process.env.ALERT_WEBHOOK;
const REPORT_WEBHOOK = process.env.E_REPORT_WEBHOOK || process.env.REPORT_WEBHOOK;
const PROXY_WEBHOOK = process.env.F_PROXY_WEBHOOK || process.env.PROXY_WEBHOOK || ALERT_WEBHOOK;
// Külön szoba a VPN naplónak és a tiltásoknak (opcionális).
// Ha üresek, a korábbi helyre megy minden: VPN -> ALERT, tiltás -> REPORT/ALERT.
const VPN_WEBHOOK = process.env.B_VPN_WEBHOOK || process.env.VPN_WEBHOOK || ALERT_WEBHOOK;
const BAN_WEBHOOK = process.env.C_BAN_WEBHOOK || process.env.BAN_WEBHOOK || REPORT_WEBHOOK || ALERT_WEBHOOK;
const PROXYCHECK_API_KEY = process.env.I_PROXYCHECK_API_KEY || process.env.PROXYCHECK_API_KEY;
const ADMIN_PASSWORD = process.env.G_ADMIN_PASSWORD || process.env.ADMIN_PASSWORD;
const COUNTER_API_URL = process.env.COUNTER_API_URL;
const TURNSTILE_SITE_KEY = process.env.K_TURNSTILE_SITE_KEY || '0x4AAAAAAGtWVe5JWSppC_Xl';
const TURNSTILE_SECRET_KEY = process.env.L_TURNSTILE_SECRET_KEY || '';
const STOLEN_SCRIPT_WEBHOOK = process.env.O_STOLEN_SCRIPT_WEBHOOK || '';
// Új naplószobák (2027-01-01): admin események és biztonsági események.
// Amíg a webhook nincs beállítva Renderen, a támadás/riasztás szobába megy.
const ADMIN_WEBHOOK = process.env.P_ADMIN_WEBHOOK || REPORT_WEBHOOK || ALERT_WEBHOOK;
const SECURITY_WEBHOOK = process.env.Q_SECURITY_WEBHOOK || REPORT_WEBHOOK || ALERT_WEBHOOK;
// Titkos jelentési útvonal env-ből. A valódi érték csak Renderen van,
// a kódban csak helyőrző szerepel. Példa érték: /api/<hosszú-véletlen-szöveg>
const REPORT_ENDPOINT_SECRET = (() => {
  const raw = String(process.env.J_REPORT_ENDPOINT_PATH || '').trim();
  return crypto.createHash('sha256')
    .update(raw || crypto.randomBytes(32).toString('hex')).digest();
})();
const usedReportTokens = new Map();
function makeReportPath(bindingId) {
  const expiresAt = Date.now() + 10 * 60 * 1000;
  const nonce = crypto.randomBytes(18).toString('base64url');
  const sig = crypto.createHmac('sha256', REPORT_ENDPOINT_SECRET)
    .update(`${bindingId}.${expiresAt}.${nonce}`).digest('base64url');
  return `/api/r-${expiresAt}.${nonce}.${sig}`;
}
function verifyReportToken(req, token) {
  const [expiresRaw, nonce, sig] = String(token || '').split('.');
  const expiresAt = Number(expiresRaw);
  if (!expiresAt || expiresAt < Date.now() || !nonce || !sig) return false;
  if (usedReportTokens.has(sig)) return false;
  const bindingId = assetSessionId(req);
  const expected = crypto.createHmac('sha256', REPORT_ENDPOINT_SECRET)
    .update(`${bindingId}.${expiresAt}.${nonce}`).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (!(a.length === b.length && crypto.timingSafeEqual(a, b))) return false;
  usedReportTokens.set(sig, expiresAt);
  for (const [key, expiry] of usedReportTokens) {
    if (expiry < Date.now()) usedReportTokens.delete(key);
  }
  return true;
}

function turnstileGatePath(req) {
  return ['/', '/szaby', '/szaby/', '/freecheats', '/freecheats/'].includes(req.path);
}
function turnstileVerified(req) {
  if (!TURNSTILE_SECRET_KEY) return true;
  const raw = parseCookies(req).szaby_turnstile_verified || '';
  const [expiresRaw, sig] = raw.split('.');
  const expiresAt = Number(expiresRaw);
  if (!expiresAt || expiresAt < Date.now() || !sig) return false;
  const expected = crypto.createHmac('sha256', REPORT_ENDPOINT_SECRET)
    .update(`turnstile.${assetSessionId(req)}.${expiresAt}`).digest('base64url');
  const a = Buffer.from(sig); const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function setTurnstileVerified(req, res) {
  const expiresAt = Date.now() + 30 * 60 * 1000;
  const sig = crypto.createHmac('sha256', REPORT_ENDPOINT_SECRET)
    .update(`turnstile.${assetSessionId(req, res, true)}.${expiresAt}`).digest('base64url');
  const secure = getPublicProtocol(req) === 'https' ? '; Secure' : '';
  res.append('Set-Cookie',
    `szaby_turnstile_verified=${expiresAt}.${sig}; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax${secure}`);
}

const TRUST_CLOUDFLARE = process.env.TRUST_CLOUDFLARE === 'true';
// Cloudflare Pages proxy (szaby.pages.dev) közös titka. Csak ezzel a
// kulccsal hisszük el az X-Szaby-Client-IP fejlécet; kulcs nélkül vagy
// rossz kulccsal a fejlécet teljesen figyelmen kívül hagyjuk, így a
// Render címre közvetlenül érkező kérés nem hamisíthat látogatói IP-t.
// Ugyanezt az értéket kell beállítani Renderen és a Pages környezeti
// változóiban is, csak a hoszting felületeken, soha nem a kódban.
const PROXY_SHARED_SECRET = process.env.PROXY_SHARED_SECRET || '';
const IP_CACHE_MS = (parseFloat(process.env.IP_CACHE_HOURS || '24') || 24) * 60 * 60 * 1000;
// Ütemezett proxy generálás/frissítés: alapból 24 óránként újakat tesztelünk.
const PROXY_REFRESH_MS = (parseFloat(process.env.PROXY_REFRESH_HOURS || '24') || 24) * 60 * 60 * 1000;
const DISABLE_AUTO_PROXY = process.env.DISABLE_AUTO_PROXY === 'true';
const PROXY_LIST_URLS = (process.env.PROXY_LIST_URLS ||
  'https://proxy-scraper.de/socks5.txt,https://proxy-scraper.de/http.txt')
  .split(',').map(s => s.trim()).filter(Boolean);
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ||
  'szaby.is-a.dev,szaby.pages.dev')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const LOG_EVERY_VISIT = process.env.LOG_EVERY_VISIT !== 'false'; // alapból minden látogatás naplózva
// A látogató napló ennyi ideig vár a geo/VPN lekérdezésre. Ha halott vagy
// limitált proxyk miatt tovább tartana, a napló geo adat nélkül megy ki,
// a lekérdezés pedig háttérben befejeződik és gyorsítótárba kerül.
const GEO_LOG_TIMEOUT_MS = Math.max(1000,
  parseInt(process.env.GEO_LOG_TIMEOUT_MS || '15000', 10) || 15000);
// Ismeretlen IP-nél az HTML kiszolgálása ennyit vár a geo/VPN
// ellenőrzésre, hogy VPN esetén már az első látogatásnál tiltott
// oldalt kapjon. Időtúllépésnél az oldal betölt, az ellenőrzés
// háttérben befejeződik és gyorsítótárba kerül. 0 = nem vár.
const VPN_CHECK_TIMEOUT_MS = (() => {
  const parsed = parseInt(process.env.VPN_CHECK_TIMEOUT_MS || '8000', 10);
  return Number.isNaN(parsed) ? 8000 : Math.max(0, parsed);
})();
// Egy proxy próbálkozás felső időkorlátja a geo lekérdezésnél.
const GEO_PROXY_ATTEMPT_TIMEOUT_MS = 5000;
// Csak ennél gyorsabban válaszoló, letesztelt proxyk maradhatnak a
// használható készletben (kézi proxies.txt proxykra is vonatkozik).
const PROXY_MAX_MS = Math.max(200,
  parseInt(process.env.PROXY_MAX_MS || '2000', 10) || 2000);
// Geo lekérdezés alapból MINDIG proxyval megy. Direkt (proxy nélküli) lekérés
// csak végső tartalék, ha egyetlen proxy sem működik; ALLOW_DIRECT_GEO=false
// esetén soha nem kérdez direktben (inkább geo adat nélkül naplóz).
const ALLOW_DIRECT_GEO = process.env.ALLOW_DIRECT_GEO !== 'false';
// Proxy utánpótlás: legalább ennyi gyors proxy legyen bent; ha a készlet
// a vízjel alá csökken, háttérben utánpótló frissítés indul.
const PROXY_TARGET_COUNT = Math.max(1,
  parseInt(process.env.PROXY_TARGET_COUNT || '10', 10) || 10);
const PROXY_LOW_WATERMARK = Math.max(1,
  parseInt(process.env.PROXY_LOW_WATERMARK || '3', 10) || 3);
const PROXY_CANDIDATE_BATCH = Math.max(8,
  parseInt(process.env.PROXY_CANDIDATE_BATCH || '48', 10) || 48);
const PROXY_MAX_CANDIDATES = Math.max(PROXY_CANDIDATE_BATCH,
  parseInt(process.env.PROXY_MAX_CANDIDATES || '480', 10) || 480);
// Üres készletnél a geo lekérdezés ennyit vár az utánpótlásra.
const PROXY_REFILL_WAIT_MS = Math.max(0,
  parseInt(process.env.PROXY_REFILL_WAIT_MS || '12000', 10) || 12000);
// Sikertelen geo csak rövid ideig cache-elődik, hogy a következő látogatás
// újra próbálkozhasson (sikeres geo marad IP_CACHE_HOURS ideig).
const GEO_FAIL_CACHE_MS = Math.max(0,
  parseInt(process.env.GEO_FAIL_CACHE_MS || String(3 * 60 * 1000), 10) || 3 * 60 * 1000);
const DATA_DIR = process.env.DATA_DIR || __dirname;
// Fájlvédelem: statikus fájlok (kép, zene, videó, JS, CSS) csak az
// oldal saját kéréseire töltődnek be. Gyors, szkriptelt tömeges
// letöltés IP-nként korlátozott és Discord riasztást küld.
const ASSET_RATE_LIMIT_PER_MIN = Math.max(1,
  parseInt(process.env.ASSET_RATE_LIMIT_PER_MIN || '240', 10) || 240);
const ASSET_RATE_BLOCK_MS = Math.max(1,
  parseInt(process.env.ASSET_RATE_BLOCK_MINUTES || '5', 10) || 5) * 60 * 1000;
// Aláírt fájllinkek: statikus fájlok csak rövid életű, sessionhöz
// kötött tokennel töltődnek be. A titok env-ből adható; ha nincs,
// induláskor véletlen titok készül (újrainduláskor a régi linkek
// érvényüket vesztik, ami a rövid élettartam miatt nem gond).
const ASSET_TOKEN_TTL_MS = Math.min(60, Math.max(1,
  parseInt(process.env.ASSET_TOKEN_TTL_MINUTES || '10', 10) || 10)) * 60 * 1000;
const ASSET_TOKEN_SECRET = process.env.ASSET_TOKEN_SECRET
  ? crypto.createHash('sha256').update(process.env.ASSET_TOKEN_SECRET).digest()
  : crypto.randomBytes(32);

const EGYEDI_UZENET = '>>> **SZABY RENDSZER AKTÍV!** Új látogató a rendszeren. Minden védelem éles.';

// Induláskori env ellenőrzés: figyelmeztetünk, de elindulunk hiányzó értékekkel is.
function checkEnv() {
  const missing = [];
  if (!MAIN_WEBHOOK) missing.push('A_MAIN_WEBHOOK (látogató naplózás kikapcsolva)');
  if (!ALERT_WEBHOOK) missing.push('D_ALERT_WEBHOOK (riasztások kikapcsolva)');
  if (!REPORT_WEBHOOK) missing.push('E_REPORT_WEBHOOK (támadás napló a D_ALERT_WEBHOOK-ra megy)');
  if (!PROXYCHECK_API_KEY) missing.push('I_PROXYCHECK_API_KEY (opcionális tartalék; VPN észlelés elsődlegesen ingyenes ip-api.com-mal megy, proxycheck tartalék kulcs nélkül 100/nap)');
  if (!ADMIN_PASSWORD) missing.push('G_ADMIN_PASSWORD (admin felület LETILTVA)');
  if (missing.length) {
    console.warn('⚠️ Hiányzó környezeti változók:\n  - ' + missing.join('\n  - '));
  } else {
    console.log('✅ Minden fontos környezeti változó be van állítva.');
  }
}

// ==========================================
// SEGÉDFÜGGVÉNYEK
// ==========================================
function normalizeIp(ip) {
  if (!ip) return '';
  ip = String(ip).trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1') ip = '127.0.0.1';
  return ip.toLowerCase();
}

function headerValue(req, name) {
  const value = req.headers ? req.headers[name] : null;
  return Array.isArray(value) ? value[0] : value;
}

// A Pages proxy kulcsának ellenőrzése időzítésbiztos összehasonlítással.
// Mindkét értéket hash-eljük, így eltérő hossz esetén sem szivárog
// információ, és a timingSafeEqual mindig azonos méretű buffert kap.
function hasValidProxyKey(req) {
  if (!PROXY_SHARED_SECRET) return false;
  const given = headerValue(req, 'x-szaby-proxy-key');
  if (typeof given !== 'string' || !given) return false;
  const givenHash = crypto.createHash('sha256').update(given).digest();
  const expectedHash = crypto.createHash('sha256')
    .update(PROXY_SHARED_SECRET).digest();
  return crypto.timingSafeEqual(givenHash, expectedHash);
}

// Csak érvényes proxy kulccsal elfogadott, valódi látogatói IP a
// Cloudflare Pages proxyból. Rossz/hiányzó kulcsnál null, ilyenkor a
// fejlécet figyelmen kívül hagyjuk.
function getTrustedProxyClientIp(req) {
  if (!hasValidProxyKey(req)) return null;
  const raw = headerValue(req, 'x-szaby-client-ip');
  if (typeof raw !== 'string') return null;
  const ip = normalizeIp(raw.trim()
    .replace(/^\[(.*)\](?::\d+)?$/, '$1')
    .replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1'));
  return net.isIP(ip) ? ip : null;
}

// A böngészőben látható (fő) cím: érvényes proxy kulcs esetén a Pages
// proxy által küldött host/protokoll (pl. szaby.pages.dev), különben a
// közvetlenül elért cím. Így a naplókban és az eredet-ellenőrzésben is
// a fő cím szerepel, nem a Render origin.
function getPublicHost(req) {
  if (hasValidProxyKey(req)) {
    const forwarded = String(
      headerValue(req, 'x-szaby-forwarded-host') || '').trim().toLowerCase();
    if (/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::\d{1,5})?$/
      .test(forwarded)) return forwarded;
  }
  return req.get ? (req.get('host') || '') : (req.headers?.host || '');
}

function getPublicProtocol(req) {
  if (hasValidProxyKey(req)) {
    const forwarded = String(
      headerValue(req, 'x-szaby-forwarded-proto') || '').trim().toLowerCase();
    if (forwarded === 'https' || forwarded === 'http') return forwarded;
  }
  return req.protocol || 'http';
}

function getClientIp(req) {
  // Cloudflare Pages proxy: csak közös titokkal hitelesített kérésből
  // vesszük át a valódi látogatói IP-t (VPN észlelés, naplózás és
  // tiltás is erre az IP-re működik, nem a Cloudflare/Render címre).
  const trustedProxyIp = getTrustedProxyClientIp(req);
  if (trustedProxyIp) return trustedProxyIp;
  // A cf-connecting-ip fejlécet csak akkor hisszük el, ha tényleg Cloudflare mögött futunk.
  if (TRUST_CLOUDFLARE && req.headers['cf-connecting-ip']) {
    return normalizeIp(req.headers['cf-connecting-ip']);
  }
  const direct = normalizeIp(req.ip || req.socket?.remoteAddress || '');
  if (direct && !isPrivateIp(direct)) return direct;
  // Render (és hasonló hoszting) mögött a req.ip belső/privát cím lehet,
  // ha a trust proxy ugrásszám kevés: ilyenkor a látogató naplózás az
  // isPrivateIp ágon csendben elmaradt. Tartalékként az X-Forwarded-For
  // fejlécből vesszük az első nyilvános címet (ezt a platform proxyja
  // állítja/belefűzi). Nyilvános req.ip esetén sosem nyúlunk a fejléchez.
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) {
    for (const part of String(forwarded).split(',')) {
      const candidate = normalizeIp(part.trim()
        .replace(/^\[(.*)\](?::\d+)?$/, '$1')
        .replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1'));
      if (candidate && !isPrivateIp(candidate)) return candidate;
    }
  }
  return direct;
}

function isPrivateIp(ip) {
  if (!ip) return true;
  if (ip === '127.0.0.1' || ip.startsWith('127.') || ip.startsWith('10.') ||
      ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true;
  const m = ip.match(/^172\.(\d+)\./);
  if (m && +m[1] >= 16 && +m[1] <= 31) return true;
  if (ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80')) return true;
  return false;
}

// cron-job.org pingelő szerverek: ne blokkolja és ne naplózza őket.
// Forrás: https://api.cron-job.org/executor-nodes.json
const CRONJOB_IPS = ['116.203.129.16', '116.203.134.67', '23.88.105.37',
  '128.140.8.200', '91.99.23.109', '195.201.26.157'];
const WHITELISTED_IPS = (process.env.ALLOWED_VPN_IPS || '')
  .split(',').map(s => normalizeIp(s)).filter(Boolean)
  .concat(CRONJOB_IPS.map(s => normalizeIp(s)));
// Engedélyezett IP lehet pontos cím, vagy IPv6 előtag (pl. 2606:54c1:1:e44::),
// mert egyes tesztböngészők minden kapcsolathoz új címet kapnak ugyanabból a tartományból.
function isWhitelistedIp(ip) {
  const value = normalizeIp(ip);
  if (!value) return false;
  return WHITELISTED_IPS.some(entry => {
    if (entry === value) return true;
    const prefix = entry.endsWith('/64') ? entry.slice(0, -3) : entry;
    return prefix.endsWith('::') && value.startsWith(prefix);
  });
}
const MY_IPS = (process.env.H_MY_IP || process.env.MY_IP || '')
  .split(',').map(s => normalizeIp(s)).filter(Boolean);

const DISCORD_LOGGING_ENABLED = process.env.DISCORD_LOGGING === 'true';
async function postWebhook(url, payload) {
  if (!DISCORD_LOGGING_ENABLED) return;
  const label = payload?.embeds?.[0]?.title || payload?.username || 'üzenet';
  if (!url) {
    console.warn(`⚠️ Discord napló kihagyva (webhook nincs beállítva): ${label}`);
    return;
  }
  // Kimenő zár: webhook csak Discord címre mehet ki.
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (host !== 'discord.com' && host !== 'discordapp.com' &&
        !host.endsWith('.discord.com')) {
      console.error(`Webhook blokkolva (nem Discord cím): ${label}`);
      return;
    }
  } catch {
    console.error(`Webhook blokkolva (érvénytelen cím): ${label}`);
    return;
  }
  try {
    const res = await axios.post(url, payload, { timeout: 8000 });
    console.log(`📨 Discord napló elküldve: ${label} (HTTP ${res.status})`);
  } catch (e) {
    const status = e.response?.status ? ` (HTTP ${e.response.status})` : '';
    console.error(`Webhook küldési hiba [${label}]${status}:`, e.message);
  }
}

// Promise időkorláttal: ha nem készül el időben, elutasít. Az eredeti
// művelet háttérben tovább futhat (pl. geo lekérdezés gyorsítótárba).
function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`${label} időtúllépés (${ms} ms)`);
      err.code = 'ETIMEDOUT';
      reject(err);
    }, ms);
    timer.unref?.();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}


// ==========================================
// ESZKÖZ INFORMÁCIÓ A NAPLÓKHOZ
// Szerver oldalon a User-Agent fejlécből (eszköz típusa, rendszer,
// böngésző), kliens oldalon a heartbeat script által küldött adatokból
// (modell, GPU, RAM, képernyő, nyelv, időzóna, hálózat stb.).
// A kliens adat IP alapján gyorsítótárazódik, és a látogató/VPN/tiltás
// naplókba kerül, ha ismert. Csak ismert mezők szerepelnek a naplóban.
// ==========================================
const deviceInfoCache = new Map(); // ip -> { userAgent, client, expires }

function parseUserAgent(ua) {
  const text = String(ua || '');
  if (!text) return { device: null, os: null, browser: null };
  const lower = text.toLowerCase();

  // Böngésző (a sorrend számít: Edge/Samsung/Opera UA-ja Chrome-ot is tartalmaz)
  let browser = null;
  const browserPatterns = [
    ['Samsung Internet', /SamsungBrowser\/([\d.]+)/],
    ['Edge', /(?:Edg|EdgA|EdgiOS)\/([\d.]+)/],
    ['Opera', /(?:OPR|OPiOS)\/([\d.]+)/],
    ['Chrome', /(?:Chrome|CriOS)\/([\d.]+)/],
    ['Firefox', /(?:Firefox|FxiOS)\/([\d.]+)/],
    ['Safari', /Version\/([\d.]+).*Safari\//],
    ['Internet Explorer', /(?:MSIE |Trident\/.*rv:)([\d.]+)/]
  ];
  for (const [name, re] of browserPatterns) {
    const m = text.match(re);
    if (m) { browser = `${name} ${m[1].split('.')[0]}`; break; }
  }
  if (!browser && /safari\//i.test(text)) browser = 'Safari';

  // Operációs rendszer és verzió
  let os = null;
  let m;
  if ((m = text.match(/Android[ /]([\d.]+)/))) os = `Android ${m[1]}`;
  else if (/android/i.test(text)) os = 'Android';
  else if ((m = text.match(/(?:iPhone|iPad|iPod).*OS ([\d_]+)/))) {
    os = `iOS ${m[1].replace(/_/g, '.')}`;
  } else if (/iphone|ipad|ipod/i.test(text)) os = 'iOS';
  else if ((m = text.match(/Windows NT ([\d.]+)/))) {
    // NT 10.0 = Windows 10 és 11 is lehet, UA-ból nem különböztethető meg.
    os = m[1] === '10.0' ? 'Windows 10/11'
      : m[1] === '6.3' ? 'Windows 8.1'
      : m[1] === '6.2' ? 'Windows 8'
      : m[1] === '6.1' ? 'Windows 7'
      : `Windows (NT ${m[1]})`;
  } else if ((m = text.match(/Mac OS X ([\d_]+)/))) {
    os = `macOS ${m[1].replace(/_/g, '.')}`;
  } else if (/cros/i.test(text)) os = 'ChromeOS';
  else if (/linux/i.test(text)) os = 'Linux';

  // Eszköz típusa
  let device = null;
  if (/ipad|tablet|playbook|silk/i.test(text) ||
      (/android/i.test(text) && !/mobile/i.test(text))) {
    device = 'Tablet';
  } else if (/mobile|iphone|ipod|android|windows phone/i.test(text)) {
    device = 'Telefon';
  } else if (/windows|macintosh|mac os x|linux|cros/i.test(text)) {
    device = 'PC';
  }
  return { device, os, browser };
}

// Kliens által küldött szöveg tisztítása: hossz-korlát, vezérlő és
// Discord-formázó karakterek kiszűrése (az adat nem megbízható).
function cleanDeviceText(value, maxLen = 80) {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value).replace(/[\u0000-\u001f\u007f`*_~|\\<>]/g, ' ')
    .replace(/\s+/g, ' ').trim().slice(0, maxLen);
  return text || null;
}

function cleanDeviceNumber(value, min, max) {
  const n = typeof value === 'number' ? value : parseFloat(value);
  if (!Number.isFinite(n) || n < min || n > max) return null;
  return n;
}

// A heartbeat által küldött eszköz adat ellenőrzése/korlátozása.
function sanitizeClientDevice(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const out = {};
  const textFields = {
    model: 60, platform: 40, platformVersion: 30, architecture: 30,
    bitness: 10, uaFullVersion: 30, gpu: 100, gpuVendor: 60,
    language: 40, languages: 120, timezone: 60, orientation: 30,
    networkType: 20, navigatorPlatform: 40, colorGamut: 20
  };
  for (const [key, maxLen] of Object.entries(textFields)) {
    const v = cleanDeviceText(raw[key], maxLen);
    if (v) out[key] = v;
  }
  if (Array.isArray(raw.fullVersionList)) {
    const list = raw.fullVersionList.slice(0, 8)
      .map(e => e && typeof e === 'object'
        ? [cleanDeviceText(e.brand, 40), cleanDeviceText(e.version, 30)]
            .filter(Boolean).join(' ')
        : cleanDeviceText(e, 60))
      .filter(Boolean);
    if (list.length) out.fullVersionList = list.join(', ').slice(0, 200);
  }
  const numFields = {
    screenWidth: [1, 20000], screenHeight: [1, 20000],
    availWidth: [1, 20000], availHeight: [1, 20000],
    pixelRatio: [0.1, 10], colorDepth: [1, 64],
    deviceMemory: [0.1, 1024], cpuCores: [1, 512],
    maxTouchPoints: [0, 100],
    downlink: [0, 100000], rtt: [0, 60000]
  };
  for (const [key, [min, max]] of Object.entries(numFields)) {
    const v = cleanDeviceNumber(raw[key], min, max);
    if (v !== null) out[key] = v;
  }
  if (typeof raw.touch === 'boolean') out.touch = raw.touch;
  if (typeof raw.mobile === 'boolean') out.mobile = raw.mobile;
  if (typeof raw.saveData === 'boolean') out.saveData = raw.saveData;
  if (typeof raw.hdr === 'boolean') out.hdr = raw.hdr;
  return Object.keys(out).length ? out : null;
}

// Eszköz adat gyorsítótárazása IP alapján (UA és/vagy kliens adat).
// A tartós eszköz azonosítót csak hash-elve tároljuk; az ujjlenyomat
// komponensek eleve kliens oldali hash-ek, nyers adat nem tárolódik.
function rememberDeviceInfo(ip, userAgent, clientDevice, deviceIdentity) {
  if (!ip) return;
  const prev = deviceInfoCache.get(ip) || {};
  const client = sanitizeClientDevice(clientDevice);
  const identity = deviceIdentity || {};
  deviceInfoCache.set(ip, {
    userAgent: userAgent ? String(userAgent).slice(0, 500) : prev.userAgent,
    client: client ? { ...(prev.client || {}), ...client } : prev.client,
    deviceIdHash: identity.deviceIdHash || prev.deviceIdHash || null,
    // Részleges ujjlenyomat (pl. csak szerver oldali jel HTML betöltéskor)
    // ne írja felül a heartbeat által küldött teljesebb ujjlenyomatot.
    fingerprint: identity.fingerprint
      ? { ...(prev.fingerprint || {}), ...identity.fingerprint }
      : prev.fingerprint || null,
    expires: Date.now() + IP_CACHE_MS
  });
}

function getDeviceInfo(ip) {
  const entry = deviceInfoCache.get(ip);
  if (entry && Date.now() < entry.expires) return entry;
  if (entry) deviceInfoCache.delete(ip);
  return null;
}

// Napló sorok az eszközről (csak ismert mezők). A userAgent paraméter
// felülírja a gyorsítótárazottat, ha az aktuális kérésből ismert.
function formatDeviceData(ip, userAgent) {
  const cached = ip ? getDeviceInfo(ip) : null;
  const ua = userAgent || (cached && cached.userAgent) || '';
  const parsed = parseUserAgent(ua);
  const c = (cached && cached.client) || {};
  const lines = [];
  const add = (label, value) => {
    if (value !== undefined && value !== null && value !== '') {
      lines.push(`**${label}:** ${value}`);
    }
  };
  const hwid = cached && (cached.deviceIdHash || cached.fingerprint)
    ? String(cached.deviceIdHash || cached.fingerprint).slice(0, 16) : null;
  add('HWID (eszközazonosító)', hwid);
  add('Eszköz', parsed.device ||
    (c.mobile === true ? 'Telefon' : c.mobile === false ? 'PC' : null));
  add('Modell', c.model);
  add('Rendszer', parsed.os ||
    (c.platform ? c.platform + (c.platformVersion ? ` ${c.platformVersion}` : '') : null));
  if (parsed.os && c.platformVersion && !parsed.os.includes(c.platformVersion)) {
    add('Rendszer verzió (Client Hints)', c.platformVersion);
  }
  add('Architektúra', c.architecture
    ? c.architecture + (c.bitness ? ` (${c.bitness} bit)` : '') : null);
  add('Böngésző', parsed.browser);
  add('Böngésző teljes verzió', c.uaFullVersion || c.fullVersionList);
  add('GPU', c.gpu);
  if (c.gpuVendor && c.gpu && !c.gpu.includes(c.gpuVendor)) {
    add('GPU gyártó', c.gpuVendor);
  }
  add('RAM', c.deviceMemory ? `${c.deviceMemory} GB` : null);
  add('CPU magok', c.cpuCores);
  if (c.screenWidth && c.screenHeight) {
    add('Képernyő', `${Math.round(c.screenWidth)}×${Math.round(c.screenHeight)}` +
      (c.pixelRatio ? ` (pixelarány: ${c.pixelRatio})` : '') +
      (c.colorDepth ? `, ${Math.round(c.colorDepth)} bit színmélység` : ''));
  }
  if (c.availWidth && c.availHeight &&
      (c.availWidth !== c.screenWidth || c.availHeight !== c.screenHeight)) {
    add('Elérhető képernyő', `${Math.round(c.availWidth)}×${Math.round(c.availHeight)}`);
  }
  add('Tájolás', c.orientation);
  const touch = typeof c.touch === 'boolean' ? c.touch
    : (typeof c.maxTouchPoints === 'number' ? c.maxTouchPoints > 0 : null);
  add('Érintőképernyő', touch === null ? null
    : touch ? `igen${c.maxTouchPoints ? ` (${Math.round(c.maxTouchPoints)} pont)` : ''}` : 'nem');
  if (c.networkType || c.downlink || c.rtt !== undefined || c.saveData) {
    const parts = [];
    if (c.networkType) parts.push(c.networkType);
    if (c.downlink) parts.push(`letöltés kb. ${c.downlink} Mbps`);
    if (c.rtt !== undefined) parts.push(`késleltetés kb. ${Math.round(c.rtt)} ms`);
    if (c.saveData) parts.push('adattakarékos mód');
    add('Hálózat', parts.join(', '));
  }
  add('Nyelv', c.language);
  if (c.languages && c.languages !== c.language) add('Nyelvek', c.languages);
  add('Időzóna (eszköz)', c.timezone);
  add('Platform', c.navigatorPlatform);
  return lines.length ? lines.join('\n') + '\n' : '';
}

// Geo adatok jelölt blokkban, hogy egyértelmű legyen, melyik IP-hez
// tartoznak. Jelöletlen Ország/Város sor a VPN és tiltás naplóban nem
// szerepelhet, mert félreérthető, melyik IP adatairól van szó; a VPN IP
// geo adatait egyáltalán nem írjuk ki, csak az eredeti IP-ét.
function geoBlockLines(title, geo, ip) {
  const g = (geo && typeof enrichGeoData === 'function')
    ? enrichGeoData(geo) : (geo || {});
  const lines = [`**${title}:**`];
  if (ip) lines.push(`**IP-cím:** ${ip}`);
  if (g.country || g.city) {
    const flag = g.country_flag ? ` ${g.country_flag}` : '';
    lines.push(`**Ország:** ${g.country || 'Ismeretlen'}${flag}`);
    if (g.region) lines.push(`**Régió:** ${g.region}`);
    lines.push(`**Város:** ${g.city || 'Ismeretlen'}`);
    const isp = g.isp || g.org;
    if (isp) lines.push(`**Szolgáltató:** ${isp}`);
    if (g.provider) lines.push(`**Geo szolgáltató:** ${g.provider}`);
  } else {
    lines.push('Ismeretlen (geo lekérdezés nem sikerült)');
  }
  return lines;
}

// Egy IP geo adata: ismert/gyorsítótárazott érték, különben lekérdezés a
// geo lánccal (proxyval, szolgáltató tartalékkal), időkorláttal, hogy a
// napló ne akadjon el lassú proxykon.
async function resolveGeoForLog(ip, knownGeo) {
  if (knownGeo && (knownGeo.country || knownGeo.city)) return knownGeo;
  if (!ip || isPrivateIp(ip)) return knownGeo || null;
  const cached = typeof getCachedIpInfo === 'function'
    ? getCachedIpInfo(ip) : null;
  if (cached && cached.geo && (cached.geo.country || cached.geo.city)) {
    return cached.geo;
  }
  try {
    const info = await withTimeout(getIpInfo(ip), GEO_LOG_TIMEOUT_MS,
      'Geo lekérdezés naplóhoz');
    return (info && info.geo) || knownGeo || null;
  } catch (e) {
    console.warn(`⚠️ Geo lekérdezés naplóhoz sikertelen (${ip}): ${e.message}`);
    return knownGeo || (cached && cached.geo) || null;
  }
}

// Tiltási esemény naplózása külön szobába (C_BAN_WEBHOOK).
// Sima tiltásnál a geo adatot csak gyorsítótárból vesszük, hogy ne
// égessük az API limitet. Közben bekapcsolt VPN esetén (originalIp +
// vpnIp) csak az eredeti IP geo adata szerepel jelölt blokkban, szükség
// esetén a geo lánccal lekérdezve; a VPN IP geo adata nem szerepel.
async function notifyBan({ ip, action = 'ban', reason, duration, geo, page, extra, userAgent,
  originalIp, vpnIp, originalGeo, vpnGeo, title }) {
  if (!ip) return;
  const isUnban = action === 'unban';
  const lines = [
    `**IP-cím:** ${ip}`,
    reason ? `**Ok:** ${reason}` : null,
    duration ? `**Időtartam:** ${duration}` : null,
    extra || null,
  ].filter(Boolean);
  if (originalIp && vpnIp && originalIp !== vpnIp) {
    // Csak az EREDETI IP országa/városa/szolgáltatója szerepel, egyértelmű
    // jelöléssel. A VPN IP geo adatait egyáltalán nem írjuk ki, csak a
    // címét „csak blokkolva” jelöléssel (extra sorban).
    const resolvedOriginalGeo = await resolveGeoForLog(originalIp, originalGeo);
    lines.push(...geoBlockLines('Eredeti IP adatai', resolvedOriginalGeo, originalIp));
  } else if (vpnIp && !originalIp) {
    // Tartalék: eredeti IP nem ismert. A VPN IP geo adatait ilyenkor sem
    // írjuk ki, hogy ne tűnjön úgy, mintha az ő országa/városa lenne tiltva.
  } else {
    const cachedGeo = geo || (typeof getCachedIpInfo === 'function'
      ? (getCachedIpInfo(ip) || {}).geo : null);
    if (cachedGeo && (cachedGeo.country || cachedGeo.city)) {
      lines.push(...geoBlockLines('IP adatai', cachedGeo, ip));
    }
  }
  if (page) lines.push(`**Oldal:** ${page}`);
  const deviceText = formatDeviceData(ip, userAgent).trimEnd();
  if (deviceText) lines.push(deviceText);
  await postWebhook(BAN_WEBHOOK, {
    username: 'Tiltás Naplózó',
    embeds: [{
      title: title || (isUnban ? '✅ IP tiltás feloldva' : '⛔ IP tiltva'),
      description: lines.join('\n'),
      color: isUnban ? 0x00c853 : 0xff0000,
      timestamp: new Date().toISOString()
    }]
  });
}

// Async route hibák elkapása, hogy egy hiba ne állítsa le a szervert.
const asyncHandler = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// ==========================================
// PROXY KEZELÉS
// A geo lekérdezés (szolgáltató lánc: ipwhois.app, ipwho.is, ip-api.com)
// proxyval megy, hogy a napi limit
// ne a szerver saját IP-jét terhelje. A lista kézi (proxies.txt) és
// automatikusan frissülő nyilvános listák egyesítése.
// ==========================================
let proxyPool = [];            // használható, gyors proxyk (string), sebesség szerint
let CURRENT_MASTER_PROXY = null;
let lastProxyNotifyAt = 0;
let proxyRefreshPromise = null; // egyszerre csak egy frissítés/utánpótlás fut
let lastProxyRefreshAt = null;   // utolsó proxy frissítés/utánpótlás vége (ms)
let nextProxyRefreshAt = null;   // következő ütemezett frissítés ideje (ms)
let currentProxyRefreshReason = null; // futó frissítés oka (ütemezett/utánpótlás)
let lastProxyRefillAt = null;    // utolsó alacsony-készlet utánpótlás indítása
let lastProxyRefillReason = null;
let proxyAutoRefillEnabled = false; // éles indításkor kapcsoljuk be
let proxyCandidateSourceForTest = null;
// Limitet elért proxyk: proxy -> meddig ne használjuk újra (24 óra).
// A geo szolgáltatók napi limitje a lekérdező (proxy) IP-jére vonatkozik, ezért
// limit esetén másik proxyra kell váltani, és a kimerültet pihentetni.
const exhaustedProxies = new Map();
const EXHAUSTED_PROXY_MS = 24 * 60 * 60 * 1000;
// Hálózati hibát adó proxyk rövid pihentetése, hogy ne próbáljuk újra
// minden látogatónál ugyanazt a halott proxyt.
const failedProxies = new Map(); // proxy -> meddig kerüljük
const FAILED_PROXY_MS = 10 * 60 * 1000;
// Egy látogatói IP geo lekérdezésénél legfeljebb ennyi proxyt próbálunk ki
// egymás után (limit/hiba esetén mindig a következővel folytatjuk).
const GEO_MAX_PROXY_ATTEMPTS = 10;

function isProxyExhausted(proxyStr) {
  const until = exhaustedProxies.get(proxyStr);
  if (!until) return false;
  if (Date.now() >= until) { exhaustedProxies.delete(proxyStr); return false; }
  return true;
}

function markProxyExhausted(proxyStr) {
  exhaustedProxies.set(proxyStr, Date.now() + EXHAUSTED_PROXY_MS);
  failedProxies.delete(proxyStr);
  if (CURRENT_MASTER_PROXY === proxyStr) CURRENT_MASTER_PROXY = null;
}

function isProxyRecentlyFailed(proxyStr) {
  const until = failedProxies.get(proxyStr);
  if (!until) return false;
  if (Date.now() >= until) { failedProxies.delete(proxyStr); return false; }
  return true;
}

// Tesztelt jelöltek közül csak a küszöbnél gyorsabbak maradnak bent,
// sebesség szerint rendezve (leggyorsabb elöl = master).
function selectFastProxies(results, maxMs = PROXY_MAX_MS) {
  const seen = new Set();
  return (results || [])
    .filter(r => r && r.candidate && Number.isFinite(r.latency) && r.latency <= maxMs)
    .sort((a, b) => a.latency - b.latency)
    .filter(r => (seen.has(r.candidate) ? false : (seen.add(r.candidate), true)));
}

// Lassú/hibázó/limitált proxy azonnal kikerül a használható készletből.
function removeProxyFromPool(proxyStr, reason) {
  const before = proxyPool.length;
  proxyPool = proxyPool.filter(p => p !== proxyStr);
  if (CURRENT_MASTER_PROXY === proxyStr) CURRENT_MASTER_PROXY = null;
  if (proxyPool.length !== before) {
    console.log(`🗑️ Proxy kivéve a készletből (${reason}): ${proxyStr} ` +
      `(maradt ${proxyPool.length} gyors proxy)`);
    if (!CURRENT_MASTER_PROXY && proxyPool.length) {
      CURRENT_MASTER_PROXY = proxyPool[0];
    }
    // Ha a készlet a vízjel alá csökkent, háttérben utánpótlás indul.
    if (proxyPool.length < PROXY_LOW_WATERMARK) ensureProxyRefill('alacsony készlet');
  }
}

// Utánpótló frissítés indítása, ha még nem fut. Visszaadja a frissítés
// promise-át (vagy null-t, ha az automatikus utánpótlás ki van kapcsolva).
function ensureProxyRefill(reason) {
  if (proxyRefreshPromise) return proxyRefreshPromise;
  if (!proxyAutoRefillEnabled && !proxyCandidateSourceForTest) return null;
  lastProxyRefillAt = Date.now();
  lastProxyRefillReason = reason;
  console.log(`🔄 Proxy utánpótlás indul (${reason}), készlet: ${proxyPool.length} db`);
  return refreshProxyPool(`utánpótlás: ${reason}`).catch(e => {
    console.error('Proxy utánpótlási hiba:', e.message);
    return null;
  });
}

// ipwhois limit-válasz felismerése: HTTP 429, vagy success:false olyan
// üzenettel, ami limitre utal (pl. "limit", "too many requests", "quota").
function isGeoLimitResponse(status, data) {
  if (status === 429) return true;
  if (!data || typeof data !== 'object') return false;
  if (data.success !== false) return false;
  const text = [data.message, data.error, data.msg]
    .filter(v => typeof v === 'string').join(' ');
  return /limit|too many|quota|rate|exceed/i.test(text);
}

function getProxyConfig(proxyStr) {
  if (!proxyStr) return null;
  let protocol = 'http';
  let cleanStr = proxyStr;
  if (proxyStr.includes('://')) {
    const split = proxyStr.split('://');
    protocol = split[0].toLowerCase();
    cleanStr = split[1];
  }
  const parts = cleanStr.split(':');
  if (parts.length < 2) return null;
  const host = parts[0];
  const port = parseInt(parts[1], 10);
  if (!host || !port) return null;
  const username = parts[2] || null;
  const password = parts[3] || null;

  if (protocol.startsWith('socks')) {
    let socksUrl = `${protocol}://`;
    if (username && password) {
      socksUrl += `${encodeURIComponent(username)}:${encodeURIComponent(password)}@`;
    }
    socksUrl += `${host}:${port}`;
    const agent = new SocksProxyAgent(socksUrl);
    return { httpAgent: agent, httpsAgent: agent, proxy: false };
  }
  const axiosConfig = { proxy: { protocol: 'http', host, port } };
  if (username && password) axiosConfig.proxy.auth = { username, password };
  return axiosConfig;
}

function loadProxiesFromFile() {
  try {
    const file = path.join(__dirname, 'proxies.txt');
    if (fs.existsSync(file)) {
      return fs.readFileSync(file, 'utf8')
        .split('\n').map(l => l.trim()).filter(Boolean);
    }
  } catch (err) {
    console.log('Hiba a proxies.txt olvasásakor:', err.message);
  }
  return [];
}

// Nyilvános lista parse-olása: soronként ip:port, a lista típusa alapján előtaggal.
function parseProxyList(text, listUrl) {
  const isSocks = /socks/i.test(listUrl || '');
  const out = [];
  for (const line of String(text).split('\n')) {
    const entry = line.trim();
    if (!entry) continue;
    if (/^(socks4|socks5|https?):\/\//i.test(entry)) {
      if (/^[\w.-]+:\d{1,5}$/.test(entry.split('://')[1] || '')) out.push(entry);
    } else if (/^[\w.-]+:\d{1,5}$/.test(entry)) {
      out.push(isSocks ? `socks5://${entry}` : entry);
    }
  }
  return out;
}

// Következő ütemezett proxy frissítés időpontja. Ha még nincs ütemezve
// (pl. indulási frissítés közben), az utolsó frissítés + PROXY_REFRESH_MS
// az irányadó, mert az ütemezés a frissítés végén onnan számol tovább.
function getNextProxyRefreshAt(now = Date.now()) {
  if (nextProxyRefreshAt && nextProxyRefreshAt > now) return nextProxyRefreshAt;
  const base = lastProxyRefreshAt && lastProxyRefreshAt > now - PROXY_REFRESH_MS
    ? lastProxyRefreshAt : now;
  return base + PROXY_REFRESH_MS;
}

function formatProxyRefreshTime(ts) {
  return new Intl.DateTimeFormat('hu-HU', {
    timeZone: 'Europe/Bucharest',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hour12: false
  }).format(new Date(ts));
}

function formatRelativeHours(ts, now = Date.now()) {
  const diffMs = Math.max(0, ts - now);
  if (diffMs < 60 * 60 * 1000) {
    return `kb. ${Math.max(1, Math.round(diffMs / 60000))} perc múlva`;
  }
  const hours = (diffMs / 3600000).toFixed(1).replace('.', ',').replace(',0', '');
  return `kb. ${hours} óra múlva`;
}

// Minden proxy-állapot üzenet végére: készlet darabszáma, következő
// ütemezett frissítés, és utánpótlás jelzése, ha alacsony készlet miatt volt.
function proxyStatusInfoLines(now = Date.now(), finishing = false) {
  const nextAt = getNextProxyRefreshAt(now);
  const lines = [
    `**Működő gyors proxyk összesen:** ${proxyPool.length} db`,
    `**Következő proxy frissítés:** ${formatProxyRefreshTime(nextAt)} ` +
      `(${formatRelativeHours(nextAt, now)}, ${PROXY_REFRESH_MS / 3600000} óránként)`
  ];
  const refillRunning = proxyRefreshPromise &&
    currentProxyRefreshReason && currentProxyRefreshReason.startsWith('utánpótlás');
  const refillRecent = lastProxyRefillAt && now - lastProxyRefillAt < 10 * 60 * 1000;
  if (refillRunning || refillRecent) {
    lines.push(`**Készlet-utánpótlás:** alacsony készlet miatt ` +
      `${refillRunning && !finishing ? 'folyamatban' : 'nemrég történt'}` +
      (lastProxyRefillReason ? ` (${lastProxyRefillReason})` : ''));
  }
  return lines.join('\n');
}

async function logProxyStatus(title, message, color) {
  // Spam védelem: legfeljebb félóránként egy proxy értesítés.
  const now = Date.now();
  if (now - lastProxyNotifyAt < 30 * 60 * 1000) return;
  lastProxyNotifyAt = now;
  await postWebhook(PROXY_WEBHOOK, {
    username: 'Proxy Monitor',
    embeds: [{
      title,
      description: `${message}\n\n${proxyStatusInfoLines(now, title.startsWith('✅'))}`,
      color,
      footer: { text: `Rendszeridő: ${new Date().toLocaleTimeString('hu-HU', { timeZone: 'Europe/Bucharest' })}` }
    }]
  });
}

// ==========================================
// GEO SZOLGÁLTATÓ LÁNC
// Elsődleges az ipwhois.app, de élesben előfordult, hogy látogatói IP-re
// success:false választ adott (nem limit üzenettel), miközben a teszt IP-re
// működött. Ezért sikertelen válasz esetén ugyanazon a proxyn a következő
// szolgáltatót próbáljuk: ipwho.is, majd ip-api.com. Limit válasznál viszont
// proxyváltás történik (a kimerült proxyt 24 órára kihagyjuk), hálózati
// hibánál szintén, mert ott maga a proxy a hibás.
// Minden szolgáltató válasza a formatGeoData mezőire képződik le.
// ==========================================
function geoFailureReason(status, data) {
  const msg = data && typeof data === 'object'
    ? [data.message, data.error, data.msg, data.status]
      .find(v => typeof v === 'string' && v && v !== 'fail')
    : null;
  return `HTTP ${status ?? '?'}` + (msg ? `, ok: ${String(msg).slice(0, 200)}` : '');
}

function normalizeIpwhoisApp(data, ip) {
  if (!data || typeof data !== 'object' || data.success === false) return null;
  if (!data.country && !data.city) return null;
  return { ...data, success: true, ip: data.ip || ip, provider: 'ipwhois.app' };
}

function normalizeIpwhoIs(data, ip) {
  if (!data || typeof data !== 'object' || data.success === false) return null;
  if (!data.country && !data.city) return null;
  const conn = data.connection || {};
  const tz = data.timezone || {};
  const cur = data.currency || {};
  return {
    success: true,
    ip: data.ip || ip,
    provider: 'ipwho.is',
    type: data.type,
    continent: data.continent,
    continent_code: data.continent_code,
    country: data.country,
    country_code: data.country_code,
    country_flag: data.country_flag,
    country_capital: data.country_capital,
    country_phone: data.country_phone,
    region: data.region,
    city: data.city,
    latitude: data.latitude,
    longitude: data.longitude,
    asn: conn.asn ? `AS${conn.asn}` : undefined,
    org: conn.org,
    isp: conn.isp,
    timezone: tz.id,
    timezone_name: tz.name,
    timezone_gmt: tz.utc,
    currency: cur.name,
    currency_code: cur.code,
    currency_symbol: cur.symbol,
    currency_rates: cur.exchange_rate,
    currency_plural: cur.plural
  };
}

function normalizeIpApi(data, ip) {
  if (!data || typeof data !== 'object' || data.status !== 'success') return null;
  if (!data.country && !data.city) return null;
  return {
    success: true,
    ip: data.query || ip,
    provider: 'ip-api.com',
    continent: data.continent,
    continent_code: data.continentCode,
    country: data.country,
    country_code: data.countryCode,
    region: data.regionName,
    city: data.city,
    latitude: data.lat,
    longitude: data.lon,
    asn: data.as ? String(data.as).split(' ')[0] : undefined,
    org: data.org,
    isp: data.isp,
    timezone: data.timezone,
    timezone_name: data.timezone,
    currency_code: data.currency,
    // VPN észleléshez: az ip-api ingyenes proxy mezője (proxy/VPN/Tor).
    proxy: typeof data.proxy === 'boolean' ? data.proxy : undefined,
    hosting: typeof data.hosting === 'boolean' ? data.hosting : undefined,
    mobile: typeof data.mobile === 'boolean' ? data.mobile : undefined,
    type: data.mobile ? 'Mobil'
      : data.hosting ? 'Hosting / adatközpont'
      : data.proxy ? 'Proxy / VPN'
      : (data.proxy === false && data.hosting === false && data.mobile === false)
        ? 'Lakossági' : undefined
  };
}

const GEO_PROVIDERS = [
  {
    name: 'ipwhois.app',
    url: ip => `https://ipwhois.app/json/${ip}`,
    normalize: normalizeIpwhoisApp
  },
  {
    name: 'ipwho.is',
    url: ip => `https://ipwho.is/${ip}`,
    normalize: normalizeIpwhoIs
  },
  {
    name: 'ip-api.com',
    url: ip => 'http://ip-api.com/json/' + ip +
      '?fields=status,message,continent,continentCode,country,countryCode,' +
      'regionName,city,lat,lon,timezone,currency,isp,org,as,query,proxy,hosting,mobile',
    normalize: normalizeIpApi
  }
];

// Limit felismerése szolgáltatónként: HTTP 429, vagy limitre utaló üzenet
// (ip-api-nál a message mező, ipwhois/ipwho.is esetén success:false + üzenet).
function isProviderLimitResponse(status, data) {
  if (status === 429) return true;
  if (!data || typeof data !== 'object') return false;
  const failed = data.success === false || data.status === 'fail';
  if (!failed) return false;
  const text = [data.message, data.error, data.msg]
    .filter(v => typeof v === 'string').join(' ');
  return /limit|too many|quota|rate|exceed/i.test(text);
}

// Egy proxy tesztelése fix, nem látogatói IP-vel, rövid timeouttal.
// Így a teszt nem a látogatók adataival égeti a limitet.
// A készletbe csak olyan proxy kerülhet, amelyik legalább egy geo
// szolgáltatótól sikeres választ ad a PROXY_MAX_MS kereten belül.
// Limit válasznál a proxy 24 órára kimerültnek számít (proxyváltás).
async function testProxy(proxyStr, httpGet = axios.get) {
  if (isProxyExhausted(proxyStr)) return null;
  const baseConfig = getProxyConfig(proxyStr);
  if (!baseConfig) return null;
  const started = Date.now();
  for (const provider of GEO_PROVIDERS) {
    const remaining = PROXY_MAX_MS - (Date.now() - started);
    if (remaining <= 0) break;
    const config = { ...baseConfig, timeout: remaining, validateStatus: () => true };
    let res;
    try {
      res = await withTimeout(
        Promise.resolve(httpGet(provider.url('8.8.8.8'), config)),
        remaining, 'Proxy teszt');
    } catch {
      return null; // hálózati hiba: maga a proxy nem működik
    }
    if (isProviderLimitResponse(res.status, res.data)) {
      console.log(`⛔ Proxy elérte a ${provider.name} napi limitet ` +
        `(${geoFailureReason(res.status, res.data)}), 24 órára kihagyva: ${proxyStr}`);
      markProxyExhausted(proxyStr);
      return null;
    }
    if (provider.normalize(res.data, '8.8.8.8')) return Date.now() - started;
    console.log(`⚠️ Proxy teszt sikertelen válasz (${provider.name}, ` +
      `${geoFailureReason(res.status, res.data)}): ${proxyStr}` +
      (provider === GEO_PROVIDERS[GEO_PROVIDERS.length - 1]
        ? '' : ', következő szolgáltató próbálása'));
  }
  return null;
}

async function loadProxyCandidates() {
  if (proxyCandidateSourceForTest) {
    const src = await proxyCandidateSourceForTest();
    if (Array.isArray(src)) return { manual: [], auto: src };
    return { manual: src.manual || [], auto: src.auto || [] };
  }
  const manual = loadProxiesFromFile();
  let auto = [];
  if (!DISABLE_AUTO_PROXY) {
    const lists = await Promise.all(PROXY_LIST_URLS.map(async url => {
      try {
        const res = await axios.get(url, { timeout: 10000, responseType: 'text' });
        return parseProxyList(res.data, url);
      } catch (err) {
        console.log(`Proxy lista letöltési hiba (${url}):`, err.message);
        return [];
      }
    }));
    auto = lists.flat();
  }
  return { manual, auto };
}

async function refreshProxyPool(reason = 'ütemezett frissítés') {
  // Egyszerre csak egy frissítés fusson; a többi hívó ugyanazt várja meg.
  if (proxyRefreshPromise) return proxyRefreshPromise;
  currentProxyRefreshReason = reason;
  proxyRefreshPromise = (async () => {
    const { manual, auto } = await loadProxyCandidates();
    // Jelöltek: kézi proxyk elöl, utána véletlen sorrendű automatikusak.
    const manualSet = [...new Set(manual)];
    const autoCandidates = [...new Set(auto)]
      .filter(p => !manualSet.includes(p))
      .sort(() => Math.random() - 0.5);
    const queue = [...manualSet, ...autoCandidates]
      .filter(p => !isProxyExhausted(p) && !isProxyRecentlyFailed(p));
    console.log(`🔄 Proxy frissítés: cél legalább ${PROXY_TARGET_COUNT} gyors proxy ` +
      `(kézi: ${manual.length}, automatikus: ${auto.length}, ` +
      `jelölt: ${queue.length}, küszöb: ${PROXY_MAX_MS} ms)`);

    // Kötegekben tesztelünk, amíg össze nem gyűlik a célmennyiségű gyors
    // proxy, el nem fogynak a jelöltek, vagy el nem érjük a felső korlátot.
    const results = [];
    let tested = 0;
    const previousMaster = CURRENT_MASTER_PROXY;
    while (selectFastProxies(results).length < PROXY_TARGET_COUNT &&
           queue.length && tested < PROXY_MAX_CANDIDATES) {
      const batch = queue.splice(0,
        Math.min(PROXY_CANDIDATE_BATCH, PROXY_MAX_CANDIDATES - tested));
      tested += batch.length;
      const batchQueue = [...batch];
      async function worker() {
        while (batchQueue.length) {
          const candidate = batchQueue.shift();
          const latency = await proxyTester(candidate);
          if (latency !== null && latency !== undefined) {
            results.push({ candidate, latency });
          }
        }
      }
      await Promise.all(Array.from({ length: 4 }, () => worker()));
      await new Promise(r => setTimeout(r, 500));
      // A már megtalált gyors proxyk azonnal használhatók legyenek.
      const fastSoFar = selectFastProxies(results);
      if (fastSoFar.length) {
        proxyPool = fastSoFar.map(r => r.candidate);
        CURRENT_MASTER_PROXY = proxyPool[0];
      }
      console.log(`🔄 Proxy tesztelés: ${tested} jelölt kész, ` +
        `${fastSoFar.length} gyors proxy bent (cél: ${PROXY_TARGET_COUNT})`);
    }

    const fast = selectFastProxies(results);
    proxyPool = fast.map(r => r.candidate);
    lastProxyRefreshAt = Date.now();
    if (fast.length) {
      const best = fast[0].candidate;
      const changed = best !== previousMaster;
      CURRENT_MASTER_PROXY = best;
      console.log(`✅ Gyors proxy készlet: ${fast.length} db maradt bent ` +
        `(max ${PROXY_MAX_MS} ms, ${tested} jelölt tesztelve), ` +
        `leggyorsabb: ${best} (${fast[0].latency} ms)`);
      if (changed) {
        logProxyStatus('✅ Új Stabil Proxy Beállítva',
          'A rendszer letesztelte a proxykat, csak a gyorsak maradtak bent.\n\n' +
          `**Gyors proxyk:** ${fast.length} db\n` +
          `**Kiválasztott Proxy:** \`${best}\` (${fast[0].latency} ms)`,
          0x00ff00);
      }
    } else {
      CURRENT_MASTER_PROXY = null;
      console.log(`⚠️ Egy proxy sem válaszolt ${PROXY_MAX_MS} ms alatt, ` +
        'a használható készlet üres. ' + (ALLOW_DIRECT_GEO
          ? 'Végső esetben direkt lekérés lesz.'
          : 'Geo adat nélkül naplózunk (ALLOW_DIRECT_GEO=false).'));
    }
    return proxyPool;
  })().finally(() => {
    proxyRefreshPromise = null;
    currentProxyRefreshReason = null;
  });
  return proxyRefreshPromise;
}

function scheduleProxyRefresh() {
  nextProxyRefreshAt = Date.now() + PROXY_REFRESH_MS;
  console.log(`🗓️ Következő ütemezett proxy frissítés: ` +
    `${formatProxyRefreshTime(nextProxyRefreshAt)} (${formatRelativeHours(nextProxyRefreshAt)})`);
  setTimeout(async () => {
    try { await refreshProxyPool('ütemezett frissítés'); } catch (e) { console.error('Proxy frissítési hiba:', e.message); }
    scheduleProxyRefresh();
  }, PROXY_REFRESH_MS).unref?.();
}

// ==========================================
// GEO + VPN ELLENŐRZÉS GYORSÍTÓTÁRRAL
// Ugyanazt az IP-t a gyorsítótár ideje alatt csak egyszer kérdezzük le,
// így a napi limiteket sokkal nehezebb elérni.
// ==========================================
// ==========================================
// GEO MEZŐK KIEGÉSZÍTÉSE
// A szolgáltatók (főleg ip-api.com) nem adnak zászlót, fővárost,
// hívószámot, szomszédokat és valuta részleteket. Ezeket beágyazott
// ország-/valutatáblából töltjük ki országkód alapján, a zászlót pedig
// emoji formában az országkódból képezzük. Az időzóna GMT eltolását és
// a nyári idő eltolást az Intl API-val számoljuk az időzóna nevéből.
// Amely mezőre így sincs adat, az nem szerepel a naplóban (nem
// „Ismeretlen” felirattal).
// ==========================================
const COUNTRY_INFO = {
  RO: { capital: 'Bukarest', phone: '+40', neighbours: 'Bulgária, Magyarország, Moldova, Szerbia, Ukrajna', currency: 'RON' },
  HU: { capital: 'Budapest', phone: '+36', neighbours: 'Ausztria, Horvátország, Románia, Szerbia, Szlovákia, Szlovénia, Ukrajna', currency: 'HUF' },
  MD: { capital: 'Chișinău', phone: '+373', neighbours: 'Románia, Ukrajna', currency: 'MDL' },
  UA: { capital: 'Kijev', phone: '+380', neighbours: 'Belarusz, Lengyelország, Magyarország, Moldova, Oroszország, Románia, Szlovákia', currency: 'UAH' },
  RS: { capital: 'Belgrád', phone: '+381', neighbours: 'Albánia, Bosznia-Hercegovina, Bulgária, Észak-Macedónia, Horvátország, Koszovó, Magyarország, Montenegró, Románia', currency: 'RSD' },
  BG: { capital: 'Szófia', phone: '+359', neighbours: 'Észak-Macedónia, Görögország, Románia, Szerbia, Törökország', currency: 'BGN' },
  AT: { capital: 'Bécs', phone: '+43', neighbours: 'Csehország, Magyarország, Németország, Olaszország, Svájc, Szlovákia, Szlovénia', currency: 'EUR' },
  SK: { capital: 'Pozsony', phone: '+421', neighbours: 'Ausztria, Csehország, Lengyelország, Magyarország, Ukrajna', currency: 'EUR' },
  HR: { capital: 'Zágráb', phone: '+385', neighbours: 'Bosznia-Hercegovina, Magyarország, Montenegró, Szerbia, Szlovénia', currency: 'EUR' },
  SI: { capital: 'Ljubljana', phone: '+386', neighbours: 'Ausztria, Horvátország, Magyarország, Olaszország', currency: 'EUR' },
  CZ: { capital: 'Prága', phone: '+420', neighbours: 'Ausztria, Lengyelország, Németország, Szlovákia', currency: 'CZK' },
  PL: { capital: 'Varsó', phone: '+48', neighbours: 'Belarusz, Csehország, Litvánia, Németország, Oroszország, Szlovákia, Ukrajna', currency: 'PLN' },
  DE: { capital: 'Berlin', phone: '+49', neighbours: 'Ausztria, Belgium, Csehország, Dánia, Franciaország, Hollandia, Lengyelország, Luxemburg, Svájc', currency: 'EUR' },
  FR: { capital: 'Párizs', phone: '+33', neighbours: 'Andorra, Belgium, Luxemburg, Monaco, Németország, Olaszország, Spanyolország, Svájc', currency: 'EUR' },
  IT: { capital: 'Róma', phone: '+39', neighbours: 'Ausztria, Franciaország, San Marino, Svájc, Szlovénia, Vatikán', currency: 'EUR' },
  ES: { capital: 'Madrid', phone: '+34', neighbours: 'Andorra, Franciaország, Portugália', currency: 'EUR' },
  PT: { capital: 'Lisszabon', phone: '+351', neighbours: 'Spanyolország', currency: 'EUR' },
  NL: { capital: 'Amszterdam', phone: '+31', neighbours: 'Belgium, Németország', currency: 'EUR' },
  BE: { capital: 'Brüsszel', phone: '+32', neighbours: 'Franciaország, Hollandia, Luxemburg, Németország', currency: 'EUR' },
  CH: { capital: 'Bern', phone: '+41', neighbours: 'Ausztria, Franciaország, Liechtenstein, Németország, Olaszország', currency: 'CHF' },
  GB: { capital: 'London', phone: '+44', neighbours: 'Írország', currency: 'GBP' },
  IE: { capital: 'Dublin', phone: '+353', neighbours: 'Egyesült Királyság', currency: 'EUR' },
  DK: { capital: 'Koppenhága', phone: '+45', neighbours: 'Németország', currency: 'DKK' },
  SE: { capital: 'Stockholm', phone: '+46', neighbours: 'Finnország, Norvégia', currency: 'SEK' },
  NO: { capital: 'Oslo', phone: '+47', neighbours: 'Finnország, Oroszország, Svédország', currency: 'NOK' },
  FI: { capital: 'Helsinki', phone: '+358', neighbours: 'Norvégia, Oroszország, Svédország', currency: 'EUR' },
  EE: { capital: 'Tallinn', phone: '+372', neighbours: 'Lettország, Oroszország', currency: 'EUR' },
  LV: { capital: 'Riga', phone: '+371', neighbours: 'Belarusz, Észtország, Litvánia, Oroszország', currency: 'EUR' },
  LT: { capital: 'Vilnius', phone: '+370', neighbours: 'Belarusz, Lengyelország, Lettország, Oroszország', currency: 'EUR' },
  GR: { capital: 'Athén', phone: '+30', neighbours: 'Albánia, Bulgária, Észak-Macedónia, Törökország', currency: 'EUR' },
  TR: { capital: 'Ankara', phone: '+90', neighbours: 'Bulgária, Görögország, Grúzia, Irak, Irán, Örményország, Szíria', currency: 'TRY' },
  RU: { capital: 'Moszkva', phone: '+7', neighbours: 'Azerbajdzsán, Belarusz, Észtország, Finnország, Grúzia, Kazahsztán, Kína, Lettország, Litvánia, Mongólia, Norvégia, Ukrajna', currency: 'RUB' },
  US: { capital: 'Washington', phone: '+1', neighbours: 'Kanada, Mexikó', currency: 'USD' },
  CA: { capital: 'Ottawa', phone: '+1', neighbours: 'Amerikai Egyesült Államok', currency: 'CAD' },
  MX: { capital: 'Mexikóváros', phone: '+52', neighbours: 'Amerikai Egyesült Államok, Belize, Guatemala', currency: 'MXN' },
  BR: { capital: 'Brasília', phone: '+55', neighbours: 'Argentína, Bolívia, Francia Guyana, Guyana, Kolumbia, Paraguay, Peru, Suriname, Uruguay, Venezuela', currency: 'BRL' },
  CN: { capital: 'Peking', phone: '+86', neighbours: 'Afganisztán, Bhután, India, Kazahsztán, Kirgizisztán, Laosz, Mongólia, Mianmar, Nepál, Oroszország, Pakisztán, Tádzsikisztán, Vietnam', currency: 'CNY' },
  JP: { capital: 'Tokió', phone: '+81', neighbours: 'nincs szárazföldi szomszédja', currency: 'JPY' },
  KR: { capital: 'Szöul', phone: '+82', neighbours: 'Észak-Korea', currency: 'KRW' },
  IN: { capital: 'Újdelhi', phone: '+91', neighbours: 'Banglades, Bhután, Kína, Mianmar, Nepál, Pakisztán', currency: 'INR' },
  AU: { capital: 'Canberra', phone: '+61', neighbours: 'nincs szárazföldi szomszédja', currency: 'AUD' },
  NZ: { capital: 'Wellington', phone: '+64', neighbours: 'nincs szárazföldi szomszédja', currency: 'NZD' },
  ZA: { capital: 'Pretória', phone: '+27', neighbours: 'Botswana, Lesotho, Mozambik, Namíbia, Szváziföld, Zimbabwe', currency: 'ZAR' },
  EG: { capital: 'Kairó', phone: '+20', neighbours: 'Izrael, Líbia, Szudán', currency: 'EGP' },
  AE: { capital: 'Abu-Dzabi', phone: '+971', neighbours: 'Omán, Szaúd-Arábia', currency: 'AED' },
  IL: { capital: 'Jeruzsálem', phone: '+972', neighbours: 'Egyiptom, Jordánia, Libanon, Szíria', currency: 'ILS' }
};

const CURRENCY_INFO = {
  RON: { name: 'Román lej', symbol: 'lei', plural: 'lei' },
  HUF: { name: 'Magyar forint', symbol: 'Ft', plural: 'forint' },
  EUR: { name: 'Euró', symbol: '€', plural: 'euró' },
  MDL: { name: 'Moldovai lej', symbol: 'L', plural: 'lej' },
  UAH: { name: 'Ukrán hrivnya', symbol: '₴', plural: 'hrivnya' },
  RSD: { name: 'Szerb dinár', symbol: 'din.', plural: 'dinár' },
  BGN: { name: 'Bolgár leva', symbol: 'лв', plural: 'leva' },
  CZK: { name: 'Cseh korona', symbol: 'Kč', plural: 'korona' },
  PLN: { name: 'Lengyel złoty', symbol: 'zł', plural: 'złoty' },
  CHF: { name: 'Svájci frank', symbol: 'CHF', plural: 'frank' },
  GBP: { name: 'Brit font', symbol: '£', plural: 'font' },
  DKK: { name: 'Dán korona', symbol: 'kr', plural: 'korona' },
  SEK: { name: 'Svéd korona', symbol: 'kr', plural: 'korona' },
  NOK: { name: 'Norvég korona', symbol: 'kr', plural: 'korona' },
  TRY: { name: 'Török líra', symbol: '₺', plural: 'líra' },
  RUB: { name: 'Orosz rubel', symbol: '₽', plural: 'rubel' },
  USD: { name: 'Amerikai dollár', symbol: '$', plural: 'dollár' },
  CAD: { name: 'Kanadai dollár', symbol: '$', plural: 'dollár' },
  MXN: { name: 'Mexikói peso', symbol: '$', plural: 'peso' },
  BRL: { name: 'Brazil real', symbol: 'R$', plural: 'real' },
  CNY: { name: 'Kínai jüan', symbol: '¥', plural: 'jüan' },
  JPY: { name: 'Japán jen', symbol: '¥', plural: 'jen' },
  KRW: { name: 'Dél-koreai von', symbol: '₩', plural: 'von' },
  INR: { name: 'Indiai rúpia', symbol: '₹', plural: 'rúpia' },
  AUD: { name: 'Ausztrál dollár', symbol: '$', plural: 'dollár' },
  NZD: { name: 'Új-zélandi dollár', symbol: '$', plural: 'dollár' },
  ZAR: { name: 'Dél-afrikai rand', symbol: 'R', plural: 'rand' },
  EGP: { name: 'Egyiptomi font', symbol: 'E£', plural: 'font' },
  AED: { name: 'Emírségekbeli dirham', symbol: 'د.إ', plural: 'dirham' },
  ILS: { name: 'Izraeli sékel', symbol: '₪', plural: 'sékel' }
};

// Országkódból zászló emoji (regionális indikátor betűk).
function countryFlagEmoji(countryCode) {
  const code = String(countryCode || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return null;
  return String.fromCodePoint(...[...code].map(c => 0x1F1E6 + c.charCodeAt(0) - 65));
}

// Egy időzóna UTC eltolása percben egy adott időpontban, Intl API-val.
function timezoneOffsetMinutes(timeZone, date = new Date()) {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone, hourCycle: 'h23',
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit'
    }).formatToParts(date);
    const v = {};
    for (const part of parts) v[part.type] = part.value;
    const asUtc = Date.UTC(+v.year, +v.month - 1, +v.day, +v.hour, +v.minute, +v.second);
    return Math.round((asUtc - date.getTime()) / 60000);
  } catch { return null; }
}

function formatUtcOffset(minutes) {
  if (!Number.isFinite(minutes)) return null;
  const sign = minutes < 0 ? '-' : '+';
  const abs = Math.abs(minutes);
  const hh = String(Math.floor(abs / 60)).padStart(2, '0');
  const mm = String(abs % 60).padStart(2, '0');
  return `UTC${sign}${hh}:${mm}`;
}

// Hiányzó geo mezők kitöltése táblából / számolással. A szolgáltatótól
// kapott érték mindig elsőbbséget élvez.
function enrichGeoData(geo) {
  const g = { ...(geo || {}) };
  const code = String(g.country_code || '').trim().toUpperCase() || null;
  if (code) g.country_code = code;
  const country = code ? COUNTRY_INFO[code] : null;
  if (!g.country_flag) g.country_flag = countryFlagEmoji(code) || undefined;
  if (country) {
    if (!g.country_capital) g.country_capital = country.capital;
    if (!g.country_phone) g.country_phone = country.phone;
    if (!g.country_neighbours) g.country_neighbours = country.neighbours;
    if (!g.currency_code) g.currency_code = country.currency;
  }
  const currency = g.currency_code ? CURRENCY_INFO[String(g.currency_code).toUpperCase()] : null;
  if (currency) {
    if (!g.currency) g.currency = currency.name;
    if (!g.currency_symbol) g.currency_symbol = currency.symbol;
    if (!g.currency_plural) g.currency_plural = currency.plural;
  }
  // Időzóna GMT eltolás + nyári idő eltolás számolása, ha a szolgáltató
  // nem adta meg (pl. ip-api.com csak az időzóna nevét adja).
  const tzName = g.timezone || g.timezone_name;
  if (tzName && (g.timezone_gmtOffset === undefined || g.timezone_gmtOffset === null ||
                 g.timezone_dstOffset === undefined || g.timezone_dstOffset === null ||
                 !g.timezone_gmt)) {
    const now = new Date();
    const offsetMin = timezoneOffsetMinutes(tzName, now);
    if (offsetMin !== null) {
      // Téli (alap) eltolás: a januári és júliusi eltolás közül a kisebb.
      const jan = timezoneOffsetMinutes(tzName, new Date(Date.UTC(now.getUTCFullYear(), 0, 15)));
      const jul = timezoneOffsetMinutes(tzName, new Date(Date.UTC(now.getUTCFullYear(), 6, 15)));
      const standardMin = Math.min(jan ?? offsetMin, jul ?? offsetMin);
      if (g.timezone_gmtOffset === undefined || g.timezone_gmtOffset === null) {
        g.timezone_gmtOffset = offsetMin * 60; // másodperc, ahogy a szolgáltatók adják
      }
      if (g.timezone_dstOffset === undefined || g.timezone_dstOffset === null) {
        g.timezone_dstOffset = Math.max(0, offsetMin - standardMin) * 60;
      }
      if (!g.timezone_gmt) g.timezone_gmt = formatUtcOffset(offsetMin);
    }
  }
  return g;
}

function formatGeoData(geo, pageUrl, fallbackIp) {
  const g = enrichGeoData(geo);
  // Az IP-cím mindig a látogató valódi IP-je legyen, akkor is, ha a geo
  // lekérdezés nem adott vissza ip mezőt.
  const ipText = fallbackIp || g.ip || null;
  const offsetText = seconds => Number.isFinite(seconds)
    ? formatUtcOffset(Math.round(seconds / 60)) : null;
  const lines = [];
  const add = (label, value) => {
    if (value !== undefined && value !== null && value !== '') {
      lines.push(`**${label}:** ${value}`);
    }
  };
  add('Oldal', pageUrl);
  add('IP-cím', ipText);
  add('Sikeres lekérdezés', g.success);
  add('Geo szolgáltató', g.provider);
  add('Típus', g.type);
  add('Kontinens', g.continent);
  add('Kontinens kód', g.continent_code);
  add('Ország', g.country);
  add('Országkód', g.country_code);
  add('Ország zászló', g.country_flag);
  add('Főváros', g.country_capital);
  add('Ország hívószám', g.country_phone);
  add('Szomszédos országok', g.country_neighbours);
  add('Régió', g.region);
  add('Város', g.city);
  add('Szélesség', g.latitude);
  add('Hosszúság', g.longitude);
  add('ASN', g.asn);
  add('Szervezet', g.org);
  add('Hálózat', g.isp);
  add('Időzóna', g.timezone);
  add('Időzóna neve', g.timezone_name);
  add('Időzóna nyári idő eltolás', Number.isFinite(g.timezone_dstOffset)
    ? `+${(g.timezone_dstOffset / 3600).toString().replace('.', ',')} óra` : null);
  add('Időzóna GMT eltolás', offsetText(g.timezone_gmtOffset));
  add('Időzóna GMT', g.timezone_gmt);
  add('Valuta', g.currency);
  add('Valuta kód', g.currency_code);
  add('Valuta szimbólum', g.currency_symbol);
  // Árfolyam csak akkor szerepel, ha a szolgáltató megbízhatóan megadta.
  add('Valuta árfolyam', g.currency_rates);
  add('Valuta többes', g.currency_plural);
  return lines.join('\n') + '\n';
}

// Geo lekérdezés MINDIG proxyval, szolgáltató lánccal (ipwhois.app ->
// ipwho.is -> ip-api.com): a master proxyval kezdünk, sikertelen válasznál
// ugyanazon a proxyn a következő szolgáltató jön, limit vagy hálózati
// hiba esetén pedig ugyanazt a látogatói IP-t a következő proxyval
// próbáljuk újra, legfeljebb GEO_MAX_PROXY_ATTEMPTS proxyn keresztül.
// Direkt (proxy nélküli) lekérés csak akkor van, ha egyetlen proxy sem
// működik, és az ALLOW_DIRECT_GEO nincs false-ra állítva.
// A httpGet paraméter teszteléshez injektálható (mock), élesben axios.get.
function usableProxies(exclude = new Set()) {
  return proxyPool
    .filter(p => !exclude.has(p) && !isProxyExhausted(p) && !isProxyRecentlyFailed(p))
    .slice(0, GEO_MAX_PROXY_ATTEMPTS);
}

function isSuccessfulGeo(data) {
  return !!(data && typeof data === 'object' && data.success === true &&
    (data.country || data.city));
}

async function fetchGeo(ip, httpGet = axios.get) {
  const tried = new Set();
  let switchedDueToLimit = false;

  // Egy proxyval végigpróbáljuk a szolgáltató láncot.
  // Visszatérés: { data } siker, { limit: true } limit (proxyváltás),
  // { network: true } hálózati hiba (proxyváltás), {} minden szolgáltató
  // sikertelen választ adott ezen a proxyn (proxyváltás).
  async function tryProxyChain(proxyStr) {
    const baseConfig = getProxyConfig(proxyStr);
    if (!baseConfig) return {};
    const attemptStarted = Date.now();
    for (const provider of GEO_PROVIDERS) {
      const config = {
        ...baseConfig,
        timeout: GEO_PROXY_ATTEMPT_TIMEOUT_MS,
        validateStatus: () => true // a 429-et is válaszként kezeljük
      };
      let res;
      try {
        // Kemény időkorlát is, mert SOCKS agentnél az axios timeout nem
        // mindig szakítja meg időben a kapcsolódást halott proxynál.
        res = await withTimeout(
          Promise.resolve(httpGet(provider.url(ip), config)),
          GEO_PROXY_ATTEMPT_TIMEOUT_MS, 'Proxy geo lekérdezés');
      } catch (err) {
        if (err.response && isProviderLimitResponse(err.response.status, err.response.data)) {
          console.log(`⛔ Proxy elérte a ${provider.name} napi limitet ` +
            `(${geoFailureReason(err.response.status, err.response.data)}), ` +
            `váltás másik proxyra: ${proxyStr}`);
          return { limit: true, provider: provider.name };
        }
        console.log(`⚠️ Geo lekérdezési hiba (${provider.name}, IP: ${ip}, ` +
          `proxy: ${proxyStr}): ${err.message}`);
        return { network: true };
      }
      if (isProviderLimitResponse(res.status, res.data)) {
        console.log(`⛔ Proxy elérte a ${provider.name} napi limitet ` +
          `(${geoFailureReason(res.status, res.data)}), ` +
          `váltás másik proxyra: ${proxyStr}`);
        return { limit: true, provider: provider.name };
      }
      const data = provider.normalize(res.data, ip);
      if (data) return { data, attemptMs: Date.now() - attemptStarted };
      // Sikertelen válasz (pl. success:false limit nélkül): naplózzuk az
      // okát, és ugyanazon a proxyn a következő szolgáltatót próbáljuk.
      console.log(`⚠️ Sikertelen geo válasz (${provider.name}, IP: ${ip}, ` +
        `proxy: ${proxyStr}): ${geoFailureReason(res.status, res.data)}` +
        (provider === GEO_PROVIDERS[GEO_PROVIDERS.length - 1]
          ? '' : ', következő szolgáltató próbálása'));
    }
    return {};
  }

  async function tryProxies(order) {
    for (const proxyStr of order) {
      tried.add(proxyStr);
      const result = await tryProxyChain(proxyStr);
      if (result.limit) {
        markProxyExhausted(proxyStr);
        removeProxyFromPool(proxyStr, `${result.provider} limit`);
        switchedDueToLimit = true;
        continue;
      }
      if (result.network) {
        failedProxies.set(proxyStr, Date.now() + FAILED_PROXY_MS);
        removeProxyFromPool(proxyStr, 'hálózati hiba/timeout');
        continue;
      }
      if (result.data) {
        // Sikeres geo adatot SOHA nem dobunk el lassúság miatt: az adatot
        // visszaadjuk, a lassú proxyt utána vesszük ki a készletből.
        failedProxies.delete(proxyStr);
        if (result.attemptMs > PROXY_MAX_MS) {
          console.log(`🐌 Lassú proxy (${result.attemptMs} ms > ${PROXY_MAX_MS} ms), ` +
            `de a geo adat sikeres (${result.data.provider}), megtartjuk; ` +
            `proxy kikerül: ${proxyStr}`);
          failedProxies.set(proxyStr, Date.now() + FAILED_PROXY_MS);
          removeProxyFromPool(proxyStr, `lassú (${result.attemptMs} ms)`);
        } else if (CURRENT_MASTER_PROXY !== proxyStr) {
          CURRENT_MASTER_PROXY = proxyStr;
          console.log(`✅ Master Proxy átállítva: ${proxyStr}`);
          logProxyStatus(switchedDueToLimit ? '⛔ Proxy Limit — Váltás' : '⚠️ Proxy Csere',
            (switchedDueToLimit
              ? 'Az előző proxy elérte a geo szolgáltató napi limitjét, a rendszer másik proxyra váltott.\n\n'
              : 'A rendszer másik proxyra váltott.\n\n') +
            `**Új Proxy:** \`${proxyStr}\``, 0xffa500);
        }
        return result.data;
      }
      // Minden szolgáltató sikertelen választ adott ezen a proxyn.
      failedProxies.set(proxyStr, Date.now() + FAILED_PROXY_MS);
      removeProxyFromPool(proxyStr, 'sikertelen válasz minden geo szolgáltatótól');
    }
    return null;
  }

  // A készlet sebesség szerint rendezett (leggyorsabb elöl).
  let order = usableProxies(tried);
  if (!order.length) {
    // Üres készlet: utánpótlást indítunk és rövid ideig várunk rá, mielőtt
    // direkt tartalékra vagy üres adatra esnénk vissza.
    const refill = ensureProxyRefill('üres készlet geo lekérdezéskor');
    if (refill && PROXY_REFILL_WAIT_MS > 0) {
      console.log(`⏳ Üres proxy készlet, utánpótlásra várunk (max ${PROXY_REFILL_WAIT_MS} ms)…`);
      await withTimeout(Promise.resolve(refill), PROXY_REFILL_WAIT_MS,
        'Proxy utánpótlás').catch(() => { /* időtúllépés: megyünk tovább */ });
      order = usableProxies(tried);
    }
  } else if (proxyPool.length < PROXY_LOW_WATERMARK) {
    ensureProxyRefill('alacsony készlet geo lekérdezéskor');
  }

  let data = order.length ? await tryProxies(order) : null;

  if (!data && proxyPool.length < PROXY_LOW_WATERMARK) {
    // Minden próbált proxy kiesett: egy utánpótlási kör, új proxykkal.
    const refill = ensureProxyRefill('készlet kiürült geo lekérdezés közben');
    if (refill && PROXY_REFILL_WAIT_MS > 0) {
      await withTimeout(Promise.resolve(refill), PROXY_REFILL_WAIT_MS,
        'Proxy utánpótlás').catch(() => { /* időtúllépés: megyünk tovább */ });
      const retryOrder = usableProxies(tried);
      if (retryOrder.length) data = await tryProxies(retryOrder);
    }
  }
  if (data) return data;

  // Egyetlen proxy sem adott geo adatot egyik szolgáltatótól sem.
  if (!ALLOW_DIRECT_GEO) {
    console.log('⚠️ Nincs működő proxy, geo adat nélkül naplózunk (ALLOW_DIRECT_GEO=false).');
    return { ip, success: false };
  }
  // Végső tartalék: direkt lekérés a szerver saját IP-jéről, ott is a
  // teljes szolgáltató láncot végigpróbálva.
  console.log('⚠️ Nincs működő proxy, végső esetben direkt geo lekérés a szerver IP-jéről.');
  logProxyStatus('⚠️ Direkt Geo Lekérés',
    'Egyetlen proxy sem működött, a geo lekérdezés kivételesen direktben, ' +
    'a szerver saját IP-jéről ment. Ez a napi limitet a szerver IP-jén fogyasztja.',
    0xff0000);
  for (const provider of GEO_PROVIDERS) {
    try {
      const res = await withTimeout(
        Promise.resolve(httpGet(provider.url(ip),
          { timeout: GEO_PROXY_ATTEMPT_TIMEOUT_MS, validateStatus: () => true })),
        GEO_PROXY_ATTEMPT_TIMEOUT_MS, 'Direkt geo lekérdezés');
      const direct = provider.normalize(res.data, ip);
      if (direct) return direct;
      console.log(`⚠️ Sikertelen direkt geo válasz (${provider.name}, IP: ${ip}): ` +
        geoFailureReason(res.status, res.data));
    } catch (err) {
      console.log(`⚠️ Direkt geo lekérdezési hiba (${provider.name}, IP: ${ip}): ${err.message}`);
    }
  }
  return { ip, success: false };
}

// VPN észlelés elsődlegesen INGYENES ip-api.com proxy mezőjével
// (45 kérés/perc, kulcs nélkül — gyakorlatilag korlátlan a forgalmunkhoz),
// proxycheck.io csak tartalék hiba/limit esetén.
// Ha a geo válasz ip-api.com-tól jött, annak proxy mezőjét használjuk,
// nem kérdezünk duplán. Egyébként külön ip-api lekérdezés megy proxyval.
async function fetchVpnProxycheck(ip, httpGet = axios.get) {
  try {
    const key = PROXYCHECK_API_KEY ? `key=${PROXYCHECK_API_KEY}&` : '';
    const res = await withTimeout(
      Promise.resolve(httpGet(
        `https://proxycheck.io/v2/${ip}?${key}vpn=1&asn=1&node=1`,
        { timeout: 5000, validateStatus: () => true })),
      5000, 'proxycheck.io lekérdezés');
    const entry = res.data && res.data[ip];
    if (entry && (entry.proxy === 'yes' || entry.proxy === 'no' || entry.type)) {
      return {
        vpn: entry.proxy === 'yes' || entry.type === 'VPN',
        provider: 'proxycheck.io'
      };
    }
    console.log(`⚠️ Sikertelen VPN válasz (proxycheck.io, IP: ${ip}): ` +
      geoFailureReason(res.status, res.data));
  } catch (err) {
    console.log(`⚠️ VPN lekérdezési hiba (proxycheck.io, IP: ${ip}): ${err.message}`);
  }
  return null;
}

async function fetchVpnIpApi(ip, httpGet = axios.get) {
  const url = 'http://ip-api.com/json/' + ip +
    '?fields=status,message,proxy,hosting,mobile,query';
  for (const proxyStr of usableProxies()) {
    const baseConfig = getProxyConfig(proxyStr);
    if (!baseConfig) continue;
    const config = {
      ...baseConfig,
      timeout: GEO_PROXY_ATTEMPT_TIMEOUT_MS,
      validateStatus: () => true
    };
    let res;
    try {
      res = await withTimeout(
        Promise.resolve(httpGet(url, config)),
        GEO_PROXY_ATTEMPT_TIMEOUT_MS, 'ip-api VPN lekérdezés');
    } catch (err) {
      if (err.response && isProviderLimitResponse(err.response.status, err.response.data)) {
        markProxyExhausted(proxyStr);
        removeProxyFromPool(proxyStr, 'ip-api.com limit');
        continue;
      }
      console.log(`⚠️ VPN lekérdezési hiba (ip-api.com, IP: ${ip}, ` +
        `proxy: ${proxyStr}): ${err.message}`);
      failedProxies.set(proxyStr, Date.now() + FAILED_PROXY_MS);
      removeProxyFromPool(proxyStr, 'hálózati hiba/timeout');
      continue;
    }
    if (isProviderLimitResponse(res.status, res.data)) {
      console.log(`⛔ Proxy elérte az ip-api.com limitet ` +
        `(${geoFailureReason(res.status, res.data)}), váltás másik proxyra: ${proxyStr}`);
      markProxyExhausted(proxyStr);
      removeProxyFromPool(proxyStr, 'ip-api.com limit');
      continue;
    }
    if (res.data && res.data.status === 'success' &&
        typeof res.data.proxy === 'boolean') {
      return { vpn: res.data.proxy, provider: 'ip-api.com' };
    }
    console.log(`⚠️ Sikertelen VPN válasz (ip-api.com, IP: ${ip}, ` +
      `proxy: ${proxyStr}): ${geoFailureReason(res.status, res.data)}`);
  }
  return null;
}

async function fetchVpn(ip, geo, httpGet = axios.get) {
  // Geo ip-api.com-tól jött proxy mezővel: nincs dupla lekérdezés.
  if (geo && geo.provider === 'ip-api.com' && typeof geo.proxy === 'boolean') {
    return { vpn: geo.proxy, provider: 'ip-api.com' };
  }
  const ipApi = await fetchVpnIpApi(ip, httpGet);
  if (ipApi) return ipApi;
  const proxycheck = await fetchVpnProxycheck(ip, httpGet);
  if (proxycheck) return proxycheck;
  // Mindkettő elbukott: nem tiltunk tévesen.
  return { vpn: false, provider: null };
}

// Teszteléshez injektálható (mock), élesben a valódi lekérdezések futnak.
let vpnFetcher = fetchVpn;
let geoFetcher = fetchGeo;
let proxyTester = testProxy;

const ipInfoCache = new Map(); // ip -> { geo, vpn, expires }
const ipInfoInFlight = new Map();

function getCachedIpInfo(ip) {
  const entry = ipInfoCache.get(ip);
  if (entry && Date.now() < entry.expires) return entry;
  if (entry) ipInfoCache.delete(ip);
  return null;
}

async function getIpInfo(ip, httpGet) {
  const cached = getCachedIpInfo(ip);
  if (cached) return { ...cached, fromCache: true };
  if (ipInfoInFlight.has(ip)) return ipInfoInFlight.get(ip);
  const promise = (async () => {
    try {
      const rawGeo = await geoFetcher(ip, httpGet);
      const geo = { ...(rawGeo || {}), ip: (rawGeo && rawGeo.ip) || ip };
      // VPN észlelés a geo után, hogy ip-api geo esetén ne kérdezzünk duplán.
      const vpnResult = await vpnFetcher(ip, geo, httpGet);
      const vpn = typeof vpnResult === 'boolean' ? vpnResult : !!(vpnResult && vpnResult.vpn);
      const vpnProvider = (vpnResult && typeof vpnResult === 'object')
        ? vpnResult.provider || null : null;
      // Csak sikeres geo cache-elődik hosszú ideig. Sikertelen geo csak
      // pár percig, különben egy átmeneti proxy-hiba miatt 24 óráig
      // „Ismeretlen” mezőkkel menne ki minden napló ugyanarról az IP-ről.
      const ttl = isSuccessfulGeo(geo) ? IP_CACHE_MS : GEO_FAIL_CACHE_MS;
      const entry = { geo, vpn, vpnProvider, expires: Date.now() + ttl };
      ipInfoCache.set(ip, entry);
      return { ...entry, fromCache: false };
    } finally {
      ipInfoInFlight.delete(ip);
    }
  })();
  ipInfoInFlight.set(ip, promise);
  return promise;
}

// ==========================================
// TILTÁS KEZELÉS
// ==========================================
const bannedIPs = new Map(); // ip -> { until, reason, durationMs } (időszakos tiltás, memóriában)
const BAN_DURATION_MS = 24 * 60 * 60 * 1000;
// Oldal használata közben bekapcsolt VPN (heartbeat észlelés): 48 órás
// tiltás, a szokásos 24 óra duplája.
const VPN_HEARTBEAT_BAN_MS = 48 * 60 * 60 * 1000;
// DevTools próbálkozások: 1-4 figyelmeztető oldal, az 5. után 24 órás
// IP+eszköz tiltás, újabb 5 (összesen 10) után végleges tiltás.
const DEVTOOLS_WARNING_PATH = '/biztonsagi-figyelmeztetes.html';
const DEVTOOLS_TEMP_BAN_AT = 5;
const DEVTOOLS_PERMANENT_BAN_AT = 10;
const DEVTOOLS_BAN_MS = BAN_DURATION_MS;
const DEVTOOLS_BAN_REASON = 'DevTools használata (5 próbálkozás)';
const DEVTOOLS_PERMANENT_REASON = 'DevTools használata (10 próbálkozás)';

function getBanInfo(ip) {
  const entry = bannedIPs.get(ip);
  if (!entry) return null;
  // Régi formátum (csak lejárat számként) kompatibilitás.
  const info = typeof entry === 'number'
    ? { until: entry, reason: '', durationMs: BAN_DURATION_MS }
    : entry;
  if (Date.now() > info.until) { bannedIPs.delete(ip); return null; }
  return info;
}
function isIpBanned(ip) {
  return getBanInfo(ip) !== null;
}
function banIp(ip, durationMs = BAN_DURATION_MS, reason = '') {
  const until = Date.now() + durationMs;
  bannedIPs.set(ip, { until, reason, durationMs });
  // Eszköz szintű tiltás ugyanarra az időtartamra, ha az IP-hez ismert
  // eszköz tartozik (tartós azonosító és/vagy ujjlenyomat).
  if (typeof banDeviceForIp === 'function') {
    banDeviceForIp(ip, until, reason);
  }
  // A session is tiltott állapotba kerül. Így akkor is blokkolva marad
  // IP-váltás/frissítés után, ha az eszköz azonosító vagy ujjlenyomat
  // csak a tiltás után érkezik meg: a későbbi heartbeat utólag köti
  // hozzá az eszköz adatokat ehhez a tiltáshoz.
  if (typeof bindSessionsForIpBan === 'function') {
    bindSessionsForIpBan(ip, until, reason, false);
  }
  savePersistentStateNow();
}
function formatRemainingBanTime(until) {
  const ms = Math.max(0, until - Date.now());
  const totalMinutes = Math.ceil(ms / 60000);
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (hours > 0) return `${hours} óra ${minutes} perc`;
  if (minutes > 0) return `${minutes} perc`;
  return 'kevesebb mint 1 perc';
}
function unbanIp(ip) {
  bannedIPs.delete(ip);
  if (typeof clearDevtoolsAttemptsForIp === 'function') {
    clearDevtoolsAttemptsForIp(ip);
  }
  // IP feloldás az eszköz tiltást is oldja (és fordítva, lásd
  // unbanDevice), különben másik IP-ről továbbra is blokkolna.
  if (typeof unbanDevicesForIp === 'function') unbanDevicesForIp(ip);
  if (typeof clearSessionBansForIp === 'function') {
    clearSessionBansForIp(ip);
  }
  // Admin feloldás után újra ellenőrzünk: a gyorsítótárazott VPN
  // eredmény ne tartsa bent a tiltást a feloldás ellenére.
  if (typeof ipInfoCache !== 'undefined') ipInfoCache.delete(ip);
  if (typeof vpnNotifiedIps !== 'undefined') {
    vpnNotifiedIps.delete(ip);
    // Heartbeat napló kulcsa eredeti IP + VPN IP páros is lehet.
    for (const key of [...vpnNotifiedIps.keys()]) {
      if (key.startsWith(ip + '|')) vpnNotifiedIps.delete(key);
    }
  }
  savePersistentStateNow();
}


// ==========================================
// ESZKÖZ SZINTŰ TILTÁS (tartós azonosító + ujjlenyomat)
// Ugyanarról az eszközről másik internettel/IP-ről se lehessen belépni,
// amíg a tiltás tart. Két réteg:
// 1. Tartós eszköz azonosító cookie + localStorage-ban (a heartbeat
//    kliens generálja és minden kérésben küldi). Szerver oldalon csak
//    a hash-e tárolódik.
// 2. Eszköz ujjlenyomat: a kliens minden elérhető jelből (canvas,
//    WebGL, audio, betűtípusok, képernyő, hardver, nyelv/időzóna,
//    böngésző motor, pluginok, média eszközök száma, tároló, akku,
//    hálózat stb.) komponensenként hash-t küld; nyers ujjlenyomat adat
//    nem kerül sem tárolásra, sem Discord naplóba. Azonosító hiányában
//    (adattörlés/inkognitó) csak erős, többjeles egyezés blokkol.
// 3. Tanuló eszközprofil + valószínűségi pontozás másik böngészőre:
//    minden látogatáskor session/IP alapján gyűjtjük a profil-
//    változatokat, tiltáskor mindegyik tiltás alá kerül. Másik
//    böngészőben stabil eszközjelek és környezeti jelek (város/ISP/
//    alhálózat/idő) együtt döntenek; GPU/font eltérés nem vétó, de
//    környezeti megerősítés nélkül nem blokkolunk.
// 4. Külön hardver profil a böngészőtől lehetőleg független jelekből
//    (fizikai képernyő, normalizált GPU, rendszer betűtípusok,
//    időzóna/nyelv, CPU/RAM, platform, kijelző, érintés, média
//    eszközök). Másik böngészőben a canvas/audio/UA/hanglista eltérhet,
//    de ez nem vétózza a hardver profil szigorú, több ritka jelből
//    álló egyezését.
// Korlát: 100%-os eszközazonosítás weben nincs; másik böngésző a
// legnehezebb eset, és alapos adattörlés + eltérő jelek átjuthat.
// Azonos típusú eszközök hardver jelei is hasonlíthatnak, ezért a
// hardver küszöb szigorú, és megkülönböztető jel eltérése vétóz.
// ==========================================
const DEVICE_COOKIE = 'szaby_device';
const DEVICE_COOKIE_TTL_MS = 365 * 24 * 60 * 60 * 1000;
const bannedDevices = new Map(); // deviceIdHash|fp:<hash> -> { until, reason, ips:Set, fingerprint, notified:Set, permanent }
const FINGERPRINT_COMPONENTS = [
  'canvas', 'webgl', 'audio', 'fonts', 'voices', 'math', 'intl',
  'webglPrecision', 'display', 'input', 'keyboard', 'screen', 'hardware',
  'locale', 'browser', 'media', 'storage', 'battery', 'network', 'misc',
  'server',
  // Böngészők közötti hardver profil (külön pontozással alább).
  'hwScreen', 'hwGpu', 'hwGpuVendor', 'hwGpuCaps', 'hwFonts',
  'hwLocale', 'hwCores', 'hwMemory', 'hwPlatform', 'hwModel',
  'hwDisplay', 'hwInput', 'hwMedia'
];
// Súlyok az erős egyezéshez. Stabil, eszközre jellemző jelek nagyobb
// súllyal; változékony/inkognitóban eltérő jelek (akku, hálózat,
// tároló, média eszközök száma) súly nélkül, hogy se ne segítsék, se
// ne rontsák az egyezést. A böngésző jel a kliensen verziószám nélkül
// készül, ezért frissítés után is egyezhet.
const FINGERPRINT_WEIGHTS = {
  canvas: 3, webgl: 3, audio: 3, fonts: 2, voices: 2, math: 2,
  intl: 1, webglPrecision: 1, display: 1, input: 1, keyboard: 2,
  screen: 2, hardware: 2, locale: 1, browser: 1, media: 0, storage: 0,
  battery: 0, network: 0, misc: 1, server: 1,
  // A hardver profil nem duplázza az általános pontszámot; külön,
  // szigorúbb szabályrendszer értékeli (HARDWARE_PROFILE_WEIGHTS).
  hwScreen: 0, hwGpu: 0, hwGpuVendor: 0, hwGpuCaps: 0, hwFonts: 0,
  hwLocale: 0, hwCores: 0, hwMemory: 0, hwPlatform: 0, hwModel: 0,
  hwDisplay: 0, hwInput: 0, hwMedia: 0
};
// Hardver profil súlyai és kötelező jelei. A GPU és a rendszer
// betűtípusok megkülönböztető jelek: ha bármelyik összehasonlítható
// és eltér, a hardver profil nem blokkol, így azonos modellű másik
// eszköz eltérő GPU/font jellel nem blokkolódik tévesen.
const HARDWARE_PROFILE_WEIGHTS = {
  hwScreen: 3, hwGpu: 3, hwGpuVendor: 1, hwGpuCaps: 2, hwFonts: 2,
  hwLocale: 2, hwCores: 2, hwMemory: 1, hwPlatform: 2, hwModel: 2,
  hwDisplay: 1, hwInput: 1, hwMedia: 1
};
const HARDWARE_PROFILE_MANDATORY = [
  'hwScreen', 'hwGpu', 'hwFonts', 'hwLocale'
];
const FINGERPRINT_HIGH_ENTROPY = [
  'canvas', 'webgl', 'audio', 'fonts', 'voices', 'math'
];
// Horgony jelek: canvas VAGY audio egyezése, vagy ha ezek inkognitóban
// hiányoznak, a WebGL + betűtípusok kombináció egyezése kell az erős
// egyezéshez. Azonos modellű másik eszköz szinte minden más jelet
// (képernyő, hardver, hangok, math, Intl stb.) megoszthat, de a
// canvas/audio renderelés apró eltérései eszközönként különböznek:
// ha a canvas ÉS az audio is összehasonlítható és mindkettő eltér,
// az vétó, ilyenkor nem blokkolunk (azonos modell védelme).
const FINGERPRINT_ANCHORS = ['canvas', 'audio'];

function validDeviceId(id) {
  return typeof id === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(id);
}
function hashDeviceId(id) {
  return crypto.createHash('sha256').update(String(id)).digest('hex');
}
// Eszköz azonosító a kérésből. Heartbeatben a localStorage érték az
// elsődleges: ha IP-váltás/frissítés után a szerver új eszköz cookie-t
// adott ki, az nem fedheti el a böngészőben tárolt régebbi (esetleg
// tiltott) azonosítót. HTML betöltéskor csak cookie áll rendelkezésre.
function getDeviceId(req) {
  const candidates = [
    req.body && typeof req.body === 'object' ? req.body.deviceId : null,
    req.headers && req.headers['x-szaby-device'],
    req.query ? req.query.deviceId : null,
    parseCookies(req)[DEVICE_COOKIE]
  ];
  for (const c of candidates) if (validDeviceId(c)) return c;
  return null;
}
function setDeviceCookie(req, res, id) {
  if (!res || res.headersSent || typeof res.setHeader !== 'function') return;
  if (!validDeviceId(id)) return;
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const prev = res.getHeader && res.getHeader('Set-Cookie');
  const cookie = `${DEVICE_COOKIE}=${encodeURIComponent(id)}; Path=/; HttpOnly; ` +
    `SameSite=Lax; Max-Age=${Math.floor(DEVICE_COOKIE_TTL_MS / 1000)}` +
    (secure ? '; Secure' : '');
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}
// Kliens ujjlenyomat hash-ek ellenőrzése: csak ismert komponensek,
// csak hex hash értékek fogadhatók el.
function sanitizeFingerprint(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const out = {};
  for (const key of FINGERPRINT_COMPONENTS) {
    const v = raw[key];
    if (typeof v === 'string' && /^[a-f0-9]{16,128}$/i.test(v)) {
      out[key] = v.toLowerCase();
    }
  }
  return Object.keys(out).length ? out : null;
}
function fingerprintOverallHash(fingerprint) {
  if (!fingerprint) return null;
  const parts = FINGERPRINT_COMPONENTS
    .filter(k => fingerprint[k]).map(k => `${k}:${fingerprint[k]}`);
  if (!parts.length) return null;
  return crypto.createHash('sha256').update(parts.join('|')).digest('hex');
}
// Ujjlenyomat egyezés pontozása, részleges egyezés kezelésével:
// - csak mindkét oldalon meglévő, súlyozott jelek számítanak;
//   változékony jelek (akku/hálózat/tároló/média) nem rontják az
//   arányt, hiányzó jelek (inkognitó: hanglista, billentyűzet stb.)
//   pedig nem számítanak eltérésnek;
// - a döntés elsősorban az egyezési arányon (egyező súly /
//   összehasonlítható súly) alapul, nem abszolút pontszámon, így
//   csökkentett jelszettel (inkognitó) is blokkol, ha a rendelkezésre
//   álló jelek döntő része egyezik;
// - horgony kell: canvas vagy audio egyezés, hiányukban WebGL +
//   betűtípusok együttes egyezése;
// - vétó: ha a canvas és az audio is összehasonlítható és mindkettő
//   eltér, az általános ujjlenyomat nem blokkol, így azonos modellű
//   másik eszköz (amely minden modell-jelet megoszt) nem blokkolódik
//   tévesen.
// Általános erős egyezés: horgony, legalább 62% arány, legalább 2
// magas entrópiájú jel, és (legalább 5 komponens + 9 pont, vagy
// legalább 4 komponens + 10 pont + 80% arány + 3 magas entrópiájú
// jel).
// Böngészők közötti hardver erős egyezés: fizikai képernyő + GPU +
// rendszer betűtípusok + időzóna/nyelv kötelezően egyezik, CPU vagy
// RAM is megerősíti, legalább 7 hardver komponens és 13 pont egyezik,
// az arány legalább 82%, és legfeljebb egy nem kötelező hardver jel
// tér el. Ilyenkor a canvas/audio/UA/hanglista eltérése (másik
// böngésző) nem vétó. Ha viszont a GPU vagy a betűtípusok eltérnek,
// a hardver profil nem blokkol.
function fingerprintMatchScore(a, b) {
  const result = {
    score: 0, matched: [], mismatched: [], highEntropy: 0,
    anchor: false, anchorVeto: false, comparable: 0, ratio: 0,
    strong: false, generalStrong: false, hardwareStrong: false,
    crossBrowser: false,
    hardware: {
      score: 0, matched: [], mismatched: [], comparable: 0,
      ratio: 0, strong: false
    }
  };
  if (!a || !b) return result;
  for (const key of FINGERPRINT_COMPONENTS) {
    const weight = FINGERPRINT_WEIGHTS[key] || 0;
    if (!weight || !a[key] || !b[key]) continue;
    result.comparable += weight;
    if (a[key] === b[key]) {
      result.score += weight;
      result.matched.push(key);
      if (FINGERPRINT_HIGH_ENTROPY.includes(key)) result.highEntropy++;
    } else {
      result.mismatched.push(key);
    }
  }
  const matched = new Set(result.matched);
  const mismatched = new Set(result.mismatched);
  result.anchor = FINGERPRINT_ANCHORS.some(k => matched.has(k)) ||
    (matched.has('webgl') && matched.has('fonts'));
  result.anchorVeto = FINGERPRINT_ANCHORS.every(k => mismatched.has(k));
  result.ratio = result.comparable
    ? result.score / result.comparable : 0;
  result.generalStrong = result.anchor && !result.anchorVeto &&
    result.ratio >= 0.55 && result.highEntropy >= 2 &&
    ((result.matched.length >= 5 && result.score >= 9) ||
     (result.matched.length >= 4 && result.score >= 10 &&
      result.ratio >= 0.8 && result.highEntropy >= 3));

  // Külön hardver profil: böngésző-specifikus jelek (canvas, audio,
  // hanglista, pluginok, UA/motor, math/Intl formázás) itt nem
  // szerepelnek, ezért másik böngészőben sem vétózzák az egyezést.
  for (const [key, weight] of Object.entries(HARDWARE_PROFILE_WEIGHTS)) {
    if (!a[key] || !b[key]) continue;
    result.hardware.comparable += weight;
    if (a[key] === b[key]) {
      result.hardware.score += weight;
      result.hardware.matched.push(key);
    } else {
      result.hardware.mismatched.push(key);
    }
  }
  const hwMatched = new Set(result.hardware.matched);
  const hwMismatched = new Set(result.hardware.mismatched);
  result.hardware.ratio = result.hardware.comparable
    ? result.hardware.score / result.hardware.comparable : 0;
  result.hardware.strong =
    HARDWARE_PROFILE_MANDATORY.every(k => hwMatched.has(k)) &&
    !HARDWARE_PROFILE_MANDATORY.some(k => hwMismatched.has(k)) &&
    (hwMatched.has('hwCores') || hwMatched.has('hwMemory')) &&
    result.hardware.matched.length >= 6 &&
    result.hardware.score >= 11 &&
    result.hardware.ratio >= 0.75 &&
    result.hardware.mismatched.length <= 1;
  result.hardwareStrong = result.hardware.strong;
  result.crossBrowser = result.hardwareStrong && !result.generalStrong;
  result.strong = result.generalStrong || result.hardwareStrong;
  return result;
}

// ==========================================
// TANULÓ ESZKÖZPROFIL + VALÓSZÍNŰSÉGI PONTOZÁS
// Androidon Chrome/Samsung/Firefox között a GPU maszkolva vagy más
// formában jöhet, a fontlista eltérhet, RAM/modell hiányozhat, a
// canvas/audio pedig böngészőnként más. Ezért minden látogatáskor
// session/IP/eszközazonosító alapján tanuljuk az eszköz profil-
// változatait (több böngészőből is), tiltáskor pedig az összes ismert
// változat tiltás alá kerül. Másik böngészőben valószínűségi pontozás
// dönt: stabil eszközjelek + környezeti jelek (város/ISP/alhálózat/
// tiltás óta eltelt idő). GPU/font eltérés vagy hiány nem vétó, de
// környezeti megerősítés nélkül (másik város és ISP) nem blokkolunk,
// hogy azonos modellű másik eszköz ne blokkolódjon tévesen.
// ==========================================
const learnedDeviceProfiles = new Map();
let learnedProfileSeq = 0;
const LEARNED_PROFILE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const SMART_SIGNAL_WEIGHTS = {
  screen: 18, touch: 5, timezone: 7, language: 5, platform: 6,
  display: 5, cores: 8, memory: 6, gpu: 12, gpuVendor: 4,
  gpuCaps: 6, fonts: 8, model: 8
};
const SMART_SIGNAL_LABELS = {
  screen: 'fizikai képernyő+pixelarány', touch: 'érintőpontok',
  timezone: 'időzóna', language: 'nyelv', platform: 'platform',
  display: 'színskála/HDR', cores: 'CPU magok', memory: 'RAM',
  gpu: 'GPU', gpuVendor: 'GPU gyártó', gpuCaps: 'GPU korlátok',
  fonts: 'betűtípusok', model: 'modell'
};
function normalizeSmartText(value) {
  return String(value || '').normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '').toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ').trim().replace(/\s+/g, ' ');
}
function smartGpuText(value) {
  let text = String(value || '').toLowerCase();
  const angle = text.match(/angle\s*\((.*)\)\s*$/);
  if (angle) text = angle[1];
  text = text
    .replace(/\b(direct3d|opengl es|opengl|vulkan|metal)\s*\d+(\.\d+)*\b/g, ' ')
    .replace(/\b(direct3d|opengl es|opengl|vulkan|metal|angle|renderer|graphics|tm)\b/g, ' ')
    .replace(/\b(qualcomm|arm|apple|intel|nvidia|amd|google|samsung|mediatek|imagination technologies)\b/g, ' ')
    .replace(/\b\d+(\.\d+){2,}\b/g, ' ');
  const tokens = [...new Set(normalizeSmartText(text).split(' ').filter(Boolean))];
  // Maszkolt/általános GPU (pl. Firefox „Generic Renderer”) nem jel.
  if (!tokens.length || tokens.every(t =>
    ['generic', 'renderer', 'unknown', 'masked', 'webgl', 'gpu'].includes(t))) {
    return null;
  }
  return tokens.join(' ');
}
function smartGpuVendor(client) {
  const text = `${(client && client.gpuVendor) || ''} ${(client && client.gpu) || ''}`.toLowerCase();
  for (const vendor of ['qualcomm', 'arm', 'apple', 'intel', 'nvidia',
    'amd', 'google', 'samsung', 'mediatek', 'imagination']) {
    if (text.includes(vendor)) return vendor;
  }
  if (/adreno/.test(text)) return 'qualcomm';
  if (/mali/.test(text)) return 'arm';
  if (/xclipse/.test(text)) return 'samsung';
  if (/powervr/.test(text)) return 'imagination';
  return null;
}
function smartPlatformText(client, userAgent) {
  const ua = String(userAgent || '');
  const raw = `${ua} ${(client && client.platform) || ''} ${(client && client.navigatorPlatform) || ''}`.toLowerCase();
  let os = null;
  if (/android/.test(raw)) os = 'android';
  else if (/iphone|ipad|ipod|ios/.test(raw)) os = 'ios';
  else if (/windows|win32|win64/.test(raw)) os = 'windows';
  else if (/macintosh|mac os|macintel/.test(raw)) os = 'macos';
  else if (/cros|chrome os/.test(raw)) os = 'chromeos';
  else if (/linux/.test(raw)) os = 'linux';
  if (!os) return null;
  let form = 'desktop';
  if (/ipad|tablet/.test(raw) || (os === 'android' && !/mobile/.test(raw) &&
      client && client.mobile === false)) form = 'tablet';
  else if (/iphone|ipod|mobile/.test(raw) || (client && client.mobile === true)) form = 'mobile';
  else if (os === 'android' || os === 'ios') form = 'mobile';
  let arch = '';
  if (/aarch64|arm64|armv8|armv9/.test(raw)) arch = 'arm64';
  else if (/x86_64|amd64|win64|x64/.test(raw)) arch = 'x64';
  else if (/armv7|\barm\b/.test(raw)) arch = 'arm';
  else if (/i686|i386|x86/.test(raw)) arch = 'x86';
  return [os, form, arch].filter(Boolean).join('|');
}
function smartSignalsFromDevice(clientDevice, fingerprint, userAgent) {
  const client = sanitizeClientDevice(clientDevice) || {};
  const fp = sanitizeFingerprint(fingerprint) || {};
  const out = {};
  if (client.screenWidth && client.screenHeight && client.pixelRatio) {
    const dims = [client.screenWidth, client.screenHeight]
      .map(v => Math.round(v * client.pixelRatio)).sort((a, b) => a - b);
    out.screen = `${dims[0]}x${dims[1]}@${Math.round(client.pixelRatio * 1000) / 1000}`;
  } else if (fp.hwScreen) out.screen = `fp:${fp.hwScreen}`;
  if (typeof client.maxTouchPoints === 'number') out.touch = String(Math.round(client.maxTouchPoints));
  else if (typeof client.touch === 'boolean') out.touch = client.touch ? 'touch' : 'none';
  if (client.timezone) out.timezone = normalizeSmartText(client.timezone);
  const language = String(client.language || (client.languages || '').split(',')[0] || '')
    .trim().toLowerCase();
  if (language) out.language = language;
  else if (fp.hwLocale) out.language = `fp:${fp.hwLocale}`;
  const platform = smartPlatformText(client, userAgent);
  if (platform) out.platform = platform;
  else if (fp.hwPlatform) out.platform = `fp:${fp.hwPlatform}`;
  if (client.colorGamut || typeof client.hdr === 'boolean' || client.colorDepth) {
    out.display = [normalizeSmartText(client.colorGamut || ''),
      typeof client.hdr === 'boolean' ? `hdr:${client.hdr ? 1 : 0}` : '',
      client.colorDepth ? `depth:${Math.round(client.colorDepth)}` : '']
      .filter(Boolean).join('|');
  } else if (fp.hwDisplay || fp.display) out.display = `fp:${fp.hwDisplay || fp.display}`;
  if (client.cpuCores) out.cores = String(Math.round(client.cpuCores));
  else if (fp.hwCores) out.cores = `fp:${fp.hwCores}`;
  if (client.deviceMemory) out.memory = String(client.deviceMemory);
  else if (fp.hwMemory) out.memory = `fp:${fp.hwMemory}`;
  const gpu = smartGpuText(client.gpu);
  if (gpu) out.gpu = gpu;
  else if (fp.hwGpu) out.gpu = `fp:${fp.hwGpu}`;
  const vendor = smartGpuVendor(client);
  if (vendor) out.gpuVendor = vendor;
  else if (fp.hwGpuVendor) out.gpuVendor = `fp:${fp.hwGpuVendor}`;
  if (fp.hwGpuCaps) out.gpuCaps = `fp:${fp.hwGpuCaps}`;
  if (fp.hwFonts || fp.fonts) out.fonts = `fp:${fp.hwFonts || fp.fonts}`;
  const model = normalizeSmartText(client.model || '');
  if (model && model.length >= 3) out.model = model;
  else if (fp.hwModel) out.model = `fp:${fp.hwModel}`;
  return Object.keys(out).length ? out : null;
}
function sanitizeGeoContext(ip, geo) {
  if (!geo || typeof geo !== 'object') return null;
  const asnMatch = String(geo.as || geo.asn || '').match(/AS\s*(\d+)/i);
  const ctx = {
    ip: ip || geo.ip || null,
    country: normalizeSmartText(geo.country || geo.countryCode || ''),
    region: normalizeSmartText(geo.regionName || geo.region || ''),
    city: normalizeSmartText(geo.city || ''),
    isp: normalizeSmartText(geo.isp || ''),
    org: normalizeSmartText(geo.org || ''),
    asn: asnMatch ? `as${asnMatch[1]}` : normalizeSmartText(geo.asn || ''),
    seenAt: Date.now()
  };
  return (ctx.country || ctx.city || ctx.isp || ctx.org || ctx.asn) ? ctx : null;
}
function geoContextForIp(ip, geo) {
  if (geo) return sanitizeGeoContext(ip, geo);
  const cached = ip && typeof getCachedIpInfo === 'function'
    ? getCachedIpInfo(ip) : null;
  return cached && !cached.vpn ? sanitizeGeoContext(ip, cached.geo) : null;
}
function ipSubnet(ip, bits) {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4 || parts.some(p => !/^\d+$/.test(p))) return null;
  return bits === 24 ? parts.slice(0, 3).join('.') : parts.slice(0, 2).join('.');
}
function smartContextScore(current, bannedContexts, bannedIps, bannedAt, now = Date.now()) {
  const result = { score: 0, matched: [], city: false, isp: false, subnet: false };
  const contexts = bannedContexts instanceof Map
    ? [...bannedContexts.values()] : (bannedContexts || []);
  let best = null;
  if (current) {
    for (const ctx of contexts) {
      if (!ctx) continue;
      let score = 0;
      const matched = [];
      if (current.country && ctx.country && current.country === ctx.country) {
        score += 4; matched.push('ország');
      }
      if (current.region && ctx.region && current.region === ctx.region) {
        score += 3; matched.push('régió');
      }
      if (current.city && ctx.city && current.city === ctx.city) {
        score += 10; matched.push('város');
      }
      const ispMatch = (current.isp && ctx.isp && current.isp === ctx.isp) ||
        (current.org && ctx.org && current.org === ctx.org) ||
        (current.asn && ctx.asn && current.asn === ctx.asn) ||
        (current.isp && ctx.org && current.isp === ctx.org) ||
        (current.org && ctx.isp && current.org === ctx.isp);
      if (ispMatch) { score += 8; matched.push('ISP/hálózat'); }
      if (!best || score > best.score) {
        best = { score, matched, city: matched.includes('város'), isp: !!ispMatch };
      }
    }
  }
  if (best) {
    result.score += best.score;
    result.matched.push(...best.matched);
    result.city = best.city;
    result.isp = best.isp;
  }
  const currentIp = current && current.ip;
  if (currentIp) {
    let subnetScore = 0;
    for (const bannedIp of bannedIps || []) {
      if (!bannedIp || bannedIp === currentIp) continue;
      if (ipSubnet(currentIp, 24) && ipSubnet(currentIp, 24) === ipSubnet(bannedIp, 24)) {
        subnetScore = Math.max(subnetScore, 8);
      } else if (ipSubnet(currentIp, 16) && ipSubnet(currentIp, 16) === ipSubnet(bannedIp, 16)) {
        subnetScore = Math.max(subnetScore, 3);
      }
    }
    if (subnetScore) {
      result.score += subnetScore;
      result.subnet = subnetScore >= 8;
      result.matched.push(subnetScore >= 8 ? 'IP /24 alhálózat' : 'IP /16 alhálózat');
    }
  }
  if (bannedAt) {
    const ageMs = Math.max(0, now - bannedAt);
    const recency = ageMs <= 60 * 60 * 1000 ? 5
      : ageMs <= 24 * 60 * 60 * 1000 ? 3
      : ageMs <= 48 * 60 * 60 * 1000 ? 1 : 0;
    if (recency) {
      result.score += recency;
      result.matched.push('tiltás óta eltelt idő');
    }
  }
  result.score = Math.min(30, result.score);
  return result;
}
function smartDeviceMatchScore(signals, variantSignals, context = null,
  bannedContexts = null, bannedIps = [], bannedAt = null, now = Date.now()) {
  const result = {
    score: 0, deviceScore: 0, contextScore: 0, matched: [],
    mismatched: [], contextMatched: [], strong: false, near: false,
    probabilistic: true
  };
  if (!signals || !variantSignals) return result;
  for (const [key, weight] of Object.entries(SMART_SIGNAL_WEIGHTS)) {
    if (!signals[key] || !variantSignals[key]) continue;
    // GPU pontos egyezésnél a gyártó nem duplázza a pontot; maszkolt
    // vagy eltérő GPU-nál a gyártó még megerősíthet.
    if (key === 'gpuVendor' && signals.gpu && variantSignals.gpu &&
        signals.gpu === variantSignals.gpu) continue;
    if (signals[key] === variantSignals[key]) {
      result.deviceScore += weight;
      result.matched.push(key);
    } else {
      result.mismatched.push(key);
    }
  }
  const ctx = smartContextScore(context, bannedContexts, bannedIps, bannedAt, now);
  result.contextScore = ctx.score;
  result.contextMatched = ctx.matched;
  result.score = Math.min(100, result.deviceScore + result.contextScore);
  const matched = new Set(result.matched);
  const core = ['screen', 'timezone', 'language'].every(k => matched.has(k));
  const support = ['touch', 'platform', 'display', 'cores']
    .filter(k => matched.has(k)).length;
  // Környezeti kapu: város, ISP vagy /24 alhálózat közül legalább egy
  // kell, és összesen legalább 14 környezeti pont. Így azonos modellű
  // másik eszköz másik városból/ISP-től nem blokkolódik, ugyanaz az
  // eszköz másik böngészőből ugyanabból a városból viszont igen,
  // akkor is, ha GPU/font hiányzik vagy eltér.
  result.strong = core && support >= 1 && result.matched.length >= 5 &&
    result.deviceScore >= 36 && result.contextScore >= 10 &&
    (ctx.city || ctx.isp || ctx.subnet) && result.score >= 58;
  result.near = !result.strong &&
    (result.score >= 50 || result.deviceScore >= 42);
  result.context = ctx;
  return result;
}
function deviceVariantKey(variant) {
  const fpHash = fingerprintOverallHash(variant && variant.fingerprint);
  const signalText = Object.entries((variant && variant.signals) || {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}:${v}`).join('|');
  return crypto.createHash('sha256')
    .update(`${fpHash || ''}|${signalText}`).digest('hex');
}
function addDeviceVariant(list, variant) {
  if (!variant || (!variant.fingerprint && !variant.signals)) return list;
  const clean = {
    fingerprint: sanitizeFingerprint(variant.fingerprint),
    signals: variant.signals || null,
    firstSeen: variant.firstSeen || Date.now(),
    lastSeen: variant.lastSeen || Date.now(),
    count: variant.count || 1
  };
  if (!clean.fingerprint && !clean.signals) return list;
  const key = deviceVariantKey(clean);
  const existing = list.find(v => deviceVariantKey(v) === key);
  if (existing) {
    existing.lastSeen = Math.max(existing.lastSeen || 0, clean.lastSeen);
    existing.count = (existing.count || 1) + (clean.count || 1);
    if (clean.fingerprint) {
      existing.fingerprint = { ...(existing.fingerprint || {}), ...clean.fingerprint };
    }
    if (clean.signals) existing.signals = { ...(existing.signals || {}), ...clean.signals };
  } else {
    list.push(clean);
  }
  if (list.length > 12) {
    list.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
    list.length = 12;
  }
  return list;
}
function mergeDeviceVariants(target, source) {
  for (const variant of source || []) addDeviceVariant(target, variant);
  return target;
}
function mergeGeoContexts(target, source) {
  const entries = source instanceof Map ? source.entries()
    : Object.entries(source || {});
  for (const [ip, ctx] of entries) {
    if (ip && ctx) target.set(ip, { ...(target.get(ip) || {}), ...ctx, ip });
  }
  return target;
}
function pruneLearnedProfiles(now = Date.now()) {
  for (const [id, profile] of learnedDeviceProfiles) {
    if (now > profile.expires) learnedDeviceProfiles.delete(id);
  }
  if (learnedDeviceProfiles.size > 5000) {
    const oldest = [...learnedDeviceProfiles.values()]
      .sort((a, b) => (a.lastSeen || 0) - (b.lastSeen || 0));
    for (const profile of oldest.slice(0, learnedDeviceProfiles.size - 5000)) {
      learnedDeviceProfiles.delete(profile.id);
    }
  }
}
function profilesCompatibleWithSignals(profile, signals) {
  if (!signals || !profile.variants.length) return true;
  return profile.variants.some(variant => {
    const score = smartDeviceMatchScore(signals, variant.signals);
    const coreMismatch = ['screen', 'timezone', 'language', 'platform', 'touch']
      .filter(k => score.mismatched.includes(k)).length;
    return score.deviceScore >= 30 && coreMismatch <= 1;
  });
}
// Tanuló profil: session/eszközazonosító pontosan összeköt, IP alapján
// csak kompatibilis jelekkel egyesítünk (ugyanazon IP mögött több
// eszköz is lehet, pl. háztartás/NAT). Így Chrome és Firefox változata
// ugyanahhoz a profilhoz kerül, másik eszközé nem olvad bele tévesen.
function learnDeviceProfile({ ip = null, sessionId = null, deviceIdHash = null,
  fingerprint = null, clientDevice = null, userAgent = '', geo = null,
  signals = null } = {}) {
  const cleanFingerprint = sanitizeFingerprint(fingerprint);
  const smartSignals = signals || smartSignalsFromDevice(
    clientDevice, cleanFingerprint, userAgent);
  if (!ip && !sessionId && !deviceIdHash) return null;
  if (!cleanFingerprint && !smartSignals && !geo) return null;
  pruneLearnedProfiles();
  const candidates = [];
  for (const profile of learnedDeviceProfiles.values()) {
    const exact = (sessionId && profile.sessionIds.has(sessionId)) ||
      (deviceIdHash && profile.deviceIdHashes.has(deviceIdHash));
    const sameIp = ip && profile.ips.has(ip);
    if (exact || (sameIp && profilesCompatibleWithSignals(profile, smartSignals))) {
      candidates.push(profile);
    }
  }
  let profile = candidates[0] || null;
  if (!profile) {
    profile = {
      id: `profile-${++learnedProfileSeq}`,
      ips: new Set(), sessionIds: new Set(), deviceIdHashes: new Set(),
      variants: [], contexts: new Map(),
      createdAt: Date.now(), lastSeen: Date.now(),
      expires: Date.now() + LEARNED_PROFILE_TTL_MS
    };
    learnedDeviceProfiles.set(profile.id, profile);
  }
  for (const other of candidates.slice(1)) {
    for (const v of other.ips) profile.ips.add(v);
    for (const v of other.sessionIds) profile.sessionIds.add(v);
    for (const v of other.deviceIdHashes) profile.deviceIdHashes.add(v);
    mergeDeviceVariants(profile.variants, other.variants);
    mergeGeoContexts(profile.contexts, other.contexts);
    learnedDeviceProfiles.delete(other.id);
  }
  if (ip) profile.ips.add(ip);
  if (sessionId) profile.sessionIds.add(sessionId);
  if (deviceIdHash) profile.deviceIdHashes.add(deviceIdHash);
  if (cleanFingerprint || smartSignals) {
    addDeviceVariant(profile.variants, {
      fingerprint: cleanFingerprint, signals: smartSignals
    });
  }
  const ctx = sanitizeGeoContext(ip, geo);
  if (ctx && ip) profile.contexts.set(ip, ctx);
  profile.lastSeen = Date.now();
  profile.expires = Date.now() + LEARNED_PROFILE_TTL_MS;
  return profile;
}
function learnedProfilesForBan({ ip = null, sessionId = null,
  deviceIdHash = null, fingerprint = null, signals = null } = {}) {
  pruneLearnedProfiles();
  const out = [];
  for (const profile of learnedDeviceProfiles.values()) {
    const exact = (sessionId && profile.sessionIds.has(sessionId)) ||
      (deviceIdHash && profile.deviceIdHashes.has(deviceIdHash));
    const sameIp = ip && profile.ips.has(ip);
    const fpStrong = fingerprint && profile.variants.some(variant =>
      variant.fingerprint &&
      fingerprintMatchScore(fingerprint, variant.fingerprint).strong);
    const smartCompatible = signals &&
      profilesCompatibleWithSignals(profile, signals);
    if (exact || fpStrong || (sameIp && (!signals || smartCompatible))) {
      out.push(profile);
    }
  }
  return out;
}
async function notifyNearDeviceMatch(ip, fullUrl, near, userAgent) {
  if (!near || !near.entry || !near.score) return false;
  const entry = near.entry;
  if (!entry.alertNotified) entry.alertNotified = new Set();
  const decision = near.banned ? 'blokkolva' : 'beengedve';
  const key = `${near.key}|${ip}|${decision}|${near.score.score}`;
  if (entry.alertNotified.has(key)) return false;
  entry.alertNotified.add(key);
  const matched = near.score.matched
    .map(k => SMART_SIGNAL_LABELS[k] || k).join(', ') || 'nincs';
  const mismatched = near.score.mismatched
    .map(k => SMART_SIGNAL_LABELS[k] || k).join(', ') || 'nincs';
  const context = near.score.contextMatched.join(', ') || 'nincs';
  await postWebhook(ALERT_WEBHOOK, {
    username: 'Eszköz Védelem',
    embeds: [{
      title: near.banned
        ? '🧠 Okos eszközprofil egyezés — blokkolva'
        : '⚠️ Közeli eszközprofil egyezés — beengedve',
      description:
        `**IP-cím:** ${ip}\n` +
        `**Döntés:** ${decision}\n` +
        `**Pontszám:** ${near.score.score}/100 ` +
        `(eszköz: ${near.score.deviceScore}, környezet: ${near.score.contextScore})\n` +
        `**Egyező jelek:** ${matched}\n` +
        `**Eltérő jelek:** ${mismatched}\n` +
        `**Környezeti egyezés:** ${context}\n` +
        `**Oldal:** ${fullUrl}\n` +
        formatDeviceData(ip, userAgent),
      color: near.banned ? 0xff0000 : 0xffa500,
      timestamp: new Date().toISOString()
    }]
  });
  return true;
}

// Szerver oldali ujjlenyomat komponens a kérés fejléceiből: Client
// Hints márkák verzió nélkül, mobil/platform jel, Accept-Language
// elsődleges nyelvei és verzió nélküli User-Agent. Inkognitóban is
// ugyanazt adja, mint normál módban (modell/platform-verzió szándékosan
// nincs benne, azt inkognitóban üresen adhatja a böngésző).
function serverFingerprintComponent(req) {
  const headers = (req && req.headers) || {};
  const brands = String(headers['sec-ch-ua'] || '')
    .split(',')
    .map(part => {
      const m = part.match(/"([^"]+)"/);
      return m ? m[1].trim().toLowerCase() : '';
    })
    .filter(Boolean).sort().join(',');
  const languages = String(headers['accept-language'] || '')
    .split(',')
    .map(part => part.split(';')[0].trim().toLowerCase())
    .filter(Boolean).slice(0, 4).join(',');
  const uaStable = String(headers['user-agent'] || '')
    .replace(/\/[\d.]+/g, '')
    .replace(/\b\d+(\.\d+)+\b/g, '');
  const parts = [
    brands,
    String(headers['sec-ch-ua-mobile'] || ''),
    String(headers['sec-ch-ua-platform'] || '').replace(/"/g, ''),
    languages,
    uaStable
  ].join('|');
  if (!parts.replace(/\|/g, '')) return null;
  return crypto.createHash('sha256').update(parts).digest('hex');
}
function getDeviceBanEntry(key) {
  const entry = bannedDevices.get(key);
  if (!entry) return null;
  if (!entry.permanent && Date.now() > entry.until) {
    bannedDevices.delete(key);
    return null;
  }
  return entry;
}
// Eszköz tiltása azonosítóval és/vagy ujjlenyomattal. Saját/fehérlistás
// IP eszköze nem kerül tiltás alá. Ha ugyanaz az eszköz előbb csak
// ujjlenyomattal, később tartós azonosítóval is ismertté válik (vagy
// fordítva), a bejegyzéseket összevonjuk, különben admin feloldás után
// a másik bejegyzés továbbra is blokkolhatna.
function banDevice({
  deviceIdHash, fingerprint, ip, until, reason, permanent = false,
  sessionId = null, clientDevice = null, userAgent = '', geo = null,
  signals = null
}) {
  if (ip && (MY_IPS.includes(ip) || isWhitelistedIp(ip) || isPrivateIp(ip))) {
    return null;
  }
  const cleanFingerprint = sanitizeFingerprint(fingerprint);
  const fpHash = fingerprintOverallHash(cleanFingerprint);
  const key = deviceIdHash || (fpHash ? `fp:${fpHash}` : null);
  if (!key) return null;

  const matchingKeys = new Set();
  if (getDeviceBanEntry(key)) matchingKeys.add(key);
  if (fpHash && getDeviceBanEntry(`fp:${fpHash}`)) {
    matchingKeys.add(`fp:${fpHash}`);
  }
  for (const [candidateKey, candidate] of [...bannedDevices.entries()]) {
    const active = getDeviceBanEntry(candidateKey);
    if (!active) continue;
    if (deviceIdHash && active.deviceIdHash === deviceIdHash) {
      matchingKeys.add(candidateKey);
    } else if (sessionId && active.sessionIds && active.sessionIds.has(sessionId)) {
      matchingKeys.add(candidateKey);
    } else if (cleanFingerprint && active.fingerprint &&
               fingerprintMatchScore(cleanFingerprint, active.fingerprint).strong) {
      matchingKeys.add(candidateKey);
    }
  }

  const entry = {
    until: 0, reason: '', ips: new Set(), fingerprint: null,
    notified: new Set(), permanent: false, deviceIdHash: null,
    sessionIds: new Set(), variants: [], contexts: new Map(),
    alertNotified: new Set(), profileIds: new Set(), bannedAt: null
  };
  for (const matchingKey of matchingKeys) {
    const old = bannedDevices.get(matchingKey);
    if (!old) continue;
    entry.until = Math.max(entry.until || 0, old.until || 0);
    entry.permanent = entry.permanent || !!old.permanent;
    if (old.reason) entry.reason = old.reason;
    for (const oldIp of old.ips || []) entry.ips.add(oldIp);
    for (const notified of old.notified || []) entry.notified.add(notified);
    for (const oldSessionId of old.sessionIds || []) {
      entry.sessionIds.add(oldSessionId);
    }
    if (old.deviceIdHash) entry.deviceIdHash = old.deviceIdHash;
    if (old.fingerprint) {
      entry.fingerprint = { ...(entry.fingerprint || {}), ...old.fingerprint };
    }
    mergeDeviceVariants(entry.variants, old.variants);
    mergeGeoContexts(entry.contexts, old.contexts);
    for (const alertKey of old.alertNotified || []) entry.alertNotified.add(alertKey);
    for (const profileId of old.profileIds || []) entry.profileIds.add(profileId);
    if (old.bannedAt) {
      entry.bannedAt = entry.bannedAt
        ? Math.min(entry.bannedAt, old.bannedAt) : old.bannedAt;
    }
    if (matchingKey !== key) bannedDevices.delete(matchingKey);
  }

  entry.until = permanent ? Infinity : Math.max(entry.until || 0, until || 0);
  entry.permanent = entry.permanent || permanent;
  if (reason) entry.reason = reason;
  if (ip) entry.ips.add(ip);
  if (deviceIdHash) entry.deviceIdHash = deviceIdHash;
  if (sessionId) entry.sessionIds.add(sessionId);
  if (cleanFingerprint) {
    entry.fingerprint = { ...(entry.fingerprint || {}), ...cleanFingerprint };
  }
  // Tanuló profil összes ismert változata tiltás alá kerül: ha az
  // eszköz korábban Chrome-ból és Firefoxból is járt itt ugyanazzal a
  // sessionnel/IP-vel, mindkét böngésző profilváltozata bekerül.
  const cachedDevice = ip ? getDeviceInfo(ip) : null;
  const effectiveClient = clientDevice || (cachedDevice && cachedDevice.client) || null;
  const effectiveUa = userAgent || (cachedDevice && cachedDevice.userAgent) || '';
  const smartSignals = signals || smartSignalsFromDevice(
    effectiveClient, cleanFingerprint, effectiveUa);
  const learned = learnedProfilesForBan({
    ip, sessionId, deviceIdHash, fingerprint: cleanFingerprint,
    signals: smartSignals
  });
  for (const profile of learned) {
    entry.profileIds.add(profile.id);
    for (const profileIp of profile.ips) entry.ips.add(profileIp);
    for (const profileSession of profile.sessionIds) entry.sessionIds.add(profileSession);
    if (!entry.deviceIdHash && profile.deviceIdHashes.size) {
      entry.deviceIdHash = [...profile.deviceIdHashes][0];
    }
    mergeDeviceVariants(entry.variants, profile.variants);
    mergeGeoContexts(entry.contexts, profile.contexts);
  }
  if (cleanFingerprint || smartSignals) {
    addDeviceVariant(entry.variants, {
      fingerprint: cleanFingerprint, signals: smartSignals
    });
  }
  const ctx = geoContextForIp(ip, geo);
  if (ctx && ip) entry.contexts.set(ip, ctx);
  if (!entry.bannedAt) entry.bannedAt = Date.now();
  bannedDevices.set(key, entry);
  savePersistentStateNow();
  return { key, ...entry };
}
// IP tiltásakor az IP-hez ismert eszköz is tiltás alá kerül.
function banDeviceForIp(ip, until, reason, permanent = false) {
  if (!ip || MY_IPS.includes(ip) || isWhitelistedIp(ip) || isPrivateIp(ip)) {
    return null;
  }
  const info = typeof getDeviceInfo === 'function' ? getDeviceInfo(ip) : null;
  if (!info || (!info.deviceIdHash && !info.fingerprint)) return null;
  return banDevice({
    deviceIdHash: info.deviceIdHash, fingerprint: info.fingerprint,
    ip, until, reason, permanent,
    clientDevice: info.client || null, userAgent: info.userAgent || ''
  });
}
function banPermanentIp(ip, reason = '') {
  permanentBannedIPs.add(ip);
  savePermanentBans();
  banDeviceForIp(ip, Infinity, reason, true);
  if (typeof bindSessionsForIpBan === 'function') {
    bindSessionsForIpBan(ip, Infinity, reason, true);
  }
  savePersistentStateNow();
}
function unbanPermanentIp(ip) {
  permanentBannedIPs.delete(ip);
  savePermanentBans();
  if (typeof clearDevtoolsAttemptsForIp === 'function') {
    clearDevtoolsAttemptsForIp(ip);
  }
  unbanDevicesForIp(ip);
  if (typeof clearSessionBansForIp === 'function') {
    clearSessionBansForIp(ip);
  }
  savePersistentStateNow();
}
// Eszköz feloldása az összekötött IP-k és sessionök tiltását is oldja.
function unbanDevice(key) {
  const entry = bannedDevices.get(key);
  if (!entry) return false;
  bannedDevices.delete(key);
  if (typeof clearDevtoolsAttemptsForDevice === 'function') {
    clearDevtoolsAttemptsForDevice(entry.deviceIdHash || key, [...entry.ips]);
  }
  for (const ip of entry.ips) {
    bannedIPs.delete(ip);
    if (permanentBannedIPs.delete(ip)) savePermanentBans();
    if (typeof ipInfoCache !== 'undefined') ipInfoCache.delete(ip);
    if (typeof vpnNotifiedIps !== 'undefined') {
      vpnNotifiedIps.delete(ip);
      for (const k of [...vpnNotifiedIps.keys()]) {
        if (k.startsWith(ip + '|')) vpnNotifiedIps.delete(k);
      }
    }
  }
  if (typeof clearSessionBansForDevice === 'function') {
    clearSessionBansForDevice(key, entry);
  }
  savePersistentStateNow();
  return true;
}
function unbanDevicesForIp(ip) {
  for (const [key, entry] of [...bannedDevices.entries()]) {
    if (entry.ips && entry.ips.has(ip)) unbanDevice(key);
  }
}
// Tiltott eszköz ellenőrzése: előbb tartós azonosító, utána erős
// ujjlenyomat egyezés. Saját/fehérlistás IP-ről nem blokkolunk.
function checkDeviceBanDetailed(ip, deviceId, fingerprint, options = {}) {
  if (ip && (MY_IPS.includes(ip) || isWhitelistedIp(ip))) {
    return { ban: null, near: null };
  }
  if (validDeviceId(deviceId)) {
    const key = hashDeviceId(deviceId);
    const entry = getDeviceBanEntry(key);
    if (entry) return { ban: { key, entry, match: 'azonosító' }, near: null };
  }
  const fp = sanitizeFingerprint(fingerprint);
  const cachedDevice = ip ? getDeviceInfo(ip) : null;
  const signals = options.signals || smartSignalsFromDevice(
    options.clientDevice || (cachedDevice && cachedDevice.client) || null,
    fp, options.userAgent || (cachedDevice && cachedDevice.userAgent) || '');
  const context = options.geoContext || geoContextForIp(ip, options.geo);
  let bestNear = null;
  for (const [key, entry] of [...bannedDevices.entries()]) {
    const active = getDeviceBanEntry(key);
    if (!active) continue;
    const variants = active.variants && active.variants.length
      ? active.variants
      : (active.fingerprint ? [{ fingerprint: active.fingerprint, signals: null }] : []);
    for (const variant of variants) {
      if (fp && variant.fingerprint) {
        const score = fingerprintMatchScore(fp, variant.fingerprint);
        if (score.strong) {
          // Csak hardver profil egyezik, canvas/audio eltér (másik
          // böngésző vagy azonos modellű másik eszköz): ilyenkor
          // környezeti megerősítés is kell a blokkoláshoz, különben
          // azonos modell másik városból/ISP-től tévesen blokkolódna.
          // Horgonyos általános egyezés (ugyanaz a böngésző,
          // inkognitó) környezet nélkül is blokkol.
          if (score.hardwareStrong && !score.generalStrong) {
            const smart = signals && variant.signals
              ? smartDeviceMatchScore(signals, variant.signals, context,
                  active.contexts, [...(active.ips || [])], active.bannedAt,
                  options.now || Date.now())
              : null;
            if (smart && smart.strong) {
              return {
                ban: { key, entry: active, match: 'okos eszközprofil', score: smart },
                near: { key, entry: active, score: smart, banned: true }
              };
            }
            if (smart && smart.near &&
                (!bestNear || smart.score > bestNear.score.score)) {
              bestNear = { key, entry: active, score: smart, banned: false };
            }
          } else {
            return {
              ban: { key, entry: active, match: 'ujjlenyomat', score },
              near: null
            };
          }
        }
      }
      if (signals && variant.signals) {
        const score = smartDeviceMatchScore(
          signals, variant.signals, context, active.contexts,
          [...(active.ips || [])], active.bannedAt, options.now || Date.now());
        const candidate = { key, entry: active, score, banned: score.strong };
        if (score.strong) {
          return {
            ban: { key, entry: active, match: 'okos eszközprofil', score },
            near: candidate
          };
        }
        if (score.near && (!bestNear || score.score > bestNear.score.score)) {
          bestNear = candidate;
        }
      }
    }
  }
  return { ban: null, near: bestNear };
}
function checkDeviceBan(ip, deviceId, fingerprint, options = {}) {
  return checkDeviceBanDetailed(ip, deviceId, fingerprint, options).ban;
}
// Tiltott eszköz belépési kísérletének naplózása, eszköz+IP páronként
// egyszer, hogy ne spammeljen a Discord.
async function notifyDeviceBanAttempt(ip, fullUrl, deviceBan, userAgent) {
  const { key, entry, match } = deviceBan;
  if (entry.ips && entry.ips.has(ip)) return false;
  const notifyKey = `${key}|${ip}`;
  if (entry.notified.has(notifyKey)) return false;
  entry.notified.add(notifyKey);
  const remaining = entry.permanent ? 'Végleges'
    : formatRemainingBanTime(entry.until);
  await notifyBan({
    ip,
    title: '⛔ Tiltott eszköz próbált belépni másik IP-ről',
    reason: entry.reason || 'Eszköz tiltás',
    duration: remaining,
    page: fullUrl,
    extra: `**Eszköz felismerés:** ${match}\n` +
      `**Hátralévő tiltás:** ${remaining}`,
    userAgent
  });
  return true;
}
function deviceBanInfoForPage(deviceBan) {
  if (!deviceBan) return null;
  const { entry } = deviceBan;
  return {
    until: entry.permanent ? null : entry.until,
    reason: (entry.reason || 'Eszköz tiltás') +
      ' (tiltott eszköz, másik IP-ről sem léphet be)',
    permanent: !!entry.permanent
  };
}

// ==========================================
// LÁTOGATÓ MUNKAMENET (session cookie)
// Az oldal betöltésekor / első heartbeat híváskor HttpOnly cookie-t adunk,
// és szerver oldalon tároljuk, melyik EREDETI (nem VPN) IP-ről érkezett a
// látogató. VPN bekapcsolás után a heartbeat ugyanazzal a cookie-val jön
// (ugyanaz a böngésző), így tudjuk, melyik eredeti IP-ről kapcsolt VPN-re:
// a 48 órás tiltás az eredeti IP-t éri, a VPN IP csak sima VPN blokkot kap.
// ==========================================
const SESSION_COOKIE = 'szaby_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const visitorSessions = new Map(); // session id -> { originalIp, currentIp, userAgent, createdAt, lastSeenAt, expires }

function parseCookies(req) {
  const out = {};
  const header = req.headers && req.headers.cookie;
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (name) {
      try { out[name] = decodeURIComponent(value); } catch { out[name] = value; }
    }
  }
  return out;
}

function validSessionId(id) {
  return typeof id === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(id);
}

// Tartalék session azonosító a kliens localStorage-ából (heartbeat
// törzs/fejléc/paraméter), ha a cookie hiányzik vagy blokkolva van.
function getClientSessionId(req) {
  const candidates = [
    req.body && typeof req.body === 'object' ? req.body.sessionId : null,
    req.headers && req.headers['x-szaby-session'],
    req.query ? req.query.sessionId : null
  ];
  for (const c of candidates) if (validSessionId(c)) return c;
  return null;
}

function findVisitorSession(req) {
  // Heartbeatben a localStorage session az elsődleges. IP-váltás után
  // egy HTML frissítés új session cookie-t adhat ki, mielőtt a heartbeat
  // lefutna; ez nem fedheti el a böngészőben tárolt régebbi sessiont,
  // amelyhez az eredeti IP és az esetleges tiltás tartozik.
  const cookieId = parseCookies(req)[SESSION_COOKIE];
  const candidates = [getClientSessionId(req), cookieId];
  for (const id of candidates) {
    if (!validSessionId(id)) continue;
    const entry = visitorSessions.get(id);
    if (!entry) continue;
    if (Date.now() > entry.expires) {
      visitorSessions.delete(id);
      continue;
    }
    return { id, entry };
  }
  return null;
}

function getVisitorSession(req) {
  const found = findVisitorSession(req);
  return found ? { id: found.id, ...found.entry } : null;
}

function setSessionCookie(req, res, id) {
  if (!res || res.headersSent || typeof res.setHeader !== 'function') return;
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const cookie = `${SESSION_COOKIE}=${encodeURIComponent(id)}; Path=/; HttpOnly; ` +
    `SameSite=Lax; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}` +
    (secure ? '; Secure' : '');
  const prev = res.getHeader && res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}

function activeBanInfoForIp(ip) {
  if (!ip) return null;
  if (typeof permanentBannedIPs !== 'undefined' &&
      permanentBannedIPs.has(ip)) {
    return {
      ip, until: Infinity, reason: 'Végleges tiltás', permanent: true
    };
  }
  const info = getBanInfo(ip);
  return info ? { ip, ...info, permanent: false } : null;
}

function sessionBanInfo(entry) {
  if (!entry) return null;
  if (entry.permanentBan) {
    return {
      ip: entry.originalIp || entry.currentIp || null,
      until: Infinity,
      reason: entry.banReason || 'Eszköz tiltás',
      permanent: true
    };
  }
  if (entry.bannedUntil && Date.now() <= entry.bannedUntil) {
    return {
      ip: entry.originalIp || entry.currentIp || null,
      until: entry.bannedUntil,
      reason: entry.banReason || 'Eszköz tiltás',
      permanent: false
    };
  }
  if (entry.bannedUntil && Date.now() > entry.bannedUntil) {
    entry.bannedUntil = 0;
    entry.banReason = '';
  }
  // Ha a sessionhöz tartozó eredeti IP időközben tiltást kapott, a
  // session akkor is tiltottnak számít, ha a tiltás pillanatában még
  // nem volt ismert az eszköz azonosító/ujjlenyomat.
  return activeBanInfoForIp(entry.originalIp);
}

function markSessionBanned(entry, info) {
  if (!entry || !info) return;
  if (info.permanent) {
    entry.permanentBan = true;
    entry.bannedUntil = Infinity;
  } else {
    entry.bannedUntil = Math.max(entry.bannedUntil || 0, info.until || 0);
  }
  if (info.reason) entry.banReason = info.reason;
  entry.expires = Math.max(
    entry.expires || 0,
    Date.now() + SESSION_TTL_MS,
    info.permanent ? Date.now() + SESSION_TTL_MS : (info.until || 0)
  );
}

function clearSessionBan(entry) {
  if (!entry) return;
  entry.bannedUntil = 0;
  entry.banReason = '';
  entry.permanentBan = false;
}

// Eszköz adat utólagos hozzákötése aktív IP/session tiltáshoz. Ez a
// kulcs ahhoz, hogy internetváltás és frissítés után se engedjen vissza:
// ha a tiltáskor még nem érkezett meg az azonosító/ujjlenyomat, a későbbi
// heartbeat ugyanazzal a sessionnel elküldi, és itt tiltás alá kerül.
function bindDeviceIdentityToActiveBans({
  ip = null, session = null, deviceIdHash = null, fingerprint = null
} = {}) {
  const found = session && session.entry
    ? session
    : session && session.id && visitorSessions.has(session.id)
      ? { id: session.id, entry: visitorSessions.get(session.id) }
      : null;
  const entry = found ? found.entry : null;
  const infos = [];
  const sessionInfo = sessionBanInfo(entry);
  if (sessionInfo) infos.push(sessionInfo);
  for (const candidateIp of [entry && entry.originalIp, ip]) {
    const info = activeBanInfoForIp(candidateIp);
    if (info && !infos.some(existing =>
      existing.ip === info.ip && existing.until === info.until)) {
      infos.push(info);
    }
  }
  if (!infos.length) return null;

  const chosen = infos.find(info => info.permanent) ||
    infos.reduce((best, info) =>
      !best || (info.until || 0) > (best.until || 0) ? info : best, null);
  if (entry) markSessionBanned(entry, chosen);

  const identityHash = deviceIdHash || (entry && entry.deviceIdHash) || null;
  const identityFingerprint = sanitizeFingerprint(fingerprint) ||
    (entry && entry.fingerprint) || null;
  let deviceBan = null;
  if (identityHash || identityFingerprint) {
    deviceBan = banDevice({
      deviceIdHash: identityHash,
      fingerprint: identityFingerprint,
      // A tiltott IP-t kötjük össze, nem feltétlenül az aktuálisat:
      // így a másik IP-ről történő próbálkozás naplózása sem marad el.
      ip: chosen.ip || ip,
      until: chosen.until,
      reason: chosen.reason,
      permanent: !!chosen.permanent,
      sessionId: found ? found.id : null
    });
  }
  return { ...chosen, deviceBan };
}

function rememberSessionDeviceIdentity(req, deviceIdentity, ip = null) {
  const found = findVisitorSession(req);
  if (!found) return null;
  const identity = deviceIdentity || {};
  if (identity.deviceIdHash) found.entry.deviceIdHash = identity.deviceIdHash;
  const fingerprint = sanitizeFingerprint(identity.fingerprint);
  if (fingerprint) {
    found.entry.fingerprint = {
      ...(found.entry.fingerprint || {}), ...fingerprint
    };
  }
  if (identity.clientDevice) found.entry.clientDevice = identity.clientDevice;
  if (identity.userAgent) found.entry.userAgent = String(identity.userAgent).slice(0, 500);
  const learnedProfile = learnDeviceProfile({
    ip: ip || found.entry.originalIp || found.entry.currentIp,
    sessionId: found.id,
    deviceIdHash: found.entry.deviceIdHash,
    fingerprint: found.entry.fingerprint,
    clientDevice: identity.clientDevice || found.entry.clientDevice || null,
    userAgent: identity.userAgent || found.entry.userAgent || '',
    geo: identity.geo || null,
    signals: identity.signals || null
  });
  if (learnedProfile) found.entry.profileId = learnedProfile.id;
  bindDeviceIdentityToActiveBans({
    ip,
    session: found,
    deviceIdHash: found.entry.deviceIdHash,
    fingerprint: found.entry.fingerprint
  });
  return found;
}

// IP tiltásakor minden hozzá tartozó session tiltott állapotba kerül,
// és a sessionhöz már ismert eszköz adat is eszköztiltást kap.
function bindSessionsForIpBan(ip, until, reason, permanent = false) {
  if (!ip) return;
  const info = { ip, until, reason, permanent };
  for (const [id, entry] of visitorSessions.entries()) {
    if (entry.originalIp !== ip && entry.currentIp !== ip) continue;
    markSessionBanned(entry, info);
    if (entry.deviceIdHash || entry.fingerprint) {
      banDevice({
        deviceIdHash: entry.deviceIdHash,
        fingerprint: entry.fingerprint,
        ip,
        until,
        reason,
        permanent,
        sessionId: id
      });
    }
  }
}

function clearSessionBansForIp(ip) {
  if (!ip) return;
  for (const entry of visitorSessions.values()) {
    if (entry.originalIp === ip || entry.currentIp === ip) {
      clearSessionBan(entry);
    }
  }
}

function clearSessionBansForDevice(key, deviceEntry) {
  for (const [id, entry] of visitorSessions.entries()) {
    const sameSession = deviceEntry && deviceEntry.sessionIds &&
      deviceEntry.sessionIds.has(id);
    const sameDevice = entry.deviceIdHash &&
      (entry.deviceIdHash === key ||
       (deviceEntry && entry.deviceIdHash === deviceEntry.deviceIdHash));
    const sameIp = deviceEntry && deviceEntry.ips &&
      (deviceEntry.ips.has(entry.originalIp) ||
       deviceEntry.ips.has(entry.currentIp));
    const sameFingerprint = entry.fingerprint && deviceEntry &&
      deviceEntry.fingerprint &&
      fingerprintMatchScore(entry.fingerprint, deviceEntry.fingerprint).strong;
    if (sameSession || sameDevice || sameIp || sameFingerprint) {
      clearSessionBan(entry);
    }
  }
}

function getSessionBanForRequest(req) {
  const found = findVisitorSession(req);
  if (!found) return null;
  const info = sessionBanInfo(found.entry);
  return info ? { ...info, session: found } : null;
}

// Session létrehozása/frissítése ismert eredeti IP-vel. Csak nyilvános
// IP-t tárolunk eredetiként; VPN IP-t nem rögzítünk új eredetiként
// (updateOriginal=false esetén meglévő sessiont csak érintünk).
// Tiltott session eredeti IP-jét IP-váltás/frissítés nem írhatja felül,
// különben a tiltás nyoma elveszne és visszaengedne.
function ensureVisitorSession(req, res, ip, userAgent, updateOriginal = true) {
  const existing = findVisitorSession(req);
  const now = Date.now();
  if (existing) {
    const entry = existing.entry;
    entry.currentIp = ip || entry.currentIp;
    entry.lastSeenAt = now;
    entry.expires = Math.max(now + SESSION_TTL_MS, entry.expires || 0);
    if (userAgent) entry.userAgent = String(userAgent).slice(0, 500);
    const banned = sessionBanInfo(entry);
    if (banned) markSessionBanned(entry, banned);
    if (updateOriginal && ip && !isPrivateIp(ip) && !banned &&
        !activeBanInfoForIp(ip)) {
      entry.originalIp = ip;
    }
    // Ha a cookie hiányzott vagy újabb session cookie fedné el a
    // localStorage sessiont, újra kiadjuk a cookie-t a régi azonosítóval.
    if (res && parseCookies(req)[SESSION_COOKIE] !== existing.id) {
      setSessionCookie(req, res, existing.id);
    }
    return { id: existing.id, ...entry };
  }
  if (!updateOriginal || !ip || isPrivateIp(ip)) return null;
  // A kliens localStorage vagy meglévő cookie azonosítóját átvesszük, ha
  // érvényes és még nem létezik hozzá session: így cookie/session
  // folytonosság mellett köthető össze az eredeti IP a későbbi IP-vel.
  const clientId = getClientSessionId(req);
  const cookieId = parseCookies(req)[SESSION_COOKIE];
  const reusableId = [clientId, cookieId].find(id =>
    validSessionId(id) && !visitorSessions.has(id));
  const id = reusableId || crypto.randomBytes(32).toString('base64url');
  const entry = {
    originalIp: ip,
    currentIp: ip,
    userAgent: userAgent ? String(userAgent).slice(0, 500) : '',
    createdAt: now,
    lastSeenAt: now,
    expires: now + SESSION_TTL_MS,
    deviceIdHash: null,
    fingerprint: null,
    bannedUntil: 0,
    banReason: '',
    permanentBan: false
  };
  visitorSessions.set(id, entry);
  setSessionCookie(req, res, id);
  return { id, ...entry };
}

function touchVisitorSession(req, ip, userAgent) {
  return ensureVisitorSession(req, null, ip, userAgent, false);
}

function getSessionOriginalIp(req) {
  const session = getVisitorSession(req);
  return session ? session.originalIp : null;
}

// A heartbeat válaszban visszaadjuk a session azonosítót, hogy a
// kliens localStorage-ban tárolhassa tartaléknak (cookie blokkolás
// esetén is összeköthető maradjon az eredeti IP).
function sessionIdForResponse(req) {
  const session = getVisitorSession(req);
  if (session) return session.id;
  const clientId = getClientSessionId(req);
  if (clientId) return clientId;
  const cookieId = parseCookies(req)[SESSION_COOKIE];
  return validSessionId(cookieId) ? cookieId : null;
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of bannedIPs) { const until = typeof entry === 'number' ? entry : entry.until; if (now > until) bannedIPs.delete(ip); }
  for (const [ip, entry] of ipInfoCache) if (now > entry.expires) ipInfoCache.delete(ip);
  for (const [ip, entry] of deviceInfoCache) if (now > entry.expires) deviceInfoCache.delete(ip);
  for (const [id, entry] of visitorSessions) if (now > entry.expires) visitorSessions.delete(id);
  for (const [key, entry] of bannedDevices) if (!entry.permanent && now > entry.until) bannedDevices.delete(key);
  pruneLearnedProfiles(now);
}, 60 * 60 * 1000).unref?.();

// Végleges tiltások fájlban (DATA_DIR/banned-permanent-ips.json)
const permanentBanFile = path.join(DATA_DIR, 'banned-permanent-ips.json');
let permanentBannedIPs = new Set();
const localPermanentBanIps = new Set();
try {
  const data = JSON.parse(fs.readFileSync(permanentBanFile, 'utf8'));
  if (Array.isArray(data.ips)) {
    for (const ip of data.ips) localPermanentBanIps.add(normalizeIp(ip));
  }
} catch { /* nincs még fájl */ }

function savePermanentBans() {
  try {
    fs.writeFileSync(permanentBanFile,
      JSON.stringify({ ips: [...permanentBannedIPs] }, null, 2), 'utf8');
  } catch (e) {
    console.error('Végleges tiltások mentési hiba:', e.message);
  }
}

const badCombAttempts = new Map();
const MAX_BAD_ATTEMPTS = 5;
const ATTEMPT_RESET_MS = 60 * 60 * 1000;
function recordBadAttempt(ip) {
  const data = badCombAttempts.get(ip) || { count: 0, firstAttempt: Date.now(), lastAttempt: 0 };
  if (Date.now() - (data.lastAttempt || data.firstAttempt) > ATTEMPT_RESET_MS) {
    data.count = 0;
    data.firstAttempt = Date.now();
  }
  data.count++;
  data.lastAttempt = Date.now();
  badCombAttempts.set(ip, data);
  return data.count;
}

// ==========================================
// DEVTOOLS PRÓBÁLKOZÁSOK ÉS FOKOZATOS TILTÁS
// 1-4: modern figyelmeztető oldal, vissza lehet lépni a főoldalra.
// 5: 24 órás IP + eszköz/session tiltás.
// 6-9: további megerősített próbálkozás a figyelmeztető oldalon vagy
//      a tiltás lejárta után; a számláló nem nullázódik magától.
// 10: végleges IP + eszköz/session tiltás.
// A számláló IP, session-hash és eszköz-hash alapján is összekötődik,
// így IP-váltással vagy új sessionnel nem indul újra nulláról, amíg az
// eszköz azonosítható. Admin feloldás/nullázás törli a számlálót is.
// A rekordok fájlba is mentődnek (best effort): Render újraindítás után
// megmaradhatnak, de újratelepítéskor az ingyenes fájlrendszer miatt
// elveszhetnek, ugyanúgy, mint a többi fájlba mentett adat.
// ==========================================
const devtoolsAttemptsFile = path.join(DATA_DIR, 'devtools-attempts.json');
const devtoolsAttemptRecords = new Map(); // id -> record
const devtoolsAttemptIndex = new Map(); // identity key -> record id

function hashIdentityValue(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function devtoolsIdentity(req) {
  const ip = getClientIp(req);
  const session = findVisitorSession(req);
  const cookieSessionId = parseCookies(req)[SESSION_COOKIE];
  const sessionId = getClientSessionId(req) ||
    (session ? session.id : null) ||
    (validSessionId(cookieSessionId) ? cookieSessionId : null);
  const deviceId = getDeviceId(req);
  return {
    ip,
    session,
    sessionId,
    sessionHash: sessionId ? hashIdentityValue(sessionId) : null,
    deviceId,
    deviceIdHash: deviceId ? hashDeviceId(deviceId) : null,
    exempt: !!(ip && (MY_IPS.includes(ip) || isWhitelistedIp(ip)))
  };
}

function devtoolsIdentityKeys(identity) {
  const keys = [];
  if (identity.deviceIdHash) keys.push(`device:${identity.deviceIdHash}`);
  if (identity.sessionHash) keys.push(`session:${identity.sessionHash}`);
  if (identity.ip) keys.push(`ip:${identity.ip}`);
  return keys;
}

function indexDevtoolsRecord(record) {
  for (const ip of record.ips || []) {
    devtoolsAttemptIndex.set(`ip:${ip}`, record.id);
  }
  for (const hash of record.sessionHashes || []) {
    devtoolsAttemptIndex.set(`session:${hash}`, record.id);
  }
  for (const hash of record.deviceIdHashes || []) {
    devtoolsAttemptIndex.set(`device:${hash}`, record.id);
  }
}

function saveDevtoolsAttempts() {
  try {
    const records = [...devtoolsAttemptRecords.values()].map(record => ({
      id: record.id,
      count: record.count,
      firstAt: record.firstAt,
      lastAt: record.lastAt,
      lastPage: record.lastPage,
      lastSource: record.lastSource,
      ips: [...record.ips],
      sessionHashes: [...record.sessionHashes],
      deviceIdHashes: [...record.deviceIdHashes],
      attemptIds: [...record.attemptIds].slice(-30),
      temporaryBanUntil: record.temporaryBanUntil || 0,
      permanent: !!record.permanent,
      permanentAt: record.permanentAt || 0
    }));
    fs.writeFileSync(devtoolsAttemptsFile,
      JSON.stringify({ records }, null, 2), 'utf8');
  } catch (e) {
    console.error('DevTools próbálkozások mentési hiba:', e.message);
  }
}

function normalizeDevtoolsRecord(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const count = Math.max(0, Math.min(DEVTOOLS_PERMANENT_BAN_AT,
    parseInt(raw.count, 10) || 0));
  if (!count) return null;
  return {
    id: typeof raw.id === 'string' && /^[A-Za-z0-9_-]{8,80}$/.test(raw.id)
      ? raw.id : crypto.randomBytes(12).toString('base64url'),
    count,
    firstAt: Number(raw.firstAt) || Date.now(),
    lastAt: Number(raw.lastAt) || Date.now(),
    lastPage: typeof raw.lastPage === 'string' ? raw.lastPage.slice(0, 200) : '',
    lastSource: typeof raw.lastSource === 'string' ? raw.lastSource.slice(0, 40) : '',
    ips: new Set((Array.isArray(raw.ips) ? raw.ips : [])
      .map(normalizeIp).filter(ip => net.isIP(ip))),
    sessionHashes: new Set((Array.isArray(raw.sessionHashes)
      ? raw.sessionHashes : []).filter(v => /^[a-f0-9]{64}$/i.test(v))),
    deviceIdHashes: new Set((Array.isArray(raw.deviceIdHashes)
      ? raw.deviceIdHashes : []).filter(v => /^[a-f0-9]{64}$/i.test(v))),
    attemptIds: new Set((Array.isArray(raw.attemptIds) ? raw.attemptIds : [])
      .filter(v => typeof v === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(v))
      .slice(-30)),
    temporaryBanUntil: Number(raw.temporaryBanUntil) || 0,
    permanent: !!raw.permanent || count >= DEVTOOLS_PERMANENT_BAN_AT,
    permanentAt: Number(raw.permanentAt) || 0
  };
}

try {
  const parsed = JSON.parse(fs.readFileSync(devtoolsAttemptsFile, 'utf8'));
  for (const raw of Array.isArray(parsed.records) ? parsed.records : []) {
    const record = normalizeDevtoolsRecord(raw);
    if (!record) continue;
    devtoolsAttemptRecords.set(record.id, record);
    indexDevtoolsRecord(record);
    // Újraindítás után is érvényesítjük a még élő DevTools tiltást.
    if (record.permanent) {
      for (const ip of record.ips) permanentBannedIPs.add(ip);
    } else if (record.temporaryBanUntil > Date.now()) {
      for (const ip of record.ips) {
        bannedIPs.set(ip, {
          until: record.temporaryBanUntil,
          reason: DEVTOOLS_BAN_REASON,
          durationMs: DEVTOOLS_BAN_MS
        });
        bindSessionsForIpBan(ip, record.temporaryBanUntil,
          DEVTOOLS_BAN_REASON, false);
      }
    }
  }
  if ([...devtoolsAttemptRecords.values()].some(r => r.permanent)) {
    savePermanentBans();
  }
} catch { /* nincs még DevTools számláló fájl */ }

function findDevtoolsRecord(identity) {
  const found = [];
  for (const key of devtoolsIdentityKeys(identity)) {
    const id = devtoolsAttemptIndex.get(key);
    const record = id ? devtoolsAttemptRecords.get(id) : null;
    if (record && !found.includes(record)) found.push(record);
  }
  if (!found.length) return null;
  found.sort((a, b) => b.count - a.count || b.lastAt - a.lastAt);
  const main = found[0];
  // Ugyanaz a látogató több rekordban is szerepelhet (pl. előbb csak IP,
  // később eszközazonosító alapján). Összevonjuk őket; a számlálónál a
  // nagyobb értéket tartjuk meg, hogy összevonáskor ne ugorjon hirtelen
  // végleges tiltásba.
  for (const other of found.slice(1)) {
    main.firstAt = Math.min(main.firstAt, other.firstAt);
    main.lastAt = Math.max(main.lastAt, other.lastAt);
    main.temporaryBanUntil = Math.max(
      main.temporaryBanUntil || 0, other.temporaryBanUntil || 0);
    main.permanent = main.permanent || other.permanent;
    main.permanentAt = main.permanentAt || other.permanentAt || 0;
    for (const ip of other.ips) main.ips.add(ip);
    for (const hash of other.sessionHashes) main.sessionHashes.add(hash);
    for (const hash of other.deviceIdHashes) main.deviceIdHashes.add(hash);
    for (const attemptId of other.attemptIds) main.attemptIds.add(attemptId);
    devtoolsAttemptRecords.delete(other.id);
  }
  if (identity.ip) main.ips.add(identity.ip);
  if (identity.sessionHash) main.sessionHashes.add(identity.sessionHash);
  if (identity.deviceIdHash) main.deviceIdHashes.add(identity.deviceIdHash);
  indexDevtoolsRecord(main);
  return main;
}

function createDevtoolsRecord(identity) {
  const record = {
    id: crypto.randomBytes(12).toString('base64url'),
    count: 0,
    firstAt: Date.now(),
    lastAt: Date.now(),
    lastPage: '',
    lastSource: '',
    ips: new Set(identity.ip ? [identity.ip] : []),
    sessionHashes: new Set(identity.sessionHash ? [identity.sessionHash] : []),
    deviceIdHashes: new Set(
      identity.deviceIdHash ? [identity.deviceIdHash] : []),
    attemptIds: new Set(),
    temporaryBanUntil: 0,
    permanent: false,
    permanentAt: 0
  };
  devtoolsAttemptRecords.set(record.id, record);
  indexDevtoolsRecord(record);
  return record;
}

function deleteDevtoolsRecord(record) {
  if (!record) return false;
  devtoolsAttemptRecords.delete(record.id);
  for (const [key, id] of [...devtoolsAttemptIndex.entries()]) {
    if (id === record.id) devtoolsAttemptIndex.delete(key);
  }
  saveDevtoolsAttempts();
  return true;
}

function clearDevtoolsAttemptsForIp(ip) {
  if (!ip) return 0;
  let cleared = 0;
  for (const record of [...devtoolsAttemptRecords.values()]) {
    if (record.ips.has(ip) && deleteDevtoolsRecord(record)) cleared++;
  }
  return cleared;
}

function clearDevtoolsAttemptsForDevice(deviceIdHash, ips = []) {
  let cleared = 0;
  for (const record of [...devtoolsAttemptRecords.values()]) {
    const sameDevice = deviceIdHash && record.deviceIdHashes.has(deviceIdHash);
    const sameIp = (ips || []).some(ip => record.ips.has(ip));
    if ((sameDevice || sameIp) && deleteDevtoolsRecord(record)) cleared++;
  }
  return cleared;
}

function resetDevtoolsAttemptsById(id) {
  const record = devtoolsAttemptRecords.get(id);
  if (!record) return null;
  const ips = [...record.ips];
  const deviceIdHashes = [...record.deviceIdHashes];
  deleteDevtoolsRecord(record);
  for (const ip of ips) {
    bannedIPs.delete(ip);
    if (permanentBannedIPs.delete(ip)) savePermanentBans();
    if (typeof ipInfoCache !== 'undefined') ipInfoCache.delete(ip);
    clearSessionBansForIp(ip);
    unbanDevicesForIp(ip);
  }
  for (const hash of deviceIdHashes) unbanDevice(hash);
  savePersistentStateNow();
  return { ips, deviceIdHashes };
}

function devtoolsActiveBan(identity, record) {
  const now = Date.now();
  if (record && (record.permanent ||
      record.count >= DEVTOOLS_PERMANENT_BAN_AT)) {
    return { permanent: true, until: null, reason: DEVTOOLS_PERMANENT_REASON };
  }
  if (identity.ip && permanentBannedIPs.has(identity.ip)) {
    return { permanent: true, until: null, reason: 'Végleges tiltás' };
  }
  const sessionBan = identity.session
    ? sessionBanInfo(identity.session.entry) : null;
  if (sessionBan) {
    return {
      permanent: !!sessionBan.permanent,
      until: sessionBan.permanent ? null : sessionBan.until,
      reason: sessionBan.reason || 'Eszköz tiltás'
    };
  }
  const deviceBan = identity.exempt ? null
    : checkDeviceBan(identity.ip, identity.deviceId, null);
  if (deviceBan) {
    return {
      permanent: !!deviceBan.entry.permanent,
      until: deviceBan.entry.permanent ? null : deviceBan.entry.until,
      reason: deviceBan.entry.reason || 'Eszköz tiltás'
    };
  }
  const ipBan = identity.ip ? getBanInfo(identity.ip) : null;
  if (ipBan) {
    return { permanent: false, until: ipBan.until, reason: ipBan.reason || '' };
  }
  if (record && record.temporaryBanUntil > now) {
    return {
      permanent: false,
      until: record.temporaryBanUntil,
      reason: DEVTOOLS_BAN_REASON
    };
  }
  return null;
}

function devtoolsStatus(identity, record, extra = {}) {
  const count = record ? record.count : 0;
  const activeBan = identity.exempt ? null
    : devtoolsActiveBan(identity, record);
  const stage = identity.exempt ? 'exempt'
    : activeBan && activeBan.permanent ? 'permanent'
    : activeBan ? 'temporary'
    : 'warning';
  return {
    ok: true,
    counted: !!extra.counted,
    duplicate: !!extra.duplicate,
    exempt: !!identity.exempt,
    count,
    phase: count < DEVTOOLS_TEMP_BAN_AT ? 1 : 2,
    stage,
    banned: !!activeBan,
    permanent: !!(activeBan && activeBan.permanent),
    banUntil: activeBan && activeBan.until
      ? new Date(activeBan.until).toISOString() : null,
    remainingMs: activeBan && activeBan.until
      ? Math.max(0, activeBan.until - Date.now()) : 0,
    reason: activeBan ? activeBan.reason : '',
    remainingToTemporaryBan: Math.max(0, DEVTOOLS_TEMP_BAN_AT - count),
    remainingToPermanentBan: Math.max(0, DEVTOOLS_PERMANENT_BAN_AT - count),
    redirect: DEVTOOLS_WARNING_PATH
  };
}

function applyDevtoolsBan(req, identity, record, permanent) {
  const reason = permanent
    ? DEVTOOLS_PERMANENT_REASON : DEVTOOLS_BAN_REASON;
  const until = permanent ? Infinity : record.temporaryBanUntil;
  for (const ip of record.ips) {
    if (permanent) banPermanentIp(ip, reason);
    else banIp(ip, Math.max(1000, until - Date.now()), reason);
  }
  const session = identity.session || findVisitorSession(req);
  const fingerprint = (session && session.entry && session.entry.fingerprint) ||
    (identity.ip && getDeviceInfo(identity.ip)
      ? getDeviceInfo(identity.ip).fingerprint : null);
  if (identity.deviceIdHash || fingerprint) {
    banDevice({
      deviceIdHash: identity.deviceIdHash,
      fingerprint,
      ip: identity.ip,
      until,
      reason,
      permanent,
      sessionId: identity.sessionId
    });
  }
  if (session) {
    markSessionBanned(session.entry, {
      ip: identity.ip, until, reason, permanent
    });
  }
}

async function notifyDevtoolsAttempt(identity, record, status, page, source, req) {
  const ip = identity.ip;
  const fullPage = page
    ? `${getPublicProtocol(req)}://${getPublicHost(req)}${page}` : '';
  const extra = `**Próbálkozások:** ${record.count}/${DEVTOOLS_PERMANENT_BAN_AT}\n` +
    `**Észlelés:** ${source === 'key' ? 'DevTools billentyűkombináció'
      : source === 'size' ? 'dokkolt DevTools méretjel'
      : 'csatolt DevTools'}`;
  if (record.count === DEVTOOLS_TEMP_BAN_AT) {
    await notifyBan({
      ip,
      title: '⛔ DevTools tiltás (5 próbálkozás)',
      reason: DEVTOOLS_BAN_REASON,
      duration: '24 óra',
      page: fullPage,
      extra,
      userAgent: req.headers['user-agent'] || ''
    });
    return;
  }
  if (record.count >= DEVTOOLS_PERMANENT_BAN_AT) {
    await notifyBan({
      ip,
      title: '⛔ DevTools végleges tiltás (10 próbálkozás)',
      reason: DEVTOOLS_PERMANENT_REASON,
      duration: 'Végleges (örök ban)',
      page: fullPage,
      extra,
      userAgent: req.headers['user-agent'] || ''
    });
    return;
  }
  await postWebhook(ALERT_WEBHOOK, {
    username: 'DevTools Figyelő',
    embeds: [{
      title: `DevTools próbálkozás (${record.count}/${DEVTOOLS_PERMANENT_BAN_AT})`,
      description: `**IP:** ${ip}\n${extra}` +
        (fullPage ? `\n**Oldal:** ${fullPage}` : '') +
        (status.banned
          ? `\n**Állapot:** tiltás alatt, végleges tiltásig még ` +
            `${status.remainingToPermanentBan} próbálkozás`
          : `\n**Állapot:** figyelmeztetés, 24 órás tiltásig még ` +
            `${status.remainingToTemporaryBan} próbálkozás`) +
        '\n' + formatDeviceData(ip, req.headers['user-agent'] || ''),
      color: 0xffa500,
      timestamp: new Date().toISOString()
    }]
  });
}

async function recordDevtoolsAttempt(req, { source, page, attemptId }) {
  const identity = devtoolsIdentity(req);
  if (identity.exempt) {
    return devtoolsStatus(identity, null, { counted: false });
  }
  const record = findDevtoolsRecord(identity) || createDevtoolsRecord(identity);
  if (attemptId && record.attemptIds.has(attemptId)) {
    return devtoolsStatus(identity, record, { duplicate: true });
  }
  if (record.count >= DEVTOOLS_PERMANENT_BAN_AT) {
    record.permanent = true;
    if (attemptId) record.attemptIds.add(attemptId);
    record.lastAt = Date.now();
    record.lastPage = page || record.lastPage;
    record.lastSource = source || record.lastSource;
    applyDevtoolsBan(req, identity, record, true);
    saveDevtoolsAttempts();
    return devtoolsStatus(identity, record, { counted: false });
  }

  record.count = Math.min(DEVTOOLS_PERMANENT_BAN_AT, record.count + 1);
  record.lastAt = Date.now();
  record.lastPage = page || '';
  record.lastSource = source || 'guard';
  if (attemptId) {
    record.attemptIds.add(attemptId);
    while (record.attemptIds.size > 30) {
      record.attemptIds.delete(record.attemptIds.values().next().value);
    }
  }
  if (identity.ip) record.ips.add(identity.ip);
  if (identity.sessionHash) record.sessionHashes.add(identity.sessionHash);
  if (identity.deviceIdHash) record.deviceIdHashes.add(identity.deviceIdHash);
  indexDevtoolsRecord(record);

  if (record.count === DEVTOOLS_TEMP_BAN_AT) {
    record.temporaryBanUntil = Date.now() + DEVTOOLS_BAN_MS;
    applyDevtoolsBan(req, identity, record, false);
  } else if (record.count >= DEVTOOLS_PERMANENT_BAN_AT) {
    record.permanent = true;
    record.permanentAt = Date.now();
    applyDevtoolsBan(req, identity, record, true);
  }
  saveDevtoolsAttempts();
  const status = devtoolsStatus(identity, record, { counted: true });
  notifyDevtoolsAttempt(identity, record, status, page, source, req)
    .catch(e => console.error('DevTools napló hiba:', e.message));
  return status;
}

function devtoolsAdminList() {
  return [...devtoolsAttemptRecords.values()]
    .sort((a, b) => b.lastAt - a.lastAt)
    .map(record => ({
      id: record.id,
      count: record.count,
      ips: [...record.ips],
      lastAt: new Date(record.lastAt).toISOString(),
      lastPage: record.lastPage || '',
      temporaryBanUntil: record.temporaryBanUntil > Date.now()
        ? new Date(record.temporaryBanUntil).toISOString() : null,
      permanent: !!record.permanent
    }));
}

// ==========================================
// LÁTOGATÓK + SAJÁT SZÁMLÁLÓ
// ==========================================
const recentVisitors = []; // { time, ip, page, country, city, vpn }
function recordVisitor(entry) {
  recentVisitors.unshift(entry);
  if (recentVisitors.length > 100) recentVisitors.length = 100;
  return entry;
}

const counterFile = path.join(DATA_DIR, 'counter-data.json');
let counterData = { totalVisits: 0, days: {} };
try {
  const parsed = JSON.parse(fs.readFileSync(counterFile, 'utf8'));
  if (parsed && typeof parsed.totalVisits === 'number') counterData = parsed;
} catch { /* indul üresen */ }

let counterSaveTimer = null;
function saveCounterSoon() {
  if (counterSaveTimer) return;
  counterSaveTimer = setTimeout(() => {
    counterSaveTimer = null;
    try { fs.writeFileSync(counterFile, JSON.stringify(counterData), 'utf8'); }
    catch (e) { console.error('Számláló mentési hiba:', e.message); }
  }, 2000);
  counterSaveTimer.unref?.();
}

function countVisit(ip) {
  counterData.totalVisits++;
  const today = new Date().toISOString().slice(0, 10);
  if (!counterData.days[today]) counterData.days[today] = [];
  // Az IP-t csak hash-elve tároljuk az egyedi látogató számoláshoz.
  const hash = crypto.createHash('sha256').update(ip).digest('hex').slice(0, 16);
  if (!counterData.days[today].includes(hash)) counterData.days[today].push(hash);
  // Régi napok takarítása (30 napnál régebbiek törlése)
  for (const day of Object.keys(counterData.days)) {
    if (Date.now() - new Date(day).getTime() > 30 * 24 * 60 * 60 * 1000) {
      delete counterData.days[day];
    }
  }
  saveCounterSoon();
}

function counterSummary() {
  const today = new Date().toISOString().slice(0, 10);
  return {
    count: counterData.totalVisits,
    totalVisits: counterData.totalVisits,
    uniqueToday: (counterData.days[today] || []).length
  };
}

// ==========================================
// MIDDLEWARE-EK
// ==========================================
app.use(compression());
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  // Fájlvédelem / hotlink elleni fejlécek: más oldal ne ágyazhassa be
  // a fájlokat, és a válaszok ne kerüljenek idegen környezetbe.
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  res.setHeader('X-Download-Options', 'noopen');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('Origin-Agent-Cluster', '?1');
  // Éles CSP (2027-01-01, 3. szakasz): külső script és külső
  // adatküldés blokkolva, minden próbálkozás jelentést kap.
  res.setHeader('Content-Security-Policy',
    "default-src 'self' https: data: blob:; " +
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://challenges.cloudflare.com https://cdnjs.cloudflare.com https://cdn.tailwindcss.com https://unpkg.com; " +
    "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; " +
    "img-src 'self' data: blob: https:; media-src 'self' blob: https:; " +
    "font-src 'self' data: https://cdnjs.cloudflare.com https://fonts.gstatic.com; " +
    "connect-src 'self' https://challenges.cloudflare.com https://api.lanyard.rest; frame-src https://challenges.cloudflare.com; form-action 'self'; " +
    "worker-src 'self' blob:; object-src 'none'; base-uri 'self'; " +
    "frame-ancestors 'self'; report-uri /api/csp-report");
  // Client Hints kérése a következő kérésektől (márkák, platform,
  // modell a naplóhoz; az ujjlenyomatba csak a stabil, inkognitóban
  // is azonos részek kerülnek).
  res.setHeader('Accept-CH',
    'Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-UA-Platform, Sec-CH-UA-Model, ' +
    'Sec-CH-UA-Platform-Version, Sec-CH-UA-Arch, Sec-CH-UA-Bitness');
  next();
});

// ==========================================
// BIZTONSÁGI ESEMÉNY NAPLÓ + DOMAIN ELLENŐRZÉS + CSP JELENTÉS
// (2027-01-01, második védelmi lista 4/5. pont)
// ==========================================
const securityLogThrottle = new Map(); // kulcs -> utolsó log ideje
function securityLogAllowed(key, windowMs) {
  const now = Date.now();
  const last = securityLogThrottle.get(key) || 0;
  if (now - last < windowMs) return false;
  securityLogThrottle.set(key, now);
  if (securityLogThrottle.size > 5000) securityLogThrottle.clear();
  return true;
}
let securityChain = []; // { t, title, hash } láncolt ellenőrző kóddal
function appendSecurityChain(title) {
  const prev = securityChain.length ? securityChain[securityChain.length - 1].hash : 'SZABY-START';
  const t = new Date().toISOString();
  const hash = crypto.createHash('sha256').update(prev + '|' + t + '|' + title).digest('hex');
  securityChain.push({ t, title: String(title).slice(0, 120), hash });
  if (securityChain.length > 200) securityChain = securityChain.slice(-200);
  if (typeof savePersistentStateNow === 'function') savePersistentStateNow();
  return hash;
}
async function notifySecurityEvent(title, req, lines, color = 0xff8c00) {
  const ip = req ? getClientIp(req) : '';
  const chainHash = appendSecurityChain(title);
  await postWebhook(SECURITY_WEBHOOK, {
    username: 'SZABY Biztonság',
    embeds: [{
      title,
      description: [
        ip ? `**IP:** ${ip}` : '',
        req ? `**Oldal:** ${String(req.originalUrl || req.url || '').slice(0, 200)}` : '',
        ...(lines || []),
        req ? `**Böngésző:** ${String(req.headers['user-agent'] || 'ismeretlen').slice(0, 180)}` : '',
        `**Idő:** ${new Date().toLocaleString('hu-HU', { timeZone: 'Europe/Bucharest' })}`,
        `**Lánckód:** ${chainHash.slice(0, 16)}…`
      ].filter(Boolean).join('\n'),
      color
    }]
  });
}
// Csak a saját domainek fogadhatók el. Hamis Host fejléc vagy közvetlen
// IP-címre érkező kérés elutasítást és biztonsági naplót kap.
const ALLOWED_HOSTS = new Set([
  'szaby.pages.dev', 'szaby.podu.dev', 'szaby.eu.org',
  'weboldalam-sz4by.onrender.com', 'localhost', '127.0.0.1', '::1',
  ...String(process.env.EXTRA_ALLOWED_HOSTS || '').split(',')
    .map(h => h.trim().toLowerCase()).filter(Boolean)
]);
function isAllowedHost(req) {
  const host = String(getPublicHost(req) || '').trim().toLowerCase()
    .replace(/:\d{1,5}$/, '');
  if (!host) return false;
  if (ALLOWED_HOSTS.has(host)) return true;
  if (host.endsWith('.szaby.pages.dev')) return true; // Pages előnézetek
  return false;
}
app.use((req, res, next) => {
  if (isAllowedHost(req)) return next();
  const host = String(getPublicHost(req) || 'üres').slice(0, 120);
  const ip = getClientIp(req);
  if (securityLogAllowed(`host:${ip}:${host}`, 10 * 60 * 1000)) {
    notifySecurityEvent('🛡️ Hamis domain próbálkozás', req,
      [`**Hamis domain:** ${host}`], 0xff304f).catch(() => {});
  }
  return res.status(403).json({ error: 'ACCESS_DENIED' });
});
// CSP jelentések: kódbeillesztési / módosítási kísérlet jelzése.
// A politika egyelőre csak jelent (report-only), semmit nem blokkol,
// így normális látogatónál nem törhet el semmi.
// Canary: rejtett csali cím, rendes látogató sosem nyitja meg.
app.get('/api/canary/szaby-trap-7f3a', (req, res) => {
  res.status(404).json({ error: 'NOT_FOUND' });
  const ip = getClientIp(req);
  if (securityLogAllowed('canary:' + ip, 10 * 60 * 1000)) {
    notifySecurityEvent('🐤 Canary token használva (másolás/scraping gyanú)', req,
      ['A rejtett csali címet megnyitották.']).catch(() => {});
  }
});
// Bővítmény-észlelés jelentése: csak napló, pont/tiltás nincs
// (jelszókezelő/reklámblokkoló téves riasztása miatt).
app.post('/api/extension-event',
  express.json({ limit: '4kb' }),
  (req, res) => {
    res.status(204).end();
    const kind = String((req.body && req.body.kind) || 'ismeretlen').slice(0, 80);
    const ip = getClientIp(req);
    if (securityLogAllowed('ext:' + ip + ':' + kind, 60 * 60 * 1000)) {
      notifySecurityEvent('🧩 Letöltő bővítmény nyoma észlelve', req,
        [`**Jel:** ${kind}`]).catch(() => {});
    }
  });
app.post('/api/csp-report',
  express.json({ limit: '16kb', type: ['application/json', 'application/csp-report'] }),
  (req, res) => {
    res.status(204).end();
    const report = (req.body && (req.body['csp-report'] || req.body)) || {};
    const directive = String(report['violated-directive'] || report.effectiveDirective || 'ismeretlen').slice(0, 120);
    const blocked = String(report['blocked-uri'] || report.blockedURL || 'ismeretlen').slice(0, 200);
    const ip = getClientIp(req);
    if (securityLogAllowed(`csp:${ip}:${directive}:${blocked}`, 10 * 60 * 1000)) {
      notifySecurityEvent('🛡️ CSP jelentés (kódbeillesztés gyanú)', req,
        [`**Szabály:** ${directive}`, `**Blokkolt cím:** ${blocked}`]).catch(() => {});
    }
  });

// Állapot végpont uptimernek (az anti-scraper előtt, hogy a monitor elérje)
app.get('/healthz', (req, res) => {
  res.json({
    ok: true,
    version: VERSION,
    uptimeSeconds: Math.floor(process.uptime()),
    time: new Date().toISOString()
  });
});

// HilltopAds oldaligazolás: nyilvános kód, védelem nélkül elérhető,
// különben az igazoló ellenőrzés (bot) elbukna.
app.get('/cb6a2e1e71ed5bcad5d2.txt', (req, res) => {
  res.type('text/plain').send('cb6a2e1e71ed5bcad5d2e416c7a638f547fc0901');
});

// Lopott script jelzése idegen domainről: külön Discord szoba.
const stolenScriptRate = new Map();
app.options('/api/stolen-script', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.status(204).end();
});
app.all('/api/stolen-script', express.json({ limit: '8kb' }), asyncHandler(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  const ip = getClientIp(req);
  const data = { ...(req.query || {}), ...(req.body || {}) };
  const foreignHost = String(data.host || '').slice(0, 160);
  const foreignPage = String(data.page || req.headers.referer || '').slice(0, 500);
  const scriptName = String(data.script || 'ismeretlen script').slice(0, 160);
  const allowed = ['szaby.pages.dev', 'weboldalam-sz4by.onrender.com', 'szaby.eu.org', 'localhost', '127.0.0.1'];
  if (!foreignHost || allowed.includes(foreignHost.toLowerCase())) {
    return res.json({ ok: true, ignored: true });
  }
  const rateKey = ip + '|' + foreignHost.toLowerCase();
  const now = Date.now();
  if (now - (stolenScriptRate.get(rateKey) || 0) < 60000) {
    return res.json({ ok: true, rateLimited: true });
  }
  stolenScriptRate.set(rateKey, now);
  const info = isPrivateIp(ip) ? { geo: { ip }, vpn: false } : await getIpInfo(ip);
  await postWebhook(STOLEN_SCRIPT_WEBHOOK || ALERT_WEBHOOK, {
    username: 'Script Lopás Figyelő',
    embeds: [{
      title: '🚨 Lopott script futtatása idegen oldalon!',
      description: `**Idegen domain:** ${foreignHost}\n**Oldal:** ${foreignPage || 'ismeretlen'}\n**Script:** ${scriptName}\n**Akció:** átirányítva a https://szaby.pages.dev/ oldalra\n` +
        formatGeoData(info.geo, foreignPage, ip) + formatDeviceData(ip, req.headers['user-agent'] || ''),
      color: 0xff004c
    }]
  });
  res.json({ ok: true });
}));

// ==========================================
// LETÖLTŐ / BOT BLOKKOLÁS (origin oldalon is)
// Ugyanaz a bővített lista fut a Cloudflare Pages proxyban is
// (cloudflare-pages/_worker.js), ott a kérés el sem jut ideig.
// Itt azért kell újra, hogy a közvetlen Render cím se legyen
// kerülőút. Őszinte korlát: a User-Agent hamisítható, ezért ez
// csak az egyik réteg a fájlvédelem, az aláírt linkek, a
// VPN/tiltás és a sebességkorlát mellett. A /healthz e middleware
// előtt van, így monitorozás curl-lel is működik. A Discord/
// Google stb. link-előnézet eddig is engedélyezett volt.
// ==========================================
const BLOCKED_TOOLS = [
  [/\bcurl\b|libcurl|curl_cffi/i, 'curl'],
  [/\bwget/i, 'wget'],
  [/python-requests/i, 'python-requests'],
  [/python-urllib|urllib/i, 'python-urllib'],
  [/python\/|aiohttp|httpx|mechanize/i, 'Python szkript'],
  [/go-http-client/i, 'Go-http-client'],
  [/libwww-perl/i, 'libwww-perl'],
  [/httrack/i, 'HTTrack'],
  [/yt-dlp/i, 'yt-dlp'],
  [/youtube-dl/i, 'youtube-dl'],
  [/aria2/i, 'aria2'],
  [/internet download manager|\bidm\//i, 'IDM'],
  [/jdownloader/i, 'JDownloader'],
  [/scrapy/i, 'Scrapy'],
  [/okhttp/i, 'OkHttp'],
  [/postman/i, 'Postman'],
  [/insomnia/i, 'Insomnia'],
  [/headlesschrome|headless/i, 'Headless Chrome'],
  [/phantomjs/i, 'PhantomJS'],
  [/selenium|webdriver|chromedriver|geckodriver/i, 'Selenium/WebDriver'],
  [/puppeteer/i, 'Puppeteer'],
  [/playwright/i, 'Playwright'],
  [/axios|node-fetch|undici/i, 'Node szkript'],
  [/httpclient|apache-httpclient|java\/|restsharp|reqwest/i, 'programozott HTTP kliens'],
  [/httpie|powershell|bitsadmin/i, 'parancssori letöltő'],
  [/sqlmap|nmap|nikto|whatweb|paros|cybergap|webscrab/i, 'sebezhetőség-szkenner'],
  [/webcopier|site ?ripper|teleport pro|offline explorer|webzip|saveweb2zip/i,
    'oldalletöltő program'],
  [/free download manager|downloadmanager|downloader|grabber|\baxel\b/i,
    'letöltéskezelő'],
  [/ahrefs|semrush|mj12bot|dotbot|netcraft/i, 'SEO/scraper bot']
];
const PREVIEW_BOTS =
  /discordbot|googlebot|bingbot|facebookexternalhit|twitterbot|telegrambot|whatsapp|slackbot|linkedinbot|applebot/i;
const ASSET_PATH_RE =
  /\.(js|mjs|css|png|jpe?g|gif|webp|svg|bmp|avif|mp3|wav|ogg|m4a|flac|mp4|webm|mov|m4v|woff2?|ttf|otf|eot|json|xml|txt|pdf|wasm)$/i;

// Visszaadja a blokkolás okát (eszköz neve), vagy null-t, ha átmehet.
function blockedToolReason(req) {
  const ua = req.headers['user-agent'] || '';
  if (!ua.trim()) return 'üres User-Agent';
  for (const [pattern, label] of BLOCKED_TOOLS) {
    if (pattern.test(ua)) return label;
  }
  if (PREVIEW_BOTS.test(ua)) return null;
  if (ua.trim().length < 10) return 'gyanúsan rövid User-Agent';

  // Gyanús fejléc kombináció: böngészőnek látszó UA, de a valódi
  // böngészőkre jellemző fejlécek hiányoznak (hamisított UA-jú
  // szkript tipikus jele). Régi böngésző nem esik ki: alkérésnél
  // referert, oldalnyitásnál Accept + Accept-Language fejlécet küld.
  const browserLike = /mozilla\//i.test(ua) &&
    /(chrome\/|safari\/|firefox\/|edg\/|samsungbrowser|opr\/)/i.test(ua);
  if (!browserLike) return null;
  const hasSecFetch = ['sec-fetch-site', 'sec-fetch-mode',
    'sec-fetch-dest', 'sec-fetch-user']
    .some(name => req.headers[name]);
  if (hasSecFetch) return null;
  const hasRefererOrigin = !!(req.headers.referer || req.headers.origin);
  if (ASSET_PATH_RE.test(req.path)) {
    if (!hasRefererOrigin) {
      return 'gyanús fejléc (böngésző UA, de nincs Sec-Fetch/referer)';
    }
    return null;
  }
  if (!req.path.startsWith('/api/')) {
    const accept = String(req.headers.accept || '').trim();
    if ((!accept || accept === '*/*') && !req.headers['accept-language']) {
      return 'gyanús fejléc (böngésző UA, de nincs Sec-Fetch/Accept-Language)';
    }
  }
  return null;
}

// Blokkolás naplózása a riasztások szobába, IP+eszköz szerint
// deduplikálva (30 percenként legfeljebb egy üzenet páronként),
// hogy egy szkript ne tudja telespammelni a szobát.
const blockedToolAlertedAt = new Map(); // ip|eszköz -> utolsó riasztás
async function notifyBlockedTool(ip, tool, req) {
  // Render belső ellenőrzései Go-http-client néven érkeznek; ezeket
  // továbbra is blokkoljuk, de nem spammeljük velük a Discordot.
  if (tool === 'Go-http-client' || isPrivateIp(ip)) return;
  const key = `${ip}|${tool}`;
  const now = Date.now();
  if (now - (blockedToolAlertedAt.get(key) || 0) < 30 * 60 * 1000) return;
  blockedToolAlertedAt.set(key, now);
  if (blockedToolAlertedAt.size > 10000) {
    for (const [k, at] of blockedToolAlertedAt) {
      if (now - at > 30 * 60 * 1000) blockedToolAlertedAt.delete(k);
    }
  }
  const ua = String(req.headers['user-agent'] || '')
    .replace(/[`*_~|]/g, '').slice(0, 200);
  await postWebhook(ALERT_WEBHOOK, {
    username: 'Letöltésvédelem',
    embeds: [{
      title: 'Letöltő eszköz / bot blokkolva',
      description: `**IP:** ${ip}\n**Eszköz/program:** ${tool}\n` +
        `**Oldal:** ${getPublicProtocol(req)}://${getPublicHost(req)}${req.originalUrl}\n` +
        (ua ? `**User-Agent:** ${ua}\n` : '') +
        formatDeviceData(ip, req.headers['user-agent'] || ''),
      color: 0xffa500
    }]
  });
}

// Anti-Scraper Middleware
app.use((req, res, next) => {
  const tool = blockedToolReason(req);
  if (tool) {
    const ip = getClientIp(req);
    notifyBlockedTool(ip, tool, req).catch(e =>
      console.error('Letöltésvédelem riasztás hiba:', e.message));
    return res.status(403).json({
      error: 'ACCESS_DENIED',
      message: 'A te eszközöd/botod ki van tiltva erről a szerverről.',
      your_ip: ip
    });
  }
  next();
});

function escapeHtmlText(value) {
  return String(value || '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Időszakos tiltás oldala dinamikusan: tényleges hátralévő idő + ok,
// nem statikus „24 órára” szöveg (48 órás tiltásnál is helyes).
function sendBannedIpPage(res, ip, infoOverride) {
  const info = infoOverride || (ip ? getBanInfo(ip) : null);
  const remaining = info && info.until
    ? `Hátralévő idő: ${formatRemainingBanTime(info.until)}`
    : info && info.permanent ? 'Végleges tiltás' : '';
  const reason = info && info.reason ? `Ok: ${info.reason}` : '';
  const p = path.join(__dirname, 'public', 'banned-ip.html');
  res.set('Cache-Control', 'no-store');
  if (fs.existsSync(p)) {
    const html = fs.readFileSync(p, 'utf8')
      .replace('{{REMAINING}}', escapeHtmlText(remaining))
      .replace('{{REASON}}', escapeHtmlText(reason));
    return res.status(403).type('html').send(html);
  }
  return res.status(403).type('html').send(
    `<!DOCTYPE html><html lang="hu"><body style="background:black;color:red;text-align:center;font-family:sans-serif">` +
    `<h1>🚫 Az IP címed tiltva van</h1><p>${escapeHtmlText(remaining)}</p>` +
    `<p>${escapeHtmlText(reason)}</p></body></html>`);
}

// Tiltott oldalak kiszolgálása
for (const page of ['banned-ip.html', 'banned-vpn.html', 'banned-permanent.html']) {
  app.get('/' + page, (req, res) => {
    if (page === 'banned-ip.html') {
      const ip = getClientIp(req);
      const deviceBan = checkDeviceBan(ip, getDeviceId(req), null);
      return sendBannedIpPage(res, ip, deviceBanInfoForPage(deviceBan));
    }
    const p = path.join(__dirname, 'public', page);
    if (fs.existsSync(p)) return res.sendFile(p);
    res.status(404).send(page + ' hiányzik');
  });
}

function sendBannedPage(res, page, ip, infoOverride) {
  if (page === 'banned-ip.html') return sendBannedIpPage(res, ip, infoOverride);
  const p = path.join(__dirname, 'public', page);
  if (fs.existsSync(p)) return res.status(403).sendFile(p);
  return res.status(403).send('403 Forbidden');
}

// DevTools figyelmeztető/tiltó oldal és állapot. Ez az oldal tiltás
// alatt is megnyílik, hogy elmagyarázza, mi történt, hány próbálkozásnál
// tart a látogató, és mennyi van hátra a tiltásból.
function injectTurnstile(html, bindingId = '') {
  if (!TURNSTILE_SITE_KEY || !html.includes('</body>')) return html;
  return html.replace('</body>',
    '<div id="szaby-turnstile" style="position:fixed;right:12px;bottom:12px;z-index:9999"></div>' +
     '<script>window.__szabyTurnstileToken="";window.__szabyTurnstileError="";window.__szabyTurnstileSiteKey="' + TURNSTILE_SITE_KEY.replace(/[^A-Za-z0-9_-]/g, '') + '";window.__szabyReportPath="' + (bindingId ? makeReportPath(bindingId) : '') + '";' +
    'window.__szabyTurnstileReady=function(){try{' +
    'window.__szabyTurnstileWidgetId=window.turnstile.render("#szaby-turnstile",{sitekey:"' +
    TURNSTILE_SITE_KEY.replace(/[^A-Za-z0-9_-]/g, '') +
    '",callback:function(token){window.__szabyTurnstileToken=token;window.__szabyTurnstileTokenAt=Date.now();window.__szabyTurnstileError="";},' +
    '"error-callback":function(code){window.__szabyTurnstileError=String(code||"error");},' +
    '"expired-callback":function(){window.__szabyTurnstileToken="";try{window.turnstile.execute(window.__szabyTurnstileWidgetId);}catch(e){}},' +
    '"timeout-callback":function(){window.__szabyTurnstileError="timeout";}});' +
    'window.turnstile.execute(window.__szabyTurnstileWidgetId);' +

    '}catch(e){window.__szabyTurnstileError=String(e&&e.message||e);}};</script>' +
    '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=__szabyTurnstileReady" async defer></script></body>');
}

app.get(DEVTOOLS_WARNING_PATH, (req, res) => {
  const identity = devtoolsIdentity(req);
  const record = identity.exempt ? null : findDevtoolsRecord(identity);
  const status = devtoolsStatus(identity, record);
  const filePath = path.join(__dirname, 'public',
    'biztonsagi-figyelmeztetes.html');
  let html;
  try {
    html = fs.readFileSync(filePath, 'utf8');
  } catch {
    return res.status(404).send('A figyelmeztető oldal hiányzik.');
  }
  const bindingId = assetSessionId(req, res, true);
  const rewritten = injectFileProtection(rewriteHtmlAssets(
    html, '/', bindingId, getPublicHost(req)));
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  return res.status(status.banned ? 403 : 200).send(rewritten);
});

app.get('/api/devtools-status', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!isAllowedOrigin(req)) {
    return res.status(403).json({ error: 'ACCESS_DENIED' });
  }
  const identity = devtoolsIdentity(req);
  const record = identity.exempt ? null : findDevtoolsRecord(identity);
  return res.json(devtoolsStatus(identity, record));
});

app.post('/api/devtools-report-v1', express.json({ limit: '16kb' }),
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (!isAllowedOrigin(req)) {
      return res.status(403).json({ error: 'ACCESS_DENIED' });
    }
    const source = String(req.body?.source || 'guard');
    const page = String(req.body?.page || '');
    const attemptId = String(req.body?.attemptId || '');
    if (!['guard', 'key', 'size', 'warning'].includes(source) ||
        !/^\/[A-Za-z0-9_\-./]*$/.test(page) || page.length > 200 ||
        !/^[A-Za-z0-9_-]{16,128}$/.test(attemptId)) {
      return res.status(400).json({ error: 'INVALID_DEVTOOLS_REPORT' });
    }
    const status = await recordDevtoolsAttempt(req, { source, page, attemptId });
    return res.json(status);
  }));

// Ismert tiltott IP azonnal tiltott oldalt kap (saját/fehérlistás IP kivétel).
// A heartbeat végpont kivétel: ott JSON tiltás-válasz megy, hogy a kliens
// át tudjon irányítani a megfelelő tiltott oldalra.
app.use((req, res, next) => {
  if (req.path === '/api/presence') return next();
  // A DevTools figyelmeztető/tiltó oldalnak és állapotának tiltás alatt
  // is elérhetőnek kell maradnia, különben nem tudná megmutatni az okot,
  // a számlálót és a hátralévő időt. A guard scriptet továbbra is az
  // aláírt fájlvédelem engedi csak saját oldalról betölteni.
  if (req.path === DEVTOOLS_WARNING_PATH ||
      req.path === '/api/devtools-status' ||
      req.path === '/api/devtools-report-v1' ||
      req.path === '/devtools-guard.js') return next();
  // Admin felületre tiltott eszközről is be lehessen lépni feloldáshoz.
  if (req.path === '/admin' || req.path.startsWith('/admin/')) return next();
  const ip = getClientIp(req);
  if (!MY_IPS.includes(ip) && !isWhitelistedIp(ip)) {
    // DevTools tiltás alatt a főoldal/egyéb HTML oldal helyett a modern
    // figyelmeztető oldal nyílik meg az okkal és a számlálóval.
    if ((req.method === 'GET' || req.method === 'HEAD') &&
        String(req.headers.accept || '').includes('text/html')) {
      const identity = devtoolsIdentity(req);
      const record = findDevtoolsRecord(identity);
      const status = devtoolsStatus(identity, record);
      const banReason = status.reason || '';
      if (status.banned && record && record.count >= DEVTOOLS_TEMP_BAN_AT &&
          (banReason.startsWith('DevTools használata') ||
           record.permanent || record.temporaryBanUntil > Date.now())) {
        return res.redirect(302, DEVTOOLS_WARNING_PATH);
      }
    }
    const sessionBan = getSessionBanForRequest(req);
    const session = sessionBan ? sessionBan.session : findVisitorSession(req);
    const deviceId = getDeviceId(req);
    const deviceIdentity = {
      deviceIdHash: deviceId ? hashDeviceId(deviceId) : null,
      fingerprint: session && session.entry ? session.entry.fingerprint : null
    };
    if (session) {
      rememberSessionDeviceIdentity(req, deviceIdentity, ip);
    } else {
      bindDeviceIdentityToActiveBans({
        ip, deviceIdHash: deviceIdentity.deviceIdHash,
        fingerprint: deviceIdentity.fingerprint
      });
    }
    if (permanentBannedIPs.has(ip)) return sendBannedPage(res, 'banned-permanent.html');
    if (isIpBanned(ip)) return sendBannedPage(res, 'banned-ip.html', ip);
    // Tiltott eszköz másik IP-ről (cookie azonosító alapján azonnal).
    const deviceBan = checkDeviceBan(ip, deviceId, deviceIdentity.fingerprint);
    if (deviceBan) {
      const fullUrl = `${getPublicProtocol(req)}://${getPublicHost(req)}${req.originalUrl}`;
      notifyDeviceBanAttempt(ip, fullUrl, deviceBan,
        req.headers['user-agent'] || '').catch(e =>
        console.error('Eszköz tiltás napló hiba:', e.message));
      if (session) {
        markSessionBanned(session.entry, {
          ip,
          until: deviceBan.entry.until,
          reason: deviceBan.entry.reason,
          permanent: !!deviceBan.entry.permanent
        });
        banDevice({
          deviceIdHash: deviceIdentity.deviceIdHash,
          fingerprint: deviceIdentity.fingerprint,
          ip,
          until: deviceBan.entry.until,
          reason: deviceBan.entry.reason,
          permanent: !!deviceBan.entry.permanent,
          sessionId: session.id
        });
      }
      if (deviceBan.entry.permanent) {
        return sendBannedPage(res, 'banned-permanent.html');
      }
      return sendBannedPage(res, 'banned-ip.html', ip,
        deviceBanInfoForPage(deviceBan));
    }
    // Tiltott session másik IP-ről akkor is blokkol, ha eszköz
    // azonosító/ujjlenyomat még nem kötődött a tiltáshoz. Az eredeti
    // IP-t ilyenkor nem írjuk felül az új IP-vel.
    if (sessionBan) {
      if (sessionBan.permanent) {
        return sendBannedPage(res, 'banned-permanent.html');
      }
      return sendBannedPage(res, 'banned-ip.html', ip, {
        until: sessionBan.until,
        reason: (sessionBan.reason || 'Eszköz tiltás') +
          ' (tiltott eszköz/session, másik IP-ről sem léphet be)',
        permanent: false
      });
    }
  }
  next();
});

// VPN napló küldése az első észleléskor. Gyorsítótárból ismert VPN IP
// nem küld újabb naplót, csak tiltott oldalt kap. Fehérlistás IP nem
// naplózódik VPN-ként.
async function notifyVpn(ip, fullUrl, info, options = {}) {
  if (isWhitelistedIp(ip)) {
    console.log(`🔕 VPN napló kihagyva (fehérlistás IP, ALLOWED_VPN_IPS): ${ip}`);
    return;
  }
  // Heartbeat észlelés: a látogató az oldal betöltése közben kapcsolta
  // be a VPN-t, ezt a napló címe és leírása is egyértelműen jelezze.
  const duringUse = options.duringUse === true;
  // Első VPN-látogatásnál is szerepeljen az észlelt IP címe a naplóban
  // (geo adatai nélkül, ahogy a felhasználó kérte).
  const vpnIp = options.vpnIp || (!options.originalIp ? ip : null);
  // Geo adat csak az EREDETI IP-ről, jelölt blokkban: a VPN IP
  // országát/városát/szolgáltatóját egyáltalán nem írjuk ki, hogy ne
  // tűnjön úgy, mintha azt tiltottuk volna. Az eredeti IP geo-ját
  // gyorsítótárból vagy a geo lánccal kérdezzük le, ha még nem ismert.
  let geoText;
  if (options.originalIp && options.vpnIp && options.originalIp !== options.vpnIp) {
    // Csak az EREDETI IP országa/városa/szolgáltatója szerepel, egyértelmű
    // jelöléssel. A VPN IP geo adatait egyáltalán nem írjuk ki, csak a
    // címét „csak blokkolva” jelöléssel.
    const originalGeo = await resolveGeoForLog(options.originalIp, options.originalGeo);
    geoText = geoBlockLines('Eredeti IP adatai', originalGeo, options.originalIp).join('\n') + '\n';
  } else {
    // Eredeti IP nem ismert: a VPN IP geo adatait nem írjuk ki.
    geoText = '';
  }
  await postWebhook(VPN_WEBHOOK, {
    username: 'VPN Figyelő',
    embeds: [{
      title: duringUse
        ? 'VPN bekapcsolva az oldal használata közben!'
        : 'VPN/proxy vagy TOR!',
      description: (duringUse
        ? 'A látogató az oldal betöltése után, használat közben ' +
          'kapcsolta be a VPN-t.\n\n'
        : '') +
        `**Oldal:** ${fullUrl}\n` +
        (options.originalIp
          ? `**Tiltott IP (eredeti):** ${options.originalIp}\n`
          : (options.banDuration && options.vpnIp
            ? `**Tiltott IP (VPN IP, eredeti nem ismert):** ${vpnIp}\n`
            : '')) +
        (vpnIp
          ? `**VPN IP:** ${vpnIp}` +
            (options.originalIp ? ' (csak blokkolva)' : '') + '\n'
          : '') +
        (options.banDuration
          ? `**Tiltás:** ${options.banDuration}\n`
          : '') +
        (info.vpnProvider ? `**Észlelte:** ${info.vpnProvider}\n` : '') +
        geoText +
        formatDeviceData(ip, options.userAgent),
      color: 0xff0000
    }]
  });
}

// VPN napló IP-nként egyszer: a heartbeat párhuzamos kérései se
// duplázzák a Discord üzenetet. A bejegyzés a gyorsítótárral együtt jár le.
const vpnNotifiedIps = new Map(); // ip -> meddig nem naplózunk újra
async function notifyVpnOnce(ip, fullUrl, info, options = {}) {
  const notifyKey = options.notifyKey || ip;
  const until = vpnNotifiedIps.get(notifyKey) || 0;
  if (Date.now() < until) {
    console.log(`🔕 VPN napló kihagyva (már naplózva): ${ip}`);
    return false;
  }
  vpnNotifiedIps.set(notifyKey, Date.now() + IP_CACHE_MS);
  await notifyVpn(ip, fullUrl, info, options);
  return true;
}

// Heartbeat VPN észlelés következménye: 48 órás tiltás az EREDETI IP-re
// (amelyről VPN-re kapcsolt), a VPN IP csak sima VPN blokkot kap.
// Session/eredeti IP hiányában tartalékként a jelenlegi (VPN) IP kapja
// a 48 órás tiltást, ahogy korábban. Saját/fehérlistás eredeti IP nem
// tiltódik. Tiltás alatt ismételt próbálkozás nem hosszabbít és nem
// küld újabb naplókat.
async function applyHeartbeatVpnBan(ip, fullUrl, info, userAgent, originalIp = null, context = {}) {
  const original = originalIp ? normalizeIp(originalIp) : null;
  const protectedOriginal = !!(original && original !== ip &&
    (MY_IPS.includes(original) || isWhitelistedIp(original) ||
     isPrivateIp(original)));
  const distinctOriginal = !!(original && original !== ip && !protectedOriginal);
  const banTarget = distinctOriginal ? original
    : protectedOriginal ? null : ip;
  const result = {
    applied: false, banTarget,
    originalIp: distinctOriginal ? original : null,
    vpnIp: ip, distinctOriginal, protectedOriginal
  };
  // Az aktuális heartbeat eszköz adatát és sessionjét explicit módon
  // kötjük a tiltáshoz. Így nem számít, hogy az azonosító/ujjlenyomat
  // csak ebben a kérésben érkezett meg először.
  const contextIdentity = context.deviceIdentity || {};
  if (banTarget && (contextIdentity.deviceIdHash || contextIdentity.fingerprint)) {
    rememberDeviceInfo(banTarget, userAgent, context.clientDevice || null,
      contextIdentity);
  }
  if (context.req && (contextIdentity.deviceIdHash || contextIdentity.fingerprint)) {
    rememberSessionDeviceIdentity(context.req, contextIdentity, ip);
  }
  if (banTarget && (isIpBanned(banTarget) || permanentBannedIPs.has(banTarget))) {
    // Már tiltott cél esetén is utólag hozzákötjük a most érkezett
    // sessiont/eszközt, különben IP-váltás után visszaengedhetne.
    const session = context.req ? findVisitorSession(context.req) : null;
    bindDeviceIdentityToActiveBans({
      ip: banTarget,
      session,
      deviceIdHash: contextIdentity.deviceIdHash,
      fingerprint: contextIdentity.fingerprint
    });
    return result;
  }
  if (banTarget) {
    banIp(banTarget, VPN_HEARTBEAT_BAN_MS, 'VPN bekapcsolása az oldal használata közben');
    console.log('⛔ 48 órás tiltás (VPN bekapcsolása az oldal használata ' +
      `közben): eredeti IP ${banTarget}, VPN IP ${ip}`);
    // Eszköz adat a tiltás naplóhoz az eredeti IP alatt is legyen meg.
    rememberDeviceInfo(banTarget, userAgent, context.clientDevice || null,
      contextIdentity);
    const session = context.req ? findVisitorSession(context.req) : null;
    bindDeviceIdentityToActiveBans({
      ip: banTarget,
      session,
      deviceIdHash: contextIdentity.deviceIdHash,
      fingerprint: contextIdentity.fingerprint
    });
  }
  await notifyVpnOnce(ip, fullUrl, info, {
    duringUse: true,
    banDuration: banTarget ? '48 óra' : null,
    originalIp: distinctOriginal ? original : null,
    vpnIp: ip,
    notifyKey: distinctOriginal ? `${original}|${ip}` : ip,
    userAgent
  });
  if (banTarget) {
    await notifyBan({
      ip: banTarget,
      reason: 'VPN bekapcsolása az oldal használata közben',
      duration: '48 óra',
      // info.geo a VPN IP geo adata; az eredeti IP geo-ját a napló
      // gyorsítótárból vagy a geo lánccal kérdezi le, külön blokkban.
      originalIp: distinctOriginal ? original : null,
      vpnIp: ip,
      vpnGeo: info.geo,
      page: fullUrl,
      extra: (distinctOriginal
        ? `**Tiltott IP (eredeti):** ${original}\n` +
          `**VPN IP:** ${ip} (csak blokkolva)`
        : `**Tiltott IP (VPN IP, eredeti nem ismert):** ${ip}`),
      userAgent
    });
  }
  result.applied = true;
  return result;
}

// Heartbeat végpont: az oldal betöltése után a kliens 5 másodpercenként
// lekérdezi. Így az is észlelhető, ha a látogató közben kapcsolja be a
// VPN-t (IP váltás). Az ellenőrzés gyorsítótárazott (ip-api elsődleges),
// ezért nem spammeli a Discordot és nem égeti az észlelési limitet.
// IP váltás önmagában, VPN nélkül nem tilt.
async function handlePresence(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  const ip = getClientIp(req);
  const userAgent = req.headers['user-agent'] || '';
  // Kliens eszköz adat (modell, GPU, képernyő stb.) gyorsítótárazása,
  // hogy a naplókba bekerüljön. POST törzsben vagy GET paraméterként jöhet.
  const clientDevice = (req.body && typeof req.body === 'object' && req.body.device)
    ? req.body.device : req.query;
  // Tartós eszköz azonosító + ujjlenyomat hash-ek (nyers adat nélkül).
  const deviceId = getDeviceId(req);
  const clientFingerprint = sanitizeFingerprint(
    req.body && typeof req.body === 'object' ? req.body.fingerprint : null);
  // Szerver oldali jel (Client Hints + Accept-Language) hozzáadása:
  // inkognitóban is stabil, akkor is segít, ha kliens jelek hiányoznak.
  const serverComponent = serverFingerprintComponent(req);
  const fingerprint = (clientFingerprint || serverComponent)
    ? { ...(clientFingerprint || {}),
        ...(serverComponent ? { server: serverComponent } : {}) }
    : null;
  const deviceIdentity = {
    deviceIdHash: deviceId ? hashDeviceId(deviceId) : null,
    fingerprint,
    clientDevice,
    userAgent
  };
  if (deviceId) setDeviceCookie(req, res, deviceId);
  rememberDeviceInfo(ip, userAgent, clientDevice, deviceIdentity);
  // Session alapján tudjuk, melyik eredeti IP-ről kapcsolt VPN-re.
  // Az eszköz adatot a sessionhöz is hozzákötjük, és ha a session vagy
  // az eredeti/aktuális IP már tiltva van, utólag eszköztiltás alá
  // tesszük. Ez zárja be azt a rést, amikor a tiltás pillanatában még
  // nem érkezett meg az azonosító/ujjlenyomat.
  const sessionBeforeTouch = findVisitorSession(req);
  const sessionOriginalIp = sessionBeforeTouch
    ? sessionBeforeTouch.entry.originalIp : null;
  if (sessionOriginalIp && sessionOriginalIp !== ip) {
    rememberDeviceInfo(sessionOriginalIp, userAgent, clientDevice, deviceIdentity);
  }
  if (sessionBeforeTouch) {
    rememberSessionDeviceIdentity(req, deviceIdentity, ip);
  } else {
    learnDeviceProfile({
      ip, deviceIdHash: deviceIdentity.deviceIdHash, fingerprint,
      clientDevice, userAgent
    });
    bindDeviceIdentityToActiveBans({
      ip,
      deviceIdHash: deviceIdentity.deviceIdHash,
      fingerprint: deviceIdentity.fingerprint
    });
  }
  touchVisitorSession(req, ip, userAgent);
  const banContext = { req, deviceIdentity, clientDevice };
  const rawPage = typeof req.query.page === 'string' ? req.query.page
    : (req.body && typeof req.body.page === 'string' ? req.body.page : '/');
  const page = (rawPage.startsWith('/') && !rawPage.startsWith('//'))
    ? rawPage.slice(0, 200) : '/';
  const fullUrl = `${getPublicProtocol(req)}://${getPublicHost(req)}${page}`;

  if (MY_IPS.includes(ip) || isWhitelistedIp(ip) || isPrivateIp(ip)) {
    // Saját/fehérlistás nyilvános IP eredetiként rögzül, így VPN-re
    // kapcsoláskor sem tiltódik (védett eredeti IP).
    if (!isPrivateIp(ip)) ensureVisitorSession(req, res, ip, userAgent);
    return res.json({ ok: true, banned: false, sessionId: sessionIdForResponse(req), deviceId: deviceId || null });
  }
  // Tiltott eszköz másik IP-ről: azonosító vagy erős ujjlenyomat
  // egyezés alapján blokkolunk a hátralévő időre.
  // Okos profilhoz környezeti jel kell: ha van tiltott eszköz, a
  // jelenlegi IP geo-ját (gyorsítótárból vagy lekérdezve) is bevonjuk
  // a döntésbe. VPN IP geo-ja nem számít környezetnek.
  let presenceInfo = getCachedIpInfo(ip);
  if (!presenceInfo && bannedDevices.size && fingerprint) {
    try {
      presenceInfo = await withTimeout(getIpInfo(ip),
        VPN_CHECK_TIMEOUT_MS || 8000, 'Eszközprofil geo ellenőrzés');
    } catch (e) {
      if (e.code !== 'ETIMEDOUT') {
        console.error('Eszközprofil geo hiba:', e.message);
      }
      presenceInfo = null;
    }
  }
  const presenceGeo = presenceInfo && !presenceInfo.vpn
    ? presenceInfo.geo : null;
  if (presenceGeo) {
    learnDeviceProfile({
      ip,
      sessionId: sessionBeforeTouch ? sessionBeforeTouch.id : null,
      deviceIdHash: deviceIdentity.deviceIdHash, fingerprint,
      clientDevice, userAgent, geo: presenceGeo
    });
  }
  const deviceCheck = checkDeviceBanDetailed(ip, deviceId, fingerprint, {
    clientDevice, userAgent, geo: presenceGeo
  });
  const deviceBan = deviceCheck.ban;
  if (!deviceBan && deviceCheck.near) {
    try {
      await notifyNearDeviceMatch(ip, fullUrl, deviceCheck.near, userAgent);
    } catch (e) {
      console.error('Közeli eszközprofil riasztás hiba:', e.message);
    }
  }
  if (deviceBan) {
    try {
      if (deviceCheck.near && deviceBan.match === 'okos eszközprofil') {
        await notifyNearDeviceMatch(ip, fullUrl, deviceCheck.near, userAgent);
      }
      await notifyDeviceBanAttempt(ip, fullUrl, deviceBan, userAgent);
    } catch (e) {
      console.error('Eszköz tiltás napló hiba:', e.message);
    }
    // A most használt sessiont és aktuális IP-t is összekötjük az
    // eszköztiltással, hogy frissítés/IP-váltás után se engedjen vissza.
    const session = findVisitorSession(req);
    if (session) {
      markSessionBanned(session.entry, {
        ip,
        until: deviceBan.entry.until,
        reason: deviceBan.entry.reason,
        permanent: !!deviceBan.entry.permanent
      });
    }
    banDevice({
      deviceIdHash: deviceIdentity.deviceIdHash,
      fingerprint,
      ip,
      until: deviceBan.entry.until,
      reason: deviceBan.entry.reason,
      permanent: !!deviceBan.entry.permanent,
      sessionId: session ? session.id : null,
      clientDevice, userAgent, geo: presenceGeo
    });
    return res.status(403).json({
      ok: false, banned: true, reason: 'device',
      redirect: deviceBan.entry.permanent
        ? '/banned-permanent.html' : '/banned-ip.html'
    });
  }
  // Tiltott session másik IP-ről akkor is blokkol, ha eszköz adat még
  // nem kötődött hozzá. Az eredeti IP ilyenkor nem frissül az új IP-re.
  const sessionBan = getSessionBanForRequest(req);
  if (sessionBan) {
    return res.status(403).json({
      ok: false, banned: true, reason: 'device',
      redirect: sessionBan.permanent
        ? '/banned-permanent.html' : '/banned-ip.html'
    });
  }
  if (permanentBannedIPs.has(ip)) {
    return res.status(403).json({
      ok: false, banned: true, reason: 'permanent',
      redirect: '/banned-permanent.html'
    });
  }
  if (isIpBanned(ip)) {
    return res.status(403).json({
      ok: false, banned: true, reason: 'banned',
      redirect: '/banned-ip.html'
    });
  }

  const cached = getCachedIpInfo(ip);
  if (cached) {
    if (cached.vpn) {
      // Ismert VPN IP: sima VPN blokk. Ha session alapján ismert az
      // eredeti IP és még nincs tiltva, az kapja a 48 órás tiltást
      // (pl. lassú ellenőrzés után, vagy cookie csak most érkezett).
      if (sessionOriginalIp && sessionOriginalIp !== ip) {
        try {
          await applyHeartbeatVpnBan(ip, fullUrl, cached, userAgent,
            sessionOriginalIp, banContext);
        } catch (e) {
          console.error('VPN napló küldési hiba:', e.message);
        }
      }
      return res.status(403).json({
        ok: false, banned: true, reason: 'vpn',
        redirect: '/'
      });
    }
    // Nem VPN: ez az aktuális eredeti IP (IP váltás VPN nélkül frissíti,
    // tiltott sessionnél az ensureVisitorSession ezt megakadályozza).
    ensureVisitorSession(req, res, ip, userAgent);
    rememberSessionDeviceIdentity(req,
      { ...deviceIdentity, geo: cached.geo }, ip);
    return res.json({ ok: true, banned: false, sessionId: sessionIdForResponse(req), deviceId: deviceId || null });
  }

  // Új IP (pl. közben bekapcsolt VPN): ellenőrzés, ésszerű időkorláttal.
  const ipInfoPromise = getIpInfo(ip);
  let info = null;
  try {
    info = await withTimeout(ipInfoPromise, VPN_CHECK_TIMEOUT_MS || 8000,
      'Heartbeat VPN ellenőrzés');
  } catch (e) {
    if (e.code === 'ETIMEDOUT') {
      // Lassú ellenőrzés: most nem tiltunk, háttérben befejeződik és
      // gyorsítótárba kerül; VPN esetén naplóz, a következő heartbeat
      // már tiltást kap.
      console.warn(`⏱️ Heartbeat VPN ellenőrzés időtúllépés, ` +
        `ellenőrzés háttérben folytatódik: ${ip}`);
      // Session hiányában ideiglenesen a jelenlegi IP az eredeti
      // (tartalék viselkedés, ha mégis VPN-nek bizonyul).
      const provisional = sessionOriginalIp ? null
        : ensureVisitorSession(req, res, ip, userAgent);
      const originalForBan = sessionOriginalIp ||
        (provisional && provisional.originalIp) || null;
      ipInfoPromise.then(async done => {
        if (done && done.vpn && !done.fromCache) {
          await applyHeartbeatVpnBan(ip, fullUrl, done, userAgent,
            originalForBan, banContext);
        }
      }).catch(err => console.error('Heartbeat háttér hiba:', err.message));
      return res.json({ ok: true, banned: false, pending: true, sessionId: sessionIdForResponse(req), deviceId: deviceId || null });
    }
    console.error('Heartbeat VPN ellenőrzési hiba:', e.message);
    return res.json({ ok: true, banned: false, sessionId: sessionIdForResponse(req), deviceId: deviceId || null });
  }

  if (info && info.vpn) {
    let banResult = null;
    try {
      banResult = await applyHeartbeatVpnBan(ip, fullUrl, info, userAgent,
        sessionOriginalIp, banContext);
    } catch (e) {
      console.error('VPN napló küldési hiba:', e.message);
    }
    // Ismert eredeti IP esetén a VPN IP csak sima VPN blokkot kap
    // (banned-vpn.html), a 48 órás tiltás az eredeti IP-t éri.
    // Session hiányában tartalék: a VPN IP tiltódik, banned-ip.html.
    const originalBanned = !!(banResult &&
      (banResult.distinctOriginal || banResult.protectedOriginal));
    return res.status(403).json({
      ok: false, banned: true, reason: 'vpn', banHours: 48,
      redirect: originalBanned ? '/' : '/banned-ip.html'
    });
  }
  // Nem VPN: session létrehozása/frissítése ezzel az eredeti IP-vel.
  ensureVisitorSession(req, res, ip, userAgent);
  rememberSessionDeviceIdentity(req,
    { ...deviceIdentity, geo: info && info.geo }, ip);
  return res.json({ ok: true, banned: false, sessionId: sessionIdForResponse(req), deviceId: deviceId || null });
}
app.get('/api/presence', asyncHandler(handlePresence));
app.post('/api/presence', express.json({ limit: '32kb' }), asyncHandler(handlePresence));

// HTML oldalak: ismert IP-nél azonnali kiszolgálás. Ismeretlen IP-nél
// megvárjuk a geo/VPN ellenőrzést VPN_CHECK_TIMEOUT_MS ideig, hogy VPN
// esetén már az első látogatásnál tiltott oldalt kapjon (ne csak
// frissítéskor). Időtúllépésnél az oldal betölt, az ellenőrzés
// háttérben befejeződik és gyorsítótárba kerül. Ha az IP VPN-nek ismert
// a gyorsítótárból, újabb VPN napló nélkül azonnal tiltott oldalt kap
// (a napló az első észleléskor már kiment).
app.use(async (req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  let cleanPath;
  try {
    cleanPath = decodeURIComponent(req.path).replace(/^\/+/, '');
  } catch {
    return res.status(400).send('400 Bad Request');
  }
  const publicDir = path.join(__dirname, 'public');
  let servesHtml = false;
  if (req.path === '/') servesHtml = true;
  else if (cleanPath.toLowerCase().endsWith('.html')) {
    servesHtml = fs.existsSync(path.join(publicDir, cleanPath));
  } else if (!path.extname(cleanPath)) {
    servesHtml = fs.existsSync(path.join(publicDir, cleanPath, 'index.html'));
  }
  if (!servesHtml) return next();
  req.szabyTurnstileGate = turnstileGatePath(req) && !turnstileVerified(req);

  const ip = getClientIp(req);
  const userAgent = req.headers['user-agent'] || '';
  let htmlDeviceId = getDeviceId(req);
  // Eszköz cookie már HTML betöltéskor legyen: így frissítéskor a
  // szerver azonnal felismeri a tiltott eszközt, nem csak heartbeat
  // után. Ha localStorage-ban régebbi azonosító van, a heartbeat azt
  // küldi elsődlegesen, és a szerver cookie-ja ahhoz igazodik.
  if (!htmlDeviceId) {
    htmlDeviceId = crypto.randomBytes(32).toString('base64url');
    setDeviceCookie(req, res, htmlDeviceId);
  }
  const serverComponent = serverFingerprintComponent(req);
  const htmlDeviceIdentity = {
    deviceIdHash: hashDeviceId(htmlDeviceId),
    fingerprint: serverComponent ? { server: serverComponent } : null
  };
  rememberDeviceInfo(ip, userAgent, null, htmlDeviceIdentity);
  const fullUrl = `${getPublicProtocol(req)}://${getPublicHost(req)}${req.originalUrl}`;
  console.log(`👀 HTML látogatás: ${req.method} ${req.path} IP: ${ip || 'ismeretlen'}`);

  const sessionOriginalIp = getSessionOriginalIp(req);
  if (sessionOriginalIp && sessionOriginalIp !== ip) {
    rememberDeviceInfo(sessionOriginalIp, userAgent, null, htmlDeviceIdentity);
  }
  rememberSessionDeviceIdentity(req, htmlDeviceIdentity, ip);
  touchVisitorSession(req, ip, userAgent);
  const htmlBanContext = { req, deviceIdentity: htmlDeviceIdentity };
  // Minden HTML válasznál legyen session cookie: ha a session csak
  // localStorage azonosítóval ismert, a cookie-t újra kiadjuk.
  const knownSession = getVisitorSession(req);
  if (knownSession && parseCookies(req)[SESSION_COOKIE] !== knownSession.id) {
    setSessionCookie(req, res, knownSession.id);
  }
  let cached = getCachedIpInfo(ip);
  if (req.path === '/banned-vpn.html' && !isPrivateIp(ip) &&
      !MY_IPS.includes(ip) && !isWhitelistedIp(ip)) {
    ipInfoCache.delete(ip);
    try {
      const fresh = await withTimeout(getIpInfo(ip), VPN_CHECK_TIMEOUT_MS, 'VPN oldal újraellenőrzés');
      return res.redirect(302, '/');
      cached = fresh;
    } catch (e) { /* hiba esetén marad a VPN oldal */ }
  }
  if (cached && cached.vpn && !MY_IPS.includes(ip) && !isWhitelistedIp(ip) &&
      !isPrivateIp(ip)) {
    // Frissítéskor újraellenőrizzük: ha kikapcsolta a VPN-t, ne a régi
    // gyorsítótár alapján kapja újra a VPN-oldalt.
    ipInfoCache.delete(ip);
    try {
      cached = await withTimeout(getIpInfo(ip), VPN_CHECK_TIMEOUT_MS, 'VPN újraellenőrzés');
    } catch (e) {
      cached = getCachedIpInfo(ip) || cached;
    }
    if (cached && !cached.vpn && req.path === '/banned-vpn.html') {
      return res.redirect(302, '/');
    }
  }
  if (!MY_IPS.includes(ip) && !isWhitelistedIp(ip) && cached && cached.vpn) {
    // Ismert VPN IP: sima VPN blokk. Ha session alapján ismert az
    // eredeti IP (közben kapcsolt VPN-re és frissített), az eredeti IP
    // kapja a 48 órás tiltást; ismételt próbálkozás nem naplóz újra.
    if (!req.szabyTurnstileGate) countVisit(ip);
    recordVisitor({
      time: new Date().toISOString(), ip, page: req.path,
      country: (cached.geo && cached.geo.country) || null,
      city: (cached.geo && cached.geo.city) || null,
      vpn: true
    });
    if (sessionOriginalIp && sessionOriginalIp !== ip) {
      try {
        await applyHeartbeatVpnBan(ip, fullUrl, cached, userAgent,
          sessionOriginalIp, htmlBanContext);
      } catch (e) {
        console.error('VPN napló küldési hiba:', e.message);
      }
    } else {
      console.log(`🔕 VPN napló kihagyva (ismert VPN IP gyorsítótárból): ${ip}`);
    }
    return sendBannedPage(res, 'banned-vpn.html');
  }
  // Ismert nem-VPN / saját / fehérlistás nyilvános IP: session cookie
  // ezzel az eredeti IP-vel (későbbi VPN kapcsolás követéséhez).
  if (cached && !cached.vpn && !isPrivateIp(ip)) {
    ensureVisitorSession(req, res, ip, userAgent);
    rememberSessionDeviceIdentity(req, htmlDeviceIdentity, ip);
  } else if ((MY_IPS.includes(ip) || isWhitelistedIp(ip)) &&
             !isPrivateIp(ip)) {
    ensureVisitorSession(req, res, ip, userAgent);
    rememberSessionDeviceIdentity(req, htmlDeviceIdentity, ip);
  }

  if (!req.szabyTurnstileGate) countVisit(ip);
  const visitor = recordVisitor({
    time: new Date().toISOString(), ip, page: req.path,
    country: null, city: null, vpn: null
  });

  // Ismeretlen (nem gyorsítótárazott), nyilvános, nem saját/fehérlistás
  // IP: megvárjuk az ellenőrzést, hogy VPN már elsőre tiltva legyen.
  const needsPreCheck = !cached && VPN_CHECK_TIMEOUT_MS > 0 &&
    !MY_IPS.includes(ip) && !isWhitelistedIp(ip) && !isPrivateIp(ip);
  if (needsPreCheck) {
    const ipInfoPromise = getIpInfo(ip);
    let info = null;
    try {
      info = await withTimeout(ipInfoPromise, VPN_CHECK_TIMEOUT_MS,
        'VPN előellenőrzés');
    } catch (e) {
      if (e.code === 'ETIMEDOUT') {
        // Lassú ellenőrzés: az oldal betölt, a lekérdezés háttérben
        // befejeződik, gyorsítótárba kerül, és a napló is kimegy
        // (VPN esetén VPN napló, különben látogató napló).
        console.warn(`⏱️ VPN előellenőrzés időtúllépés (${VPN_CHECK_TIMEOUT_MS} ms), ` +
          `oldal beengedve, ellenőrzés háttérben folytatódik: ${ip}`);
        // Ideiglenes session a jelenlegi IP-vel, hogy a heartbeat
        // követni tudja a látogatót (tartalék eredeti IP).
        if (!sessionOriginalIp) {
          ensureVisitorSession(req, res, ip, userAgent);
          rememberSessionDeviceIdentity(req, htmlDeviceIdentity, ip);
        }
        (req.szabyTurnstileGate ? Promise.resolve() : processVisitor(ip, fullUrl, visitor, null, ipInfoPromise, userAgent)).catch(err =>
          console.error('Látogató feldolgozási hiba:', err.message));
        return next();
      }
      // Egyéb hiba: nem akad el az oldal, geo adat nélkül naplózunk.
      console.error('VPN előellenőrzési hiba:', e.message);
      info = { geo: { ip, success: false }, vpn: false, fromCache: false };
    }
    if (info && info.vpn) {
      visitor.country = (info.geo && info.geo.country) || null;
      visitor.city = (info.geo && info.geo.city) || null;
      visitor.vpn = true;
      try {
        if (sessionOriginalIp && sessionOriginalIp !== ip) {
          // Session alapján közben kapcsolt VPN-re: 48 órás tiltás az
          // eredeti IP-re, a VPN IP csak sima blokkot kap.
          await applyHeartbeatVpnBan(ip, fullUrl, info, userAgent,
            sessionOriginalIp, htmlBanContext);
        } else {
          await notifyVpn(ip, fullUrl, info, { userAgent });
        }
      } catch (e) {
        console.error('VPN napló küldési hiba:', e.message);
      }
      return sendBannedPage(res, 'banned-vpn.html');
    }
    // Nem VPN: session cookie ezzel az eredeti IP-vel.
    ensureVisitorSession(req, res, ip, userAgent);
    rememberSessionDeviceIdentity(req, htmlDeviceIdentity, ip);
    // Nem VPN: az oldal megy, a látogató napló a már lekérdezett
    // adatokkal készül (nincs dupla lekérdezés, nincs dupla napló).
    (req.szabyTurnstileGate ? Promise.resolve() : processVisitor(ip, fullUrl, visitor, info, null, userAgent)).catch(e =>
      console.error('Látogató feldolgozási hiba:', e.message));
    return next();
  }

  // Ismert IP / saját / fehérlistás / privát: azonnali kiszolgálás,
  // a naplózás háttérben fut.
  (req.szabyTurnstileGate ? Promise.resolve() : processVisitor(ip, fullUrl, visitor, null, null, userAgent)).catch(e =>
    console.error('Látogató feldolgozási hiba:', e.message));
  next();
});

async function processVisitor(ip, fullUrl, visitor, precheckedInfo = null, existingPromise = null, userAgent = '') {
  if (MY_IPS.includes(ip)) {
    visitor.country = 'Saját';
    console.log(`🔕 Látogató napló kihagyva (saját IP, H_MY_IP): ${ip}`);
    return;
  }
  if (isPrivateIp(ip)) {
    visitor.country = 'Helyi';
    console.log('🔕 Látogató napló kihagyva (privát/belső IP, ' +
      `nincs nyilvános X-Forwarded-For): ${ip || 'ismeretlen'}`);
    return;
  }
  let info = precheckedInfo;
  const ipInfoPromise = existingPromise || (info ? null : getIpInfo(ip));
  try {
    if (!info) {
      info = await withTimeout(ipInfoPromise, GEO_LOG_TIMEOUT_MS, 'Geo/VPN lekérdezés');
    }
  } catch (e) {
    // Lassú/halott proxyk: a napló ne késsen perceket. Geo adat nélkül
    // küldjük, a lekérdezés háttérben befejeződik és gyorsítótárba kerül.
    console.warn(`⏱️ Geo/VPN lekérdezés időtúllépés (${GEO_LOG_TIMEOUT_MS} ms), ` +
      `napló geo adat nélkül megy ki: ${ip}`);
    info = { geo: { ip, success: false }, vpn: false, fromCache: false, timedOut: true };
    ipInfoPromise.then(done => {
      visitor.country = done.geo.country || null;
      visitor.city = done.geo.city || null;
      visitor.vpn = done.vpn;
    }).catch(() => { /* háttér hiba nem számít */ });
  }
  visitor.country = info.geo.country || null;
  visitor.city = info.geo.city || null;
  visitor.vpn = info.vpn;
  // Gyanús ország naplózás (2027-01-01): minden ország bejöhet,
  // blokkolás nincs; távoli ország + hosting/proxy jel naplót kap.
  try {
    const cc = String(info.geo.country_code || '').toUpperCase();
    const near = ['RO', 'HU', 'MD', 'UA', 'RS', 'BG', 'SK', 'AT'];
    const hosting = !!(info.geo.hosting || info.geo.proxy);
    if (cc && !near.includes(cc) && (hosting || info.vpn) &&
        securityLogAllowed('country:' + ip, 60 * 60 * 1000)) {
      notifySecurityEvent('🌍 Gyanús ország jelzés (csak napló, nincs blokkolás)', null, [
        `**IP:** ${ip}`,
        `**Ország:** ${info.geo.country || cc} (${cc})`,
        `**Város:** ${info.geo.city || 'ismeretlen'}`,
        `**Jel:** ${info.vpn ? 'VPN' : ''}${hosting ? ' hosting/proxy' : ''}`,
        `**Oldal:** ${String(fullUrl).slice(0, 200)}`
      ]).catch(() => {});
    }
  } catch (e) { /* napló hiba nem állítja meg az oldalt */ }
  if (!info.vpn && info.geo && (info.geo.country || info.geo.city)) {
    // Környezeti jel tanulása az IP-hez tartozó eszközprofilhoz.
    learnDeviceProfile({ ip, geo: info.geo, userAgent });
  }

  // Naplózás minden HTML látogatásnál, ahogy eddig. A gyorsítótár csak
  // a geo/VPN API lekérdezéseket spórolja meg, a naplóüzenetet nem nyomja el.
  // (LOG_EVERY_VISIT=false esetén a látogató napló csak friss
  // lekérdezésnél megy ki. VPN napló csak az első észleléskor megy ki:
  // gyorsítótárból ismert VPN IP nem küld újabb naplót.)
  if (info.fromCache && info.vpn) {
    console.log(`🔕 VPN napló kihagyva (ismert VPN IP gyorsítótárból): ${ip}`);
    return;
  }
  if (info.fromCache && !LOG_EVERY_VISIT && !info.vpn) {
    console.log(`🔕 Látogató napló kihagyva (gyorsítótár + LOG_EVERY_VISIT=false): ${ip}`);
    return;
  }

  if (info.vpn) {
    await notifyVpn(ip, fullUrl, info, { userAgent });
  } else {
    await postWebhook(MAIN_WEBHOOK, {
      username: 'Látogató Naplózó',
      embeds: [{
        title: 'Új látogató (HTML)',
        description: EGYEDI_UZENET + `\n\n**Oldal:** ${fullUrl}\n` + formatGeoData(info.geo, null, ip) +
          formatDeviceData(ip, userAgent) +
          (info.timedOut
            ? '\n\n⏱️ **Geo lekérdezés időtúllépés:** a proxyk lassúak voltak, ' +
              'ezért ez a napló geo adat nélkül ment ki. A lekérdezés háttérben ' +
              'befejeződik, a következő látogatásnál már gyorsítótárból jön.'
            : ''),
        color: 0x800080
      }]
    });
  }
}

// ==========================================
// ADMIN FELÜLET
// ==========================================
const adminAttempts = new Map(); // ip -> { fails, lockedUntil }
const adminSuccessLogAt = new Map(); // ip -> utolsó sikeres belépés log ideje
async function notifyAdminEvent(title, req, lines, color = 0x5865f2) {
  await postWebhook(ADMIN_WEBHOOK, {
    username: 'SZABY Admin Napló',
    embeds: [{
      title,
      description: [
        `**IP:** ${getClientIp(req)}`,
        ...(lines || []),
        `**Böngésző:** ${String(req.headers['user-agent'] || 'ismeretlen').slice(0, 180)}`,
        `**Idő:** ${new Date().toLocaleString('hu-HU', { timeZone: 'Europe/Bucharest' })}`
      ].filter(Boolean).join('\n'),
      color
    }]
  });
}
const ADMIN_MAX_FAILS = 10;
const ADMIN_LOCK_MS = 15 * 60 * 1000;

// Admin munkamenet: aláírt, HttpOnly süti (12 óra), a jelszó nem utazik
// minden kérésben és nem tárolódik a böngésző localStorage-ában.
const ADMIN_SESSION_COOKIE = 'szaby_admin_session';
const ADMIN_SESSION_MS = 12 * 60 * 60 * 1000;
function adminSessionKey() {
  return crypto.createHash('sha256')
    .update('szaby-admin-session:' + String(ADMIN_PASSWORD || '')).digest();
}
function createAdminSession() {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + ADMIN_SESSION_MS,
    nonce: crypto.randomBytes(16).toString('hex')
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', adminSessionKey())
    .update(payload).digest('base64url');
  return payload + '.' + sig;
}
function hasValidAdminSession(req) {
  if (!ADMIN_PASSWORD) return false;
  const cookieHeader = String(req.headers.cookie || '');
  const match = cookieHeader.split(';').map(part => part.trim())
    .find(part => part.startsWith(ADMIN_SESSION_COOKIE + '='));
  if (!match) return false;
  const token = decodeURIComponent(match.slice(ADMIN_SESSION_COOKIE.length + 1));
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;
  const expected = crypto.createHmac('sha256', adminSessionKey())
    .update(payload).digest('base64url');
  const a = Buffer.from(sig); const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return Number(data.exp) > Date.now();
  } catch { return false; }
}
function setAdminSessionCookie(req, res) {
  const secure = getPublicProtocol(req) === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie',
    `${ADMIN_SESSION_COOKIE}=${createAdminSession()}; HttpOnly${secure}; ` +
    `SameSite=Strict; Path=/admin; Max-Age=${Math.floor(ADMIN_SESSION_MS / 1000)}`);
}
function clearAdminSessionCookie(res) {
  res.setHeader('Set-Cookie',
    `${ADMIN_SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=0`);
}
// Passkey (WebAuthn) hitelesítő adatok. Csak nyilvános kulcs tárolódik,
// a privát kulcs sosem hagyja el a telefont/eszközt. Turso snapshotban
// marad meg újraindítás után is.
let adminPasskeys = []; // { id, publicKey(base64url), counter, transports, rpID, createdAt }
const passkeyChallenges = new Map(); // ip+type -> { challenge, expires }
function passkeyRp(req) {
  const host = String(getPublicHost(req) || '').toLowerCase().replace(/:\d{1,5}$/, '');
  return { rpID: host, origin: `${getPublicProtocol(req)}://${getPublicHost(req)}` };
}

function adminAuth(req, res) {
  if (!ADMIN_PASSWORD) {
    res.status(503).send('Az admin felület le van tiltva (G_ADMIN_PASSWORD nincs beállítva).');
    return false;
  }
  if (hasValidAdminSession(req)) return true;
  const ip = getClientIp(req);
  const state = adminAttempts.get(ip) || { fails: 0, lockedUntil: 0 };
  if (Date.now() < state.lockedUntil) {
    res.status(429).send('Túl sok próbálkozás. Próbáld újra később.');
    return false;
  }
  const given = String(req.body?.password || req.headers['x-admin-password'] || '').trim();
  // Időzítésbiztos összehasonlítás hash-eken, hogy a hossz se szivárogjon.
  const givenHash = crypto.createHash('sha256').update(given).digest();
  const realHash = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();
  if (!given || !crypto.timingSafeEqual(givenHash, realHash)) {
    state.fails++;
    const failsNow = state.fails;
    let locked = false;
    if (state.fails >= ADMIN_MAX_FAILS) {
      state.lockedUntil = Date.now() + ADMIN_LOCK_MS;
      state.fails = 0;
      locked = true;
    }
    adminAttempts.set(ip, state);
    notifyAdminEvent(
      locked ? '🔐 Admin zár: túl sok rossz jelszó' : '🔐 Rossz admin jelszó próbálkozás',
      req,
      [`**Próbálkozás:** ${failsNow}/${ADMIN_MAX_FAILS}`,
       locked ? '**Zár:** 15 perc' : ''],
      locked ? 0xff304f : 0xff8c00).catch(() => {});
    res.status(401).send('Hibás jelszó');
    return false;
  }
  adminAttempts.delete(ip);
  // Sikeres belépés logja IP-nként legfeljebb 30 percenként, hogy az
  // admin felület automatikus frissítése ne spammelje a szobát.
  if (Date.now() - (adminSuccessLogAt.get(ip) || 0) > 30 * 60 * 1000) {
    adminSuccessLogAt.set(ip, Date.now());
    notifyAdminEvent('🔐 Sikeres admin belépés', req, [], 0x57f287).catch(() => {});
  }
  return true;
}


// Admin 2FA (TOTP, hitelesítő alkalmazás) — Cloudflare Access
// helyett, kártya nélkül (2027-01-01).
let adminTotp = { secret: '', enabled: false };
let adminTotpPending = '';
function base32Encode(buf) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0; const out = [];
  for (const ch of String(str).toUpperCase().replace(/[^A-Z2-7]/g, '')) {
    value = (value << 5) | alphabet.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function totpCode(secret, timeMs) {
  const counter = Math.floor(timeMs / 30000);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hash = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = hash[hash.length - 1] & 15;
  const code = ((hash[offset] & 127) << 24) | (hash[offset + 1] << 16) |
    (hash[offset + 2] << 8) | hash[offset + 3];
  return String(code % 1000000).padStart(6, '0');
}
function totpValid(secret, given) {
  const code = String(given || '').replace(/\D/g, '');
  if (!secret || code.length !== 6) return false;
  const now = Date.now();
  return [-30000, 0, 30000].some(delta => {
    const expected = totpCode(secret, now + delta);
    return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(code));
  });
}
app.post('/admin/api/totp/setup', express.json({ limit: '16kb' }), async (req, res) => {
  if (!adminAuth(req, res)) return;
  adminTotpPending = base32Encode(crypto.randomBytes(20));
  const otpauth = 'otpauth://totp/SZABY%20Admin:szaby-admin?secret=' +
    adminTotpPending + '&issuer=SZABY%20Admin&digits=6&period=30';
  let qr = '';
  try { qr = await QRCode.toDataURL(otpauth, { width: 260, margin: 2 }); } catch (e) {}
  res.json({ secret: adminTotpPending, otpauth, qr, enabled: adminTotp.enabled });
});
app.post('/admin/api/totp/confirm', express.json({ limit: '16kb' }), (req, res) => {
  if (!adminAuth(req, res)) return;
  if (!adminTotpPending || !totpValid(adminTotpPending, req.body && req.body.code)) {
    return res.status(401).json({ error: 'BAD_CODE' });
  }
  adminTotp = { secret: adminTotpPending, enabled: true };
  adminTotpPending = '';
  if (typeof savePersistentStateNow === 'function') savePersistentStateNow();
  notifyAdminEvent('🔐 Admin 2FA bekapcsolva', req, [], 0x57f287).catch(() => {});
  res.json({ ok: true, enabled: true });
});
app.post('/admin/api/totp/disable', express.json({ limit: '16kb' }), (req, res) => {
  if (!adminAuth(req, res)) return;
  if (!adminTotp.enabled || !totpValid(adminTotp.secret, req.body && req.body.code)) {
    return res.status(401).json({ error: 'BAD_CODE' });
  }
  adminTotp = { secret: '', enabled: false };
  if (typeof savePersistentStateNow === 'function') savePersistentStateNow();
  notifyAdminEvent('🔐 Admin 2FA kikapcsolva', req, [], 0xff8c00).catch(() => {});
  res.json({ ok: true, enabled: false });
});
app.post('/admin/api/totp/status', express.json({ limit: '16kb' }), (req, res) => {
  if (!adminAuth(req, res)) return;
  res.json({ enabled: adminTotp.enabled });
});

app.post('/admin/api/login', express.json({ limit: '16kb' }), (req, res) => {
  const hadSession = hasValidAdminSession(req);
  if (!adminAuth(req, res)) return;
  if (!hadSession && adminTotp.enabled &&
      !totpValid(adminTotp.secret, req.body && req.body.totp)) {
    notifyAdminEvent('🔐 Admin 2FA kód hiányzik vagy hibás', req, [], 0xff8c00)
      .catch(() => {});
    return res.status(401).json({ error: 'TOTP_REQUIRED' });
  }
  setAdminSessionCookie(req, res);
  res.json({ ok: true });
});
app.post('/admin/api/logout', express.json({ limit: '16kb' }), (req, res) => {
  clearAdminSessionCookie(res);
  res.json({ ok: true });
});
// Passkey regisztráció: csak bejelentkezett admin indíthatja.
app.post('/admin/api/passkey/register-options', express.json({ limit: '16kb' }),
  async (req, res) => {
    if (!adminAuth(req, res)) return;
    try {
      const { rpID } = passkeyRp(req);
      const options = await generateRegistrationOptions({
        rpName: 'SZABY Admin',
        rpID,
        userName: 'szaby-admin',
        userDisplayName: 'SZABY Admin',
        attestationType: 'none',
        excludeCredentials: adminPasskeys
          .filter(c => c.rpID === rpID)
          .map(c => ({ id: c.id, transports: c.transports })),
        authenticatorSelection: {
          residentKey: 'preferred', userVerification: 'required'
        }
      });
      passkeyChallenges.set(getClientIp(req) + ':register',
        { challenge: options.challenge, expires: Date.now() + 5 * 60 * 1000 });
      res.json(options);
    } catch (e) {
      res.status(500).json({ error: 'PASSKEY_OPTIONS_FAILED' });
    }
  });
app.post('/admin/api/passkey/register-verify', express.json({ limit: '64kb' }),
  async (req, res) => {
    if (!adminAuth(req, res)) return;
    const key = getClientIp(req) + ':register';
    const saved = passkeyChallenges.get(key);
    passkeyChallenges.delete(key);
    if (!saved || saved.expires < Date.now()) {
      return res.status(400).json({ error: 'CHALLENGE_EXPIRED' });
    }
    try {
      const { rpID, origin } = passkeyRp(req);
      const verification = await verifyRegistrationResponse({
        response: req.body,
        expectedChallenge: saved.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true
      });
      if (!verification.verified) {
        return res.status(400).json({ error: 'PASSKEY_NOT_VERIFIED' });
      }
      const cred = verification.registrationInfo.credential;
      adminPasskeys = adminPasskeys.filter(c => c.id !== cred.id);
      adminPasskeys.push({
        id: cred.id,
        publicKey: Buffer.from(cred.publicKey).toString('base64url'),
        counter: cred.counter,
        transports: cred.transports || [],
        rpID,
        createdAt: new Date().toISOString()
      });
      savePersistentStateNow();
      notifyAdminEvent('🔐 Új admin passkey regisztrálva', req,
        [`**Domain:** ${rpID}`], 0x57f287).catch(() => {});
      res.json({ ok: true });
    } catch (e) {
      res.status(400).json({ error: 'PASSKEY_REGISTER_FAILED' });
    }
  });
// Passkey belépés: nyilvános végpont, de csak regisztrált eszköz
// ujjlenyomattal/PIN-nel tud aláírni; sikertelenség naplót kap.
app.post('/admin/api/passkey/auth-options', express.json({ limit: '16kb' }),
  async (req, res) => {
    try {
      const { rpID } = passkeyRp(req);
      const credentials = adminPasskeys.filter(c => c.rpID === rpID);
      if (!credentials.length) {
        return res.status(404).json({ error: 'NO_PASSKEY' });
      }
      const options = await generateAuthenticationOptions({
        rpID,
        allowCredentials: credentials.map(c =>
          ({ id: c.id, transports: c.transports })),
        userVerification: 'required'
      });
      passkeyChallenges.set(getClientIp(req) + ':auth',
        { challenge: options.challenge, expires: Date.now() + 5 * 60 * 1000 });
      res.json(options);
    } catch (e) {
      res.status(500).json({ error: 'PASSKEY_OPTIONS_FAILED' });
    }
  });
app.post('/admin/api/passkey/auth-verify', express.json({ limit: '64kb' }),
  async (req, res) => {
    const key = getClientIp(req) + ':auth';
    const saved = passkeyChallenges.get(key);
    passkeyChallenges.delete(key);
    if (!saved || saved.expires < Date.now()) {
      return res.status(400).json({ error: 'CHALLENGE_EXPIRED' });
    }
    const cred = adminPasskeys.find(c => c.id === (req.body && req.body.id));
    if (!cred) return res.status(400).json({ error: 'UNKNOWN_PASSKEY' });
    try {
      const { rpID, origin } = passkeyRp(req);
      const verification = await verifyAuthenticationResponse({
        response: req.body,
        expectedChallenge: saved.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        credential: {
          id: cred.id,
          publicKey: new Uint8Array(Buffer.from(cred.publicKey, 'base64url')),
          counter: cred.counter,
          transports: cred.transports
        },
        requireUserVerification: true
      });
      if (!verification.verified) {
        notifyAdminEvent('🔐 Sikertelen admin passkey belépés', req, [],
          0xff304f).catch(() => {});
        return res.status(401).json({ error: 'PASSKEY_NOT_VERIFIED' });
      }
      cred.counter = verification.authenticationInfo.newCounter;
      savePersistentStateNow();
      setAdminSessionCookie(req, res);
      notifyAdminEvent('🔐 Sikeres admin passkey belépés', req, [],
        0x57f287).catch(() => {});
      res.json({ ok: true });
    } catch (e) {
      notifyAdminEvent('🔐 Sikertelen admin passkey belépés', req, [],
        0xff304f).catch(() => {});
      res.status(401).json({ error: 'PASSKEY_AUTH_FAILED' });
    }
  });

app.get('/admin', (req, res) => {
  if (!ADMIN_PASSWORD) {
    return res.status(503).send('Az admin felület le van tiltva (G_ADMIN_PASSWORD nincs beállítva).');
  }
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.post('/admin/ban/form', express.urlencoded({ extended: true }), (req, res) => {
  if (!adminAuth(req, res)) return;
  const ip = normalizeIp(req.body.ip);
  const allowedHours = [1, 6, 24, 48, 168, 720];
  const requestedHours = Number(req.body.durationHours);
  const hours = allowedHours.includes(requestedHours) ? requestedHours : 24;
  const customReason = String(req.body.reason || '').trim().slice(0, 120);
  const reason = customReason || 'Admin általi tiltás';
  const duration = hours >= 24 && hours % 24 === 0
    ? `${hours / 24} nap` : `${hours} óra`;
  banIp(ip, hours * 60 * 60 * 1000, reason);
  notifyBan({ ip, reason, duration });
  res.send(`✅ IP tiltva: ${duration}.`);
});
app.post('/admin/unban/form', express.urlencoded({ extended: true }), (req, res) => {
  if (!adminAuth(req, res)) return;
  const ip = normalizeIp(req.body.ip);
  unbanIp(ip);
  notifyBan({ ip, action: 'unban', reason: 'Admin általi feloldás (időszakos tiltás)' });
  res.send('✅ IP feloldva.');
});
app.post('/admin/permanent-ban/form', express.urlencoded({ extended: true }), (req, res) => {
  if (!adminAuth(req, res)) return;
  const ip = normalizeIp(req.body.ip);
  banPermanentIp(ip, 'Admin általi végleges tiltás');
  notifyBan({ ip, reason: 'Admin általi végleges tiltás', duration: 'Végleges' });
  res.send('✅ IP véglegesen tiltva.');
});
app.post('/admin/permanent-unban/form', express.urlencoded({ extended: true }), (req, res) => {
  if (!adminAuth(req, res)) return;
  const ip = normalizeIp(req.body.ip);
  unbanPermanentIp(ip);
  notifyBan({ ip, action: 'unban', reason: 'Admin általi feloldás (végleges tiltás)' });
  res.send('✅ IP véglegesen feloldva.');
});

// Admin API: tiltott IP-k + utolsó látogatók
app.post('/admin/api/status', express.json(), (req, res) => {
  if (!adminAuth(req, res)) return;
  res.json({
    banned24h: [...bannedIPs.entries()]
      .map(([ip]) => [ip, getBanInfo(ip)])
      .filter(([, info]) => info)
      .map(([ip, info]) => ({ ip, until: new Date(info.until).toISOString(), reason: info.reason || '' })),
    bannedPermanent: [...permanentBannedIPs],
    bannedDevices: [...bannedDevices.entries()]
      .map(([key]) => [key, getDeviceBanEntry(key)])
      .filter(([, entry]) => entry)
      .map(([key, entry]) => ({
        id: key.startsWith('fp:') ? key.slice(0, 19) : key.slice(0, 16),
        key,
        until: entry.permanent ? null : new Date(entry.until).toISOString(),
        permanent: !!entry.permanent,
        reason: entry.reason || '',
        ips: [...entry.ips],
        fingerprint: !!entry.fingerprint,
        profileVariants: entry.variants ? entry.variants.length : 0
      })),
    devtoolsAttempts: devtoolsAdminList(),
    badCombAttempts: [...badCombAttempts.entries()]
      .filter(([, d]) => Date.now() - (d.lastAttempt || d.firstAttempt) <= ATTEMPT_RESET_MS)
      .map(([ip, d]) => ({ ip, count: d.count, max: MAX_BAD_ATTEMPTS, lastAt: new Date(d.lastAttempt || d.firstAttempt).toISOString() })),
    visitors: recentVisitors.slice(0, 50),
    counter: counterSummary(),
    uptimeSeconds: Math.floor(process.uptime()),
    version: VERSION
  });
});

app.get('/api/alert-count', (req, res) => {
  const ip = getClientIp(req);
  const d = badCombAttempts.get(ip);
  const fresh = d && Date.now() - (d.lastAttempt || d.firstAttempt) <= ATTEMPT_RESET_MS;
  res.json({ count: fresh ? d.count : 0, max: MAX_BAD_ATTEMPTS });
});

app.post('/admin/api/unban', express.json(), (req, res) => {
  if (!adminAuth(req, res)) return;
  const ip = normalizeIp(req.body.ip);
  if (req.body.type === 'devtools') {
    const reset = resetDevtoolsAttemptsById(String(req.body.devtoolsId || ''));
    if (!reset && ip) unbanIp(ip);
    notifyBan({
      ip: (reset && reset.ips[0]) || ip, action: 'unban',
      title: '✅ DevTools számláló nullázva',
      reason: 'Admin általi DevTools feloldás (számláló és tiltás törölve)'
    });
  } else if (req.body.type === 'badcombo') {
    badCombAttempts.delete(ip);
    unbanIp(ip);
    scheduleStateSave(true);
    notifyBan({ ip, action: 'unban', title: '✅ Riasztás számláló nullázva', reason: 'Admin általi nullázás (rossz kombináció számláló és tiltás törölve)' });
  } else if (req.body.type === 'device') {
    const key = String(req.body.deviceKey || '');
    const entry = bannedDevices.get(key);
    const ips = entry ? [...entry.ips] : [];
    unbanDevice(key);
    notifyBan({
      ip: ips[0] || ip, action: 'unban',
      title: '✅ Eszköz tiltás feloldva',
      reason: 'Admin általi eszköz feloldás (az összekötött IP-k is feloldva)'
    });
  } else if (req.body.type === 'permanent') {
    unbanPermanentIp(ip);
    notifyBan({ ip, action: 'unban', reason: 'Admin általi feloldás (végleges tiltás)' });
  } else {
    unbanIp(ip);
    notifyBan({ ip, action: 'unban', reason: 'Admin általi feloldás (időszakos tiltás)' });
  }
  res.json({ ok: true });
});

// ==========================================
// JELENTŐ API (F12 / Ctrl kombinációk)
// ==========================================
function isAllowedOrigin(req) {
  const allowedHosts = new Set([
    ...ALLOWED_ORIGINS,
    'localhost',
    '127.0.0.1',
    (getPublicHost(req) || '').split(':')[0].toLowerCase()
  ]);
  for (const header of [req.get('origin'), req.get('referer')]) {
    if (!header) continue;
    let hostname;
    try {
      hostname = new URL(header).hostname.toLowerCase();
    } catch {
      return false;
    }
    // Pontos hostname egyezés, nem részszöveg-keresés.
    if (!allowedHosts.has(hostname)) return false;
  }
  return true;
}

function verifyReportProof(path, nonce) {
  if (!Number.isInteger(nonce) || nonce < 0 || nonce > 5000000) return false;
  let h = 2166136261;
  const text = `${path}:${nonce}`;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) < 2147483648;
}
app.post('/api/r-:token', express.json(), asyncHandler(async (req, res) => {
  console.log('📩 Jelentés érkezett, token:', !!(req.body && req.body.turnstileToken), 'hiba:', (req.body && req.body.turnstileError) || '-', 'betöltve:', !!(req.body && req.body.turnstileLoaded));
  if (!verifyReportToken(req, req.params.token)) { console.warn('Jelentés elutasítva: érvénytelen vagy már használt jelentési út'); return res.status(403).json({ ok: false, nextReportPath: makeReportPath(assetSessionId(req, res, true)) }); }
  const ua = String(req.headers['user-agent'] || '');
  const browserLike = /Mozilla\/5\.0/.test(ua) &&
    !!req.headers['accept-language'] &&
    String(req.headers['sec-fetch-site'] || '') === 'same-origin';
  if (!browserLike || !verifyReportProof(req.path, req.body && req.body.proof)) {
    console.warn('Jelentés elutasítva: browserLike=', browserLike,
      'proof=', verifyReportProof(req.path, req.body && req.body.proof));
    return res.status(403).json({ ok: false });
  }
  if (TURNSTILE_SECRET_KEY) {
    const turnstileToken = String((req.body && req.body.turnstileToken) || '');
    if (!turnstileToken && !turnstileVerified(req)) { console.warn('Turnstile token hiányzik, hiba=', req.body && req.body.turnstileError, 'betöltve=', req.body && req.body.turnstileLoaded); return res.status(403).json({ ok: false, nextReportPath: makeReportPath(assetSessionId(req)) }); }
    try {
      if (!turnstileToken && turnstileVerified(req)) throw new Error('verified-session');
      const verify = await axios.post(
        'https://challenges.cloudflare.com/turnstile/v0/siteverify',
        new URLSearchParams({
          secret: TURNSTILE_SECRET_KEY,
          response: turnstileToken
        }),
        { timeout: 5000 }
      );
      if ((!verify.data || verify.data.success !== true) && !turnstileVerified(req)) {
        console.warn('Turnstile elutasítva:', verify.data && verify.data['error-codes']);
        return res.status(403).json({ ok: false, nextReportPath: makeReportPath(assetSessionId(req)) });
      }
    } catch (e) {
      if (!turnstileVerified(req)) {
        console.warn('Turnstile ellenőrzési hiba:', e.message);
        return res.status(403).json({ ok: false, nextReportPath: makeReportPath(assetSessionId(req)) });
      }
    }
  }
  const ip = getClientIp(req);
  const { reason, page } = req.body || {};

  if (!isAllowedOrigin(req)) {
    const from = req.get('origin') || req.get('referer') || 'Unknown';
    if (!MY_IPS.includes(ip) && !isWhitelistedIp(ip)) {
      banIp(ip, BAN_DURATION_MS, 'Külső támadás blokkolva (rossz eredetű API kérés)');
      await notifyBan({
        ip,
        reason: '🚨 Külső támadás blokkolva (rossz eredetű API kérés)',
        duration: '24 óra',
        extra: `**Honnan:** ${from}`,
        userAgent: req.headers['user-agent'] || ''
      });
    } else {
      await postWebhook(REPORT_WEBHOOK || ALERT_WEBHOOK, {
        username: 'API Védelmi Rendszer',
        embeds: [{
          title: '🚨 KÜLSŐ TÁMADÁS BLOKKOLVA!',
          description: `**Támadó IP:** ${ip}\n**Honnan:** ${from}\n**Akció:** engedélyezett IP, tiltás nem történt.`,
          color: 0xff0000
        }]
      });
    }
    return res.status(403).json({ error: 'ACCESS_DENIED', message: 'Támadási kísérlet észlelve!' });
  }

  const validReasons = [
    'Ctrl+U kombináció blokkolva (forráskód megtekintés)',
    'Ctrl+Shift+I kombináció blokkolva (fejlesztői eszközök)',
    'Ctrl+Shift+J kombináció blokkolva (fejlesztői konzol)',
    'F12 gomb blokkolva (fejlesztői eszközök)',
    'Ctrl+S kombináció blokkolva (oldal mentése)',
    'Ctrl+P kombináció blokkolva (oldal nyomtatása)',
    'Ctrl+A kombináció blokkolva (minden kijelölése)',
    'Ctrl+C kombináció blokkolva (másolás)',
    'Ctrl+X kombináció blokkolva (kivágás)',
    'Ctrl+D kombináció blokkolva (könyvjelző/mentés)',
    'Ctrl+O kombináció blokkolva (fájl megnyitása)',
    'Ctrl+Shift+S kombináció blokkolva (mentés másként)',
    'Jobb kattintás blokkolva (kontextus menü)',
    'Védelmi script blokkolva (script letiltása)'
  ];

  const info = isPrivateIp(ip) ? { geo: { ip }, vpn: false } : await getIpInfo(ip);

  if (!validReasons.includes(reason)) {
    if (!MY_IPS.includes(ip) && !isWhitelistedIp(ip)) {
      banPermanentIp(ip, 'Manipulált üzenet az API-nak');
      await notifyBan({
        ip,
        reason: '⚠️ Manipulált üzenet az API-nak',
        duration: 'Végleges (örök ban)',
        geo: info.geo,
        page,
        extra: `**Küldött üzenet:** "${reason}"`,
        userAgent: req.headers['user-agent'] || ''
      });
    }
    return res.status(403).json({ error: 'PERMANENTLY_BANNED', message: 'Manipulált kérés észlelve. Véglegesen ki lettél tiltva.' });
  }

  if (MY_IPS.includes(ip)) return res.json({ ok: true, nextReportPath: makeReportPath(assetSessionId(req)) });

  const count = recordBadAttempt(ip);
  if (count >= MAX_BAD_ATTEMPTS && !isWhitelistedIp(ip)) {
    banIp(ip, BAN_DURATION_MS, `Sok rossz kombináció (${count}/${MAX_BAD_ATTEMPTS})`);
    await notifyBan({
      ip,
      reason: `Sok rossz kombináció (${count}/${MAX_BAD_ATTEMPTS}) — utolsó: ${reason || 'Ismeretlen'}`,
      duration: '24 óra',
      geo: info.geo,
      page,
      userAgent: req.headers['user-agent'] || ''
    });
  } else {
    // Még nem tiltás: figyelmeztetés marad a riasztások szobában.
    await postWebhook(ALERT_WEBHOOK, {
      username: 'Kombináció figyelő',
      embeds: [{
        title: `Rossz kombináció (${count}/${MAX_BAD_ATTEMPTS})`,
        description: `**IP:** ${ip}\n**Ok:** ${reason || 'Ismeretlen'}\n` + formatGeoData(info.geo, page, ip) + formatDeviceData(ip, req.headers['user-agent'] || ''),
        color: 0xffa500
      }]
    });
  }
  res.json({
    ok: true,
    nextReportPath: makeReportPath(assetSessionId(req)),
    count,
    max: MAX_BAD_ATTEMPTS,
    remaining: Math.max(0, MAX_BAD_ATTEMPTS - count),
    banned: count >= MAX_BAD_ATTEMPTS && !isWhitelistedIp(ip),
    banHours: 24
  });
}));

// ==========================================
// STATIKUS FÁJLOK + SZÁMLÁLÓ + FŐOLDAL
// ==========================================

// ==========================================
// FÁJLVÉDELEM (hotlink / közvetlen letöltés / scraper ellen)
// Statikus fájlok csak az oldal saját kéréseire szolgálnak ki:
// saját referer vagy Sec-Fetch-Site: same-origin, nem dokumentum
// navigációként. Közvetlen link, idegen oldal beágyazása és
// referer nélküli szkriptelt letöltés tiltott. Őszinte korlát:
// amit a böngésző megjelenít, azt a látogató elvileg le tudja
// menteni; ez a védelem a közvetlen és tömeges letöltést zárja ki.
// ==========================================
const PROTECTED_ASSET_EXTENSIONS = new Set([
  '.js', '.mjs', '.css', '.png', '.jpg', '.jpeg', '.gif', '.webp',
  '.svg', '.bmp', '.avif', '.mp3', '.wav', '.ogg', '.m4a', '.flac',
  '.mp4', '.webm', '.mov', '.m4v', '.woff', '.woff2', '.ttf', '.otf',
  '.eot', '.json', '.xml', '.txt', '.pdf', '.wasm'
]);
const SENSITIVE_BASENAMES = new Set([
  'package.json', 'package-lock.json', 'server.js', 'proxies.txt',
  'banned-permanent-ips.json', 'counter-data.json',
  'devtools-attempts.json', 'render.yaml',
  'readme.md', '.env.example', '.gitignore', 'fetch-media.js'
]);
const SENSITIVE_EXTENSIONS = new Set([
  '.map', '.pem', '.key', '.log', '.sql', '.bak', '.zip', '.tar',
  '.gz', '.rar', '.7z', '.env'
]);
const assetRateState = new Map(); // ip -> {windowStart,count,blockedUntil,alertedAt}

function isSensitivePath(cleanPath) {
  const lower = cleanPath.toLowerCase();
  const segments = lower.split('/').filter(Boolean);
  const base = segments[segments.length - 1] || '';
  if (base.startsWith('.env')) return true;
  if (SENSITIVE_BASENAMES.has(base)) return true;
  if (SENSITIVE_EXTENSIONS.has(path.extname(base))) return true;
  if (segments.some(seg => ['.git', 'node_modules', 'scripts',
    'deobfuscated'].includes(seg))) return true;
  if (segments.some(seg => seg === '..' || seg.startsWith('.'))) return true;
  return false;
}

function isOwnOriginHeader(value, host) {
  if (!value || !host) return false;
  try {
    return new URL(String(value)).host.toLowerCase() === String(host).toLowerCase();
  } catch {
    return false;
  }
}

function assetRequestAllowed(req) {
  const host = getPublicHost(req);
  const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  const fetchDest = String(req.headers['sec-fetch-dest'] || '').toLowerCase();
  const fetchMode = String(req.headers['sec-fetch-mode'] || '').toLowerCase();
  // Közvetlen megnyitás / navigáció fájlra: tiltva akkor is, ha a
  // referer saját oldal (pl. kép új fülön megnyitása).
  if (fetchDest === 'document' || fetchDest === 'iframe' ||
      fetchDest === 'embed' || fetchDest === 'object' ||
      fetchMode === 'navigate') return false;
  if (fetchSite) {
    // Böngésző által küldött, hamisíthatatlan jel: csak same-origin
    // alkérés (script/style/image/font/audio/video/fetch) engedélyezett.
    return fetchSite === 'same-origin';
  }
  // Régi böngésző Sec-Fetch nélkül: saját referer vagy origin kell.
  // Referer nélküli közvetlen/szkriptelt kérés tiltva.
  return isOwnOriginHeader(req.headers.referer || req.headers.referrer, host) ||
    isOwnOriginHeader(req.headers.origin, host);
}

async function notifyAssetAbuse(ip, reqPath, count) {
  const state = assetRateState.get(ip);
  if (state && Date.now() - (state.alertedAt || 0) < 30 * 60 * 1000) return;
  if (state) state.alertedAt = Date.now();
  await postWebhook(ALERT_WEBHOOK, {
    username: 'Fájlvédelem',
    embeds: [{
      title: 'Gyors tömeges fájlletöltés blokkolva',
      description: `**IP:** ${ip}\n**Fájl:** ${reqPath}\n` +
        `**Kérések:** ${count} / perc (korlát: ${ASSET_RATE_LIMIT_PER_MIN})\n` +
        `**Blokk:** ${Math.round(ASSET_RATE_BLOCK_MS / 60000)} perc statikus fájlokra`,
      color: 0xffa500
    }]
  });
}

function checkAssetRateLimit(req, res) {
  const ip = getClientIp(req) || 'ismeretlen';
  const now = Date.now();
  let state = assetRateState.get(ip);
  if (!state || now - state.windowStart >= 60 * 1000) {
    state = { windowStart: now, count: 0, blockedUntil: 0,
      alertedAt: state ? state.alertedAt || 0 : 0 };
    assetRateState.set(ip, state);
  }
  state.count++;
  if (state.blockedUntil > now) {
    res.setHeader('Retry-After',
      String(Math.ceil((state.blockedUntil - now) / 1000)));
    res.status(429).send('429 Too Many Requests');
    return false;
  }
  if (state.count > ASSET_RATE_LIMIT_PER_MIN) {
    state.blockedUntil = now + ASSET_RATE_BLOCK_MS;
    notifyAssetAbuse(ip, req.path, state.count).catch(e =>
      console.error('Fájlvédelem riasztás hiba:', e.message));
    res.setHeader('Retry-After',
      String(Math.ceil(ASSET_RATE_BLOCK_MS / 1000)));
    res.status(429).send('429 Too Many Requests');
    return false;
  }
  if (assetRateState.size > 10000) {
    for (const [key, value] of assetRateState) {
      if (now - value.windowStart > 10 * 60 * 1000 &&
          value.blockedUntil <= now) assetRateState.delete(key);
    }
  }
  return true;
}

// ==========================================
// ALÁÍRT, LEJÁRÓ FÁJLLINKEK + VÍZJEL + KÓDVÉDELEM
// A HTML oldalakba a szerver sessionhöz kötött, kb. 10 percig élő
// aláírt URL-eket ír. Token nélkül, lejárt tokennel vagy másik
// session tokenjével a fájl tiltott. A meglévő referer/hotlink/
// letöltőprogram védelem emellett is megmarad. A képeken/videón
// finom SZABY vízjel jelenik meg, a kiszolgált JS pedig kódolt,
// nehezen olvasható formában megy ki (a repo forrása olvasható marad).
// Őszinte korlát: amit a böngésző megjelenít, azt a látogató elvileg
// le tudja menteni (képernyőkép, gyorsítótár); ez a védelem a
// közvetlen, továbbküldött és tömeges letöltést zárja ki.
// ==========================================
const ASSET_SESSION_COOKIE = 'szaby_asset_session';
const ASSET_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const transformedAssetCache = new Map(); // path -> {mtimeMs,size,body,etag}

function appendSetCookie(res, cookie) {
  if (!res || res.headersSent || typeof res.setHeader !== 'function') return;
  const prev = res.getHeader && res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}

function assetSessionId(req, res = null, create = false) {
  const existing = parseCookies(req)[ASSET_SESSION_COOKIE];
  if (validSessionId(existing)) return existing;
  if (!create || !res) return null;
  const id = crypto.randomBytes(32).toString('base64url');
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  appendSetCookie(res,
    `${ASSET_SESSION_COOKIE}=${encodeURIComponent(id)}; Path=/; HttpOnly; ` +
    `SameSite=Lax; Max-Age=${Math.floor(ASSET_SESSION_TTL_MS / 1000)}` +
    (secure ? '; Secure' : ''));
  return id;
}

function assetTokenExpiry(now = Date.now()) {
  // Kb. 10 perc, percenkénti kerekítéssel: így a link sosem jár le
  // szinte azonnal, de ugyanabban a percben ugyanaz az URL készül
  // (böngésző cache barát).
  return Math.ceil((now + ASSET_TOKEN_TTL_MS) / 600000) * 600000;
}

function createAssetToken(assetPath, bindingId, expiresAt = assetTokenExpiry()) {
  const cleanPath = '/' + String(assetPath || '').replace(/^\/+/, '');
  const bindingHash = crypto.createHash('sha256')
    .update(String(bindingId || '')).digest('hex');
  const payload = `${cleanPath}\n${expiresAt}\n${bindingHash}`;
  const signature = crypto.createHmac('sha256', ASSET_TOKEN_SECRET)
    .update(payload).digest('base64url');
  return `v1.${expiresAt}.${signature}`;
}

function signedAssetUrl(assetPath, bindingId, existingQuery = '', hash = '') {
  const params = new URLSearchParams(existingQuery || '');
  params.delete('st');
  params.set('st', createAssetToken(assetPath, bindingId));
  const query = params.toString();
  return assetPath + (query ? `?${query}` : '') + (hash || '');
}

function resolveLocalAssetUrl(rawUrl, baseDir = '/', host = '') {
  if (typeof rawUrl !== 'string') return null;
  const raw = rawUrl.trim();
  if (!raw || raw.startsWith('#') || raw.startsWith('//') ||
      /^(data|blob|mailto|tel|javascript|about):/i.test(raw)) return null;

  let pathname = raw;
  let query = '';
  let hash = '';
  const hashIndex = pathname.indexOf('#');
  if (hashIndex >= 0) {
    hash = pathname.slice(hashIndex);
    pathname = pathname.slice(0, hashIndex);
  }
  const queryIndex = pathname.indexOf('?');
  if (queryIndex >= 0) {
    query = pathname.slice(queryIndex + 1);
    pathname = pathname.slice(0, queryIndex);
  }

  if (/^https?:\/\//i.test(pathname)) {
    try {
      const parsed = new URL(pathname);
      if (!host || parsed.host.toLowerCase() !== String(host).toLowerCase()) {
        return null;
      }
      pathname = parsed.pathname;
    } catch {
      return null;
    }
  } else if (/^[a-z][a-z0-9+.-]*:/i.test(pathname)) {
    return null;
  }

  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  const base = '/' + String(baseDir || '/').replace(/^\/+|\/+$/g, '');
  const joined = decoded.startsWith('/')
    ? decoded
    : `${base === '/' ? '' : base}/${decoded}`;
  const assetPath = path.posix.normalize(joined);
  if (!assetPath.startsWith('/') || assetPath === '/' ||
      assetPath.includes('\0')) return null;
  const cleanPath = assetPath.replace(/^\/+/, '');
  if (isSensitivePath(cleanPath)) return null;

  const ext = path.extname(cleanPath.toLowerCase());
  if (!PROTECTED_ASSET_EXTENSIONS.has(ext)) {
    if (ext) return null;
    // Kiterjesztés nélküli helyi fájl is védett asset, ha tényleg létezik.
    try {
      const fullPath = path.join(__dirname, 'public', cleanPath);
      if (!fs.statSync(fullPath).isFile()) return null;
    } catch {
      return null;
    }
  }
  return { assetPath, cleanPath, query, hash };
}

function signLocalAssetUrl(rawUrl, baseDir, bindingId, host = '') {
  const resolved = resolveLocalAssetUrl(rawUrl, baseDir, host);
  if (!resolved || !bindingId) return null;
  return signedAssetUrl(
    resolved.assetPath, bindingId, resolved.query, resolved.hash);
}

function rewriteCssAssetUrls(css, baseDir, bindingId, host = '') {
  return String(css).replace(
    /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*?))\s*\)/gi,
    (match, doubleQuoted, singleQuoted, unquoted) => {
      const raw = (doubleQuoted ?? singleQuoted ?? unquoted ?? '').trim();
      const signed = signLocalAssetUrl(raw, baseDir, bindingId, host);
      return signed ? `url("${signed}")` : match;
    });
}

function rewriteHtmlAssets(html, baseDir, bindingId, host = '') {
  let out = String(html).replace(
    /\b(src|href|poster|data-src|background)\s*=\s*(["'])(.*?)\2/gi,
    (match, attr, quote, raw) => {
      const signed = signLocalAssetUrl(raw, baseDir, bindingId, host);
      return signed ? `${attr}=${quote}${signed}${quote}` : match;
    });
  out = out.replace(/\bsrcset\s*=\s*(["'])(.*?)\1/gi,
    (match, quote, value) => {
      const rewritten = value.split(',').map(candidate => {
        const parts = candidate.trim().split(/\s+/);
        if (!parts[0]) return candidate;
        const signed = signLocalAssetUrl(parts[0], baseDir, bindingId, host);
        if (!signed) return candidate;
        parts[0] = signed;
        return parts.join(' ');
      }).join(', ');
      return `srcset=${quote}${rewritten}${quote}`;
    });
  out = out.replace(/<style\b[^>]*>([\s\S]*?)<\/style>/gi,
    (match, css) => match.replace(css,
      rewriteCssAssetUrls(css, baseDir, bindingId, host)));
  out = out.replace(/\bstyle\s*=\s*(["'])(.*?)\1/gi,
    (match, quote, css) =>
      `style=${quote}${rewriteCssAssetUrls(css, baseDir, bindingId, host)}${quote}`);
  return out;
}

function verifyAssetToken(req, cleanPath) {
  const bindingId = assetSessionId(req);
  const token = req.query && typeof req.query.st === 'string'
    ? req.query.st : '';
  if (!bindingId || !token) return false;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return false;
  const expiresAt = Number(parts[1]);
  const now = Date.now();
  if (!Number.isFinite(expiresAt) || expiresAt <= now ||
      expiresAt > now + ASSET_TOKEN_TTL_MS + 11 * 60 * 1000) return false;
  const expected = createAssetToken('/' + cleanPath, bindingId, expiresAt);
  const givenBuffer = Buffer.from(token);
  const expectedBuffer = Buffer.from(expected);
  return givenBuffer.length === expectedBuffer.length &&
    crypto.timingSafeEqual(givenBuffer, expectedBuffer);
}

function assetTokenRemainingSeconds(req) {
  const token = req.query && typeof req.query.st === 'string'
    ? req.query.st : '';
  const expiresAt = Number(token.split('.')[1]);
  if (!Number.isFinite(expiresAt)) return 0;
  return Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
}

function minifyCss(css) {
  const source = String(css);
  let withoutComments = '';
  let quote = null;
  let escaped = false;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1] || '';
    if (quote) {
      withoutComments += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      withoutComments += ch;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      i = end === -1 ? source.length : end + 1;
      withoutComments += ' ';
      continue;
    }
    withoutComments += ch;
  }

  let out = '';
  quote = null;
  escaped = false;
  let pendingSpace = false;
  for (const ch of withoutComments) {
    if (quote) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      if (pendingSpace && out && !'{};,>'.includes(out[out.length - 1])) {
        out += ' ';
      }
      pendingSpace = false;
      quote = ch;
      out += ch;
      continue;
    }
    if (/\s/.test(ch)) {
      pendingSpace = true;
      continue;
    }
    if (pendingSpace && out && !'{};,>'.includes(out[out.length - 1]) &&
        !'{};,>'.includes(ch)) {
      out += ' ';
    }
    pendingSpace = false;
    out += ch;
  }
  return out.replace(/;}/g, '}').trim();
}

// Kiszolgált JS kódolt formában: a repo forrása olvasható marad, a
// böngészőbe viszont XOR + base64 csomag megy, amit egy kis betöltő
// futtat. Ez nem titkosítás a szó szoros értelmében (a böngészőnek
// futtatnia kell), de a kód nem olvasható/másolható közvetlenül.
const obfuscationCache = new Map();
function obfuscateOnce(rawSource) {
  const hash = crypto.createHash('sha256').update(rawSource).digest('hex');
  if (obfuscationCache.has(hash)) return obfuscationCache.get(hash);
  let out = rawSource;
  try {
    out = JavaScriptObfuscator.obfuscate(rawSource, {
      compact: true,
      controlFlowFlattening: true,
      controlFlowFlatteningThreshold: 0.75,
      deadCodeInjection: true,
      deadCodeInjectionThreshold: 0.4,
      identifierNamesGenerator: 'hexadecimal',
      renameGlobals: false,
      selfDefending: false,
      debugProtection: false,
      disableConsoleOutput: false,
      stringArray: true,
      stringArrayEncoding: ['rc4'],
      stringArrayThreshold: 0.75,
      splitStrings: true,
      splitStringsChunkLength: 8,
      transformObjectKeys: false,
      unicodeEscapeSequence: false
    }).getObfuscatedCode();
  } catch (e) {
    console.error('Script obfuszkálási hiba:', e.message);
  }
  if (obfuscationCache.size > 40) obfuscationCache.clear();
  obfuscationCache.set(hash, out);
  return out;
}
function protectJavaScript(code, bindingId = '', host = '', expiresAt = 0) {
  const rawSource = String(code);
  if (/(^|\n)\s*(import|export)\s/.test(rawSource)) return rawSource;
  const source = obfuscateOnce(rawSource);
  const bytes = Buffer.from(source, 'utf8');
  const expiry = expiresAt || (Date.now() + 10 * 60 * 1000);
  const key = crypto.createHmac('sha256', String(bindingId || 'szaby'))
    .update(bytes).update(String(expiry)).digest();
  const iv = crypto.createHmac('sha256', key)
    .update('iv').update(String(expiry)).digest().subarray(0, 12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(expiry), 'utf8'));
  const encrypted = Buffer.concat([cipher.update(bytes), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = Buffer.concat([encrypted, tag]).toString('base64');
  const chunks = [];
  for (let i = 0; i < payload.length; i += 96) {
    chunks.push(JSON.stringify(payload.slice(i, i + 96)));
  }
  const allowedHosts = [...new Set([
    'szaby.pages.dev',
    'weboldalam-sz4by.onrender.com',
    'szaby.eu.org',
    'localhost',
    '127.0.0.1',
    String(host || '').toLowerCase()
  ].filter(Boolean))];
  const enc = value => Buffer.from(String(value), 'utf8').toString('base64');
  const loaderCode = '(function(){var _a=function(x){return decodeURIComponent(escape(atob(x)));};' +
    'var _h=JSON.parse(_a("' + enc(JSON.stringify(allowedHosts)) + '")),_e=' + expiry + ';' +
    'if(_h.indexOf(location.hostname.toLowerCase())<0){try{var _p=JSON.stringify({host:location.hostname,page:location.href,script:_a("' + enc('védett script') + '")});' +
    'if(navigator.sendBeacon)navigator.sendBeacon(_a("' + enc('https://szaby.pages.dev/api/stolen-script') + '"),new Blob([_p],{type:_a("' + enc('application/json') + '")}));' +
    'else fetch(_a("' + enc('https://szaby.pages.dev/api/stolen-script') + '"),{method:_a("' + enc('POST') + '"),headers:{"Content-Type":_a("' + enc('application/json') + '")},body:_p,keepalive:true});}catch(e){}' +
    'setTimeout(function(){location.replace(_a("' + enc('https://szaby.pages.dev/') + '"));},350);return;}' +
    'if(Date.now()>_e||!window.crypto||!crypto.subtle)return;' +
    'var _d=[' + chunks.join(',') + '].join(""),' +
    '_k=new Uint8Array([' + [...key].join(',') + ']),' +
    '_v=new Uint8Array([' + [...iv].join(',') + ']),' +
    '_b=atob(_d),_u=new Uint8Array(_b.length);' +
    'for(var _i=0;_i<_b.length;_i++)_u[_i]=_b.charCodeAt(_i);' +
    'crypto.subtle.importKey("raw",_k,{name:"AES-GCM"},false,["decrypt"])' +
    '.then(function(_key){return crypto.subtle.decrypt(' +
    '{name:"AES-GCM",iv:_v,additionalData:new TextEncoder().encode(String(_e))},_key,_u);})' +
    '.then(function(_plain){var _s=new TextDecoder("utf-8").decode(_plain);' +
    '_d="";_b="";_k=new Uint8Array(0);(0,eval)(_s);_s="";})' +
    '.catch(function(){});})();';
  return loaderCode;
}

const FILE_PROTECTION_STYLE = [
  'body{-webkit-user-select:none;user-select:none;-webkit-touch-callout:none}',
  'input,textarea,select,[contenteditable="true"]{-webkit-user-select:text;user-select:text}',
  'img,video{-webkit-user-drag:none;user-drag:none}',
  '.szaby-download-watermark{position:absolute;opacity:0;z-index:6;object-fit:cover;' +
    '-webkit-touch-callout:default;touch-callout:default}'
].join('');

const FILE_PROTECTION_SCRIPT = [
  '(function(){',
  'if(window.__szabyFileProtection)return;window.__szabyFileProtection=true;',
  'var assetRe=/\\.(?:js|mjs|css|png|jpe?g|gif|webp|svg|bmp|avif|mp3|wav|ogg|m4a|flac|mp4|webm|mov|m4v|woff2?|ttf|otf|eot|json|xml|txt|pdf|wasm)$/i;',
  'var overlays=new Map(),pending=new Set(),scanTimer=null;',
  'function localAsset(raw){try{var u=new URL(raw,location.href);' +
    'if(u.origin!==location.origin||!assetRe.test(u.pathname))return null;return u;}catch(e){return null;}}',
  'function tokenExpiry(u){var t=u.searchParams.get("st")||"";var exp=Number(t.split(".")[1]);return isFinite(exp)?exp:0;}',
  'function needsToken(raw,refresh){var u=localAsset(raw);if(!u)return false;' +
    'var exp=tokenExpiry(u);return !exp||(refresh&&exp-Date.now()<5*60*1000);}',
  'function requestTokens(paths){var wanted=paths.filter(function(p){return !pending.has(p);});' +
    'if(!wanted.length)return Promise.resolve({});wanted.forEach(function(p){pending.add(p);});' +
    'return fetch("/api/asset-token",{method:"POST",credentials:"same-origin",' +
    'headers:{"Content-Type":"application/json","X-Szaby-Asset-Protection":"1"},' +
    'body:JSON.stringify({paths:wanted})}).then(function(r){return r.ok?r.json():{urls:{}};})' +
    '.then(function(d){return d.urls||{};}).catch(function(){return {};})' +
    '.then(function(urls){wanted.forEach(function(p){pending.delete(p);});return urls;});}',
  'function setMediaSrc(el,url){var media=el.tagName==="SOURCE"?el.parentElement:el;' +
    'var wasPaused=true,time=0,rate=1,volume=1,muted=false;' +
    'if(media&&(media.tagName==="VIDEO"||media.tagName==="AUDIO")){' +
    'wasPaused=media.paused;time=media.currentTime||0;rate=media.playbackRate||1;' +
    'volume=media.volume;muted=media.muted;}' +
    'el.src=url;' +
    'if(media&&(media.tagName==="VIDEO"||media.tagName==="AUDIO")){' +
    'try{media.load();}catch(e){}' +
    'var restore=function(){try{if(time>0)media.currentTime=time;media.playbackRate=rate;' +
    'media.volume=volume;media.muted=muted;if(!wasPaused)media.play().catch(function(){});}catch(e){}};' +
    'if(media.readyState>=1)restore();else media.addEventListener("loadedmetadata",restore,{once:true});}}',
  'function applySigned(el,attr,url){if(el.tagName==="VIDEO"||el.tagName==="AUDIO"||el.tagName==="SOURCE")setMediaSrc(el,url);' +
    'else el.setAttribute(attr,url);}',
  'function signElements(items){var paths=[];items.forEach(function(item){' +
    'var u=localAsset(item.raw);if(u&&paths.indexOf(u.pathname)===-1)paths.push(u.pathname);});' +
    'if(!paths.length)return;requestTokens(paths).then(function(urls){items.forEach(function(item){' +
    'var u=localAsset(item.raw);if(!u||!urls[u.pathname])return;' +
    'if(item.el.tagName==="SCRIPT"){if(item.el.dataset.szabyProtectionHandled)return;' +
    'item.el.dataset.szabyProtectionHandled="1";var clone=document.createElement("script");' +
    'Array.prototype.forEach.call(item.el.attributes,function(a){' +
    'if(a.name!=="src"&&a.name!=="integrity")clone.setAttribute(a.name,a.value);});' +
    'clone.async=false;clone.src=urls[u.pathname];' +
    'if(item.el.parentNode)item.el.parentNode.insertBefore(clone,item.el.nextSibling);' +
    'item.el.remove();return;}' +
    'applySigned(item.el,item.attr,urls[u.pathname]);});});}',
  'function scan(refresh){var items=[];' +
    'document.querySelectorAll("img[src],video[src],audio[src],source[src],link[href],script[src]")' +
    '.forEach(function(el){var attr=el.tagName==="LINK"?"href":"src";var raw=el.getAttribute(attr);' +
    'if(!raw||!localAsset(raw))return;' +
    'var signedRefresh=refresh&&el.tagName!=="SCRIPT"&&el.tagName!=="LINK";' +
    'if(needsToken(raw,signedRefresh))items.push({el:el,attr:attr,raw:raw});});' +
    'document.querySelectorAll("img[srcset],source[srcset]").forEach(function(el){' +
    'var value=el.getAttribute("srcset")||"";var first=value.split(",")[0].trim().split(/\\s+/)[0];' +
    'if(first&&needsToken(first,refresh))items.push({el:el,attr:"srcset",raw:first,srcset:value});});' +
    'var normal=items.filter(function(i){return i.attr!=="srcset";});signElements(normal);' +
    'items.filter(function(i){return i.attr==="srcset";}).forEach(function(item){' +
    'var candidates=item.srcset.split(",").map(function(c){return c.trim().split(/\\s+/);});' +
    'var paths=candidates.map(function(p){var u=localAsset(p[0]);return u?u.pathname:null;}).filter(Boolean);' +
    'requestTokens(paths).then(function(urls){var changed=false;' +
    'var value=candidates.map(function(p){var u=localAsset(p[0]);' +
    'if(u&&urls[u.pathname]){p[0]=urls[u.pathname];changed=true;}return p.join(" ");}).join(", ");' +
    'if(changed)item.el.setAttribute("srcset",value);});});' +
    'protectMedia();}',
  'function scheduleScan(){if(scanTimer)return;scanTimer=setTimeout(function(){scanTimer=null;scan(false);},60);}',
  'function makeWatermarked(el,overlay){if(!el.complete||!el.naturalWidth)return;' +
    'var source=el.currentSrc||el.src;if(overlay.dataset.source===source)return;' +
    'overlay.dataset.source=source;try{var canvas=document.createElement("canvas");' +
    'canvas.width=el.naturalWidth;canvas.height=el.naturalHeight;' +
    'var ctx=canvas.getContext("2d");ctx.drawImage(el,0,0);' +
    'var size=Math.max(18,Math.min(72,canvas.width/7));' +
    'ctx.save();ctx.translate(canvas.width/2,canvas.height/2);ctx.rotate(-0.42);' +
    'ctx.font="700 "+size+"px Arial";ctx.textAlign="center";' +
    'ctx.fillStyle="rgba(255,255,255,.34)";ctx.shadowColor="rgba(0,0,0,.65)";ctx.shadowBlur=4;' +
    'for(var y=-canvas.height;y<canvas.height;y+=size*2.2){' +
    'for(var x=-canvas.width;x<canvas.width;x+=size*5.2){ctx.fillText("SZABY",x,y);}}' +
    'ctx.restore();canvas.toBlob(function(blob){if(!blob)return;' +
    'if(overlay.dataset.blobUrl)URL.revokeObjectURL(overlay.dataset.blobUrl);' +
    'var url=URL.createObjectURL(blob);overlay.dataset.blobUrl=url;overlay.src=url;},"image/png");' +
    '}catch(e){overlay.src=source;}}',
  'function watermarkFor(el){var overlay=overlays.get(el);' +
    'if(!overlay){overlay=document.createElement("img");overlay.className="szaby-download-watermark";' +
    'overlay.alt="SZABY";overlay.setAttribute("aria-hidden","true");' +
    'document.body.appendChild(overlay);overlays.set(el,overlay);' +
    'if(window.ResizeObserver)new ResizeObserver(syncWatermarks).observe(el);}' +
    'makeWatermarked(el,overlay);return overlay;}',
  'function syncWatermark(el){if(!document.body)return;var rect=el.getBoundingClientRect();' +
    'var style=getComputedStyle(el);var overlay=overlays.get(el);' +
    'if(rect.width<32||rect.height<32||style.display==="none"||style.visibility==="hidden"){' +
    'if(overlay)overlay.style.display="none";return;}' +
    'overlay=watermarkFor(el);overlay.style.display="block";' +
    'overlay.style.left=(rect.left+window.scrollX)+"px";' +
    'overlay.style.top=(rect.top+window.scrollY)+"px";' +
    'overlay.style.width=rect.width+"px";overlay.style.height=rect.height+"px";' +
    'overlay.style.borderRadius=style.borderRadius;' +
    'overlay.style.zIndex=el.closest("#downloadModal,.modal,[role=dialog]")?"1002":"6";}',
  'function syncWatermarks(){if(!document.body)return;' +
    'document.querySelectorAll("img:not(.szaby-download-watermark)").forEach(syncWatermark);' +
    'overlays.forEach(function(overlay,el){if(!el.isConnected){overlay.remove();overlays.delete(el);}});}',
  'function protectMedia(){document.querySelectorAll("img:not(.szaby-download-watermark),video,audio").forEach(function(el){' +
    'el.setAttribute("draggable","false");' +
    'if(el.tagName==="VIDEO"||el.tagName==="AUDIO"){' +
    'try{el.controlsList.add("nodownload");}catch(e){}' +
    'if(el.tagName==="VIDEO")el.disablePictureInPicture=true;}' +
    'if(el.tagName==="IMG"||el.tagName==="VIDEO"){' +
    'el.addEventListener("load",syncWatermarks);el.addEventListener("loadedmetadata",syncWatermarks);}});' +
    'syncWatermarks();}',
  'document.addEventListener("contextmenu",function(e){' +
    'if(e.target.closest&&e.target.closest("img:not(.szaby-download-watermark),video,canvas"))e.preventDefault();},true);',
  'document.addEventListener("dragstart",function(e){' +
    'if(e.target.closest&&e.target.closest("img:not(.szaby-download-watermark),video,audio,a"))e.preventDefault();},true);',
  'document.addEventListener("selectstart",function(e){' +
    'if(!(e.target.closest&&e.target.closest("input,textarea,select,[contenteditable=true]")))e.preventDefault();},true);',
  'document.addEventListener("keydown",function(e){var key=(e.key||"").toLowerCase();' +
    'if((e.ctrlKey||e.metaKey)&&(key==="s"||key==="p"||key==="u"))e.preventDefault();},true);',
  'function start(){scan(false);protectMedia();' +
    'new MutationObserver(scheduleScan).observe(document.documentElement,' +
    '{childList:true,subtree:true,attributes:true,attributeFilter:["src","href","poster","srcset"]});' +
    'setInterval(function(){scan(true);},60000);setInterval(syncWatermarks,1000);}',
  'if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();',
  'window.__szabySignedAsset=function(path){return requestTokens([path]).then(function(urls){return urls[path]||null;});};',
  '})();'
].join('');

function injectFileProtection(html) {
  const snippet = '<style data-szaby-file-protection>' +
    FILE_PROTECTION_STYLE + '</style>' +
    '<script data-szaby-file-protection>' + FILE_PROTECTION_SCRIPT +
    '</script>';
  if (/<\/head>/i.test(html)) {
    return html.replace(/<\/head>/i, snippet + '</head>');
  }
  return snippet + html;
}

// Token kérése dinamikusan betöltött fájlokhoz és lejárat előtti
// frissítéshez. Csak saját oldalról, session cookie-val működik, és
// minden token ugyanahhoz a sessionhöz kötött, rövid életű.
app.post('/api/asset-token', express.json({ limit: '16kb' }), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!assetRequestAllowed(req)) {
    return res.status(403).json({ error: 'ACCESS_DENIED' });
  }
  const bindingId = assetSessionId(req, res, true);
  const requested = req.body && Array.isArray(req.body.paths)
    ? req.body.paths.slice(0, 50) : [];
  const urls = {};
  for (const rawPath of requested) {
    const resolved = resolveLocalAssetUrl(rawPath, '/', getPublicHost(req));
    if (!resolved) continue;
    const fullPath = path.join(__dirname, 'public', resolved.cleanPath);
    try {
      if (!fs.statSync(fullPath).isFile()) continue;
    } catch {
      continue;
    }
    urls[resolved.assetPath] = signedAssetUrl(
      resolved.assetPath, bindingId, resolved.query, resolved.hash);
  }
  return res.json({ urls, expiresAt: assetTokenExpiry() });
});


app.post('/api/turnstile-entry', express.json({ limit: '16kb' }), asyncHandler(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!isAllowedOrigin(req)) return res.status(403).json({ ok: false });
  const token = String((req.body && req.body.token) || '');
  if (!token || !TURNSTILE_SECRET_KEY) return res.status(403).json({ ok: false });
  try {
    const verify = await axios.post(
      'https://challenges.cloudflare.com/turnstile/v0/siteverify',
      new URLSearchParams({ secret: TURNSTILE_SECRET_KEY, response: token }),
      { timeout: 5000 });
    if (!verify.data || verify.data.success !== true) {
      console.warn('Turnstile belépés elutasítva:', verify.data && verify.data['error-codes']);
      return res.status(403).json({ ok: false });
    }
  } catch (e) {
    console.warn('Turnstile belépési hiba:', e.message);
    return res.status(403).json({ ok: false });
  }
  setTurnstileVerified(req, res);
  return res.json({ ok: true });
}));

function htmlFileForRequest(req) {
  const publicDir = path.join(__dirname, 'public');
  if (req.path === '/') {
    return { filePath: path.join(publicDir, 'szaby', 'index.html'),
      baseDir: '/szaby/' };
  }
  let cleanPath;
  try {
    cleanPath = decodeURIComponent(req.path).replace(/^\/+/, '');
  } catch {
    return null;
  }
  const lowerPath = cleanPath.toLowerCase();
  if (lowerPath === 'admin.html' || lowerPath.startsWith('banned-')) {
    return null;
  }
  if (lowerPath.endsWith('.html')) {
    const filePath = path.join(publicDir, cleanPath);
    if (!filePath.startsWith(publicDir + path.sep)) return null;
    return { filePath, baseDir: '/' + path.posix.dirname(cleanPath) + '/' };
  }
  if (!path.extname(cleanPath)) {
    const filePath = path.join(publicDir, cleanPath, 'index.html');
    if (!filePath.startsWith(publicDir + path.sep)) return null;
    return { filePath, baseDir: '/' + cleanPath.replace(/\/+$/, '') + '/' };
  }
  return null;
}

// HTML kiszolgálása aláírt asset URL-ekkel, vízjellel és kliens
// fájlvédelemmel. A VPN/tiltás/naplózás middleware már lefutott.
app.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  const htmlFile = htmlFileForRequest(req);
  if (!htmlFile || !fs.existsSync(htmlFile.filePath)) return next();
  let html;
  try {
    html = fs.readFileSync(htmlFile.filePath, 'utf8');
  } catch {
    return next();
  }

  if (turnstileGatePath(req) && !turnstileVerified(req)) {
    const gateHtml = '<!DOCTYPE html><html lang="hu"><head><meta charset="UTF-8">' +
      '<meta name="viewport" content="width=device-width, initial-scale=1.0">' +
      '<title>SZABY | Biztonsági ellenőrzés</title><link rel="icon" href="/favicon.svg">' +
      '<meta name="cb6a2e1e71ed5bcad5d2e416c7a638f547fc0901" content="cb6a2e1e71ed5bcad5d2e416c7a638f547fc0901" />' +
      '<style>' +
      '*{box-sizing:border-box}body{margin:0;min-height:100svh;display:grid;place-items:center;overflow:hidden;background:radial-gradient(circle at 85% 0,rgba(212,175,55,.24),transparent 38%),radial-gradient(circle at 0 100%,rgba(255,255,255,.09),transparent 34%),#030304;color:#fff;font-family:Inter,system-ui,-apple-system,sans-serif;padding:22px}' +
      '.card{position:relative;width:min(520px,100%);padding:34px;border:1px solid rgba(212,175,55,.45);border-radius:34px;background:linear-gradient(145deg,rgba(255,255,255,.075),rgba(255,255,255,.02));box-shadow:0 34px 90px rgba(0,0,0,.62);overflow:hidden}' +
      '.card:after{content:"SZABY";position:absolute;right:-12px;bottom:-34px;font-size:7rem;font-weight:950;letter-spacing:-.08em;color:transparent;-webkit-text-stroke:1px rgba(255,255,255,.09);pointer-events:none}' +
      '.brand{display:flex;align-items:center;gap:13px;margin-bottom:34px}.mark{display:grid;place-items:center;width:52px;height:52px;border-radius:16px;background:linear-gradient(145deg,#f3d27a,#b8860b);color:#171106;font-size:1.45rem;font-weight:950}.brand strong{display:block;letter-spacing:.16em}.brand small{color:#9ca3af;letter-spacing:.24em;font-size:.64rem;font-weight:800}' +
      '.eyebrow{color:#f3d27a;font-size:.72rem;font-weight:950;letter-spacing:.24em}h1{margin:12px 0 16px;font-size:clamp(2.7rem,11vw,4.6rem);line-height:.9;letter-spacing:-.06em}h1 span{display:block;color:transparent;-webkit-text-stroke:1.5px #d4af37}' +
      '.lead{position:relative;z-index:1;color:#c7cbd3;line-height:1.7;margin:0 0 26px}.lead strong{color:#fff}' +
      '.status{position:relative;z-index:1;display:flex;gap:15px;align-items:center;padding:18px;border:1px solid rgba(255,255,255,.13);border-radius:22px;background:rgba(0,0,0,.34)}' +
      '.ring{flex:0 0 auto;width:46px;height:46px;border-radius:50%;border:4px solid rgba(255,255,255,.16);border-top-color:#d4af37;animation:spin .85s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}' +
      '.status strong{display:block;margin-bottom:4px}.status p{margin:0;color:#9ca3af;font-size:.9rem;line-height:1.5}' +
      '.bar{position:relative;z-index:1;height:7px;margin-top:20px;border-radius:999px;background:rgba(255,255,255,.13);overflow:hidden}.bar i{display:block;height:100%;width:38%;border-radius:999px;background:linear-gradient(90deg,#fff,#f3d27a,#b8860b);animation:load 1.5s ease-in-out infinite alternate}@keyframes load{to{width:88%}}' +
      '.meta{position:relative;z-index:1;display:flex;justify-content:space-between;gap:14px;margin-top:22px;color:#8b919c;font-size:.72rem;font-weight:900;letter-spacing:.16em}.dot{display:inline-block;width:8px;height:8px;margin-right:8px;border-radius:50%;background:#34d399;box-shadow:0 0 14px #34d399}' +
      '.ny{display:inline-flex;gap:10px;align-items:center;margin-bottom:22px;padding:8px 16px;border:1px solid rgba(212,175,55,.55);border-radius:999px;background:linear-gradient(145deg,rgba(212,175,55,.18),rgba(255,255,255,.04));color:#f3d27a;font-size:.68rem;font-weight:950;letter-spacing:.24em}.ny b{color:#fff}' +
      '@media(max-width:560px){.card{padding:26px 22px;border-radius:28px}.brand{margin-bottom:26px}}' +
      '</style></head><body><main class="card">' +
      (new Date() < new Date('2027-01-05T00:00:00+01:00') ? '<div class="ny"><span>✦</span><span>BOLDOG ÚJ ÉVET</span><b>2027</b><span>✦</span></div>' : '') +
      '<div class="brand"><span class="mark">S</span><span><strong>SZABY</strong><small>SECURITY SYSTEM</small></span></div>' +
      '<div class="eyebrow">ZÁRT RENDSZER // ELLENŐRZÉS</div>' +
      '<h1>BIZTONSÁGI<span>ELLENŐRZÉS</span></h1>' +
      '<p class="lead">Azért történik ez, hogy kiszűrjük a <strong>botokat, automatizált támadásokat és visszaéléseket</strong>, mielőtt belépnél. Nem kell semmit tenned, az ellenőrzés automatikusan lefut néhány másodperc alatt.</p>' +
      '<div class="status"><span class="ring" id="gateRing"></span><div><strong id="gateTitle">Ellenőrzés folyamatban...</strong><p id="gateText">A böngésződ hitelesítése történik. Kérlek, ne zárd be ezt az oldalt.</p></div></div>' +
      '<div class="bar"><i id="gateBar"></i></div><div id="szaby-turnstile"></div>' +
      '<div class="meta"><span><i class="dot"></i>VÉDELEM AKTÍV</span><span>CSAK VALÓDI LÁTOGATÓK</span></div>' +
      '</main>' +
      '<script>window.__szabyTurnstileReady=function(){window.turnstile.render("#szaby-turnstile",{sitekey:"' +
      TURNSTILE_SITE_KEY.replace(/[^A-Za-z0-9_-]/g, '') +
      '",callback:function(token){document.getElementById("gateTitle").textContent="Ellenőrzés sikeres";document.getElementById("gateText").textContent="Belépés engedélyezve, az oldal betöltődik...";document.getElementById("gateBar").style.width="100%";fetch("/api/turnstile-entry",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token:token})}).then(function(r){if(r.ok)location.reload();else{document.getElementById("gateTitle").textContent="Az ellenőrzés nem sikerült";document.getElementById("gateText").textContent="Frissítsd az oldalt, és próbáld újra.";}});},' +
      '"error-callback":function(){document.getElementById("gateTitle").textContent="Az ellenőrzés megakadt";document.getElementById("gateText").textContent="Ellenőrizd az internetkapcsolatot, majd frissítsd az oldalt.";}});window.turnstile.execute();};</script>' +
      '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=__szabyTurnstileReady" async defer></script></body></html>';
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.send(gateHtml);
  }
  const bindingId = assetSessionId(req, res, true);
  const rewritten = injectFileProtection(rewriteHtmlAssets(
    injectTurnstile(html, bindingId).split('__SZABY_REPORT_PATH__').join(makeReportPath(bindingId)),
    htmlFile.baseDir, bindingId, getPublicHost(req)));
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (req.method === 'HEAD') return res.end();
  return res.send(rewritten);
});

function serveTransformedAsset(req, res, cleanPath, ext, bindingId) {
  const filePath = path.join(__dirname, 'public', cleanPath);
  let stat;
  try {
    stat = fs.statSync(filePath);
    if (!stat.isFile()) return false;
  } catch {
    return false;
  }
  const tokenExpiresAt = Number(String(req.query.st || '').split('.')[1]) || 0;
  const cacheKey = `${cleanPath}|${bindingId}|${tokenExpiresAt}`;
  let cached = transformedAssetCache.get(cacheKey);
  if (!cached || cached.mtimeMs !== stat.mtimeMs || cached.size !== stat.size) {
    const source = fs.readFileSync(filePath, 'utf8');
    let body;
    if (ext === '.css') {
      const baseDir = '/' + path.posix.dirname(cleanPath) + '/';
      body = minifyCss(rewriteCssAssetUrls(
        source, baseDir, bindingId, getPublicHost(req)));
    } else {
      body = protectJavaScript(
        source,
        bindingId, getPublicHost(req), tokenExpiresAt);
    }
    const etag = '"' + crypto.createHash('sha256').update(body)
      .digest('hex').slice(0, 32) + '"';
    cached = { mtimeMs: stat.mtimeMs, size: stat.size, body, etag };
    transformedAssetCache.set(cacheKey, cached);
    if (transformedAssetCache.size > 200) {
      transformedAssetCache.delete(transformedAssetCache.keys().next().value);
    }
  }
  res.setHeader('Content-Type', ext === '.css'
    ? 'text/css; charset=utf-8' : 'application/javascript; charset=utf-8');
  res.setHeader('ETag', cached.etag);
  res.setHeader('Cache-Control',
    `private, max-age=${assetTokenRemainingSeconds(req)}`);
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  if (req.headers['if-none-match'] === cached.etag) {
    res.status(304).end();
    return true;
  }
  if (req.method === 'HEAD') {
    res.setHeader('Content-Length', Buffer.byteLength(cached.body));
    res.end();
    return true;
  }
  res.send(cached.body);
  return true;
}

app.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  let cleanPath;
  try {
    cleanPath = decodeURIComponent(req.path).replace(/^\/+/, '');
  } catch {
    return res.status(400).send('400 Bad Request');
  }
  const lowerPath = cleanPath.toLowerCase();
  // Kivételek: HTML oldalak, healthz, admin, heartbeat végpont, favicon.
  if (req.path === '/' || req.path === '/healthz' ||
      req.path === '/admin' || req.path.startsWith('/admin/') ||
      req.path === '/api/presence' || req.path.startsWith('/vendor/') || lowerPath === 'favicon.ico' || lowerPath === 'favicon.svg' ||
      lowerPath.endsWith('.html')) return next();

  if (isSensitivePath(cleanPath)) {
    return res.status(403).send('403 Forbidden');
  }

  const publicDir = path.join(__dirname, 'public');
  const ext = path.extname(lowerPath);
  let isAsset = PROTECTED_ASSET_EXTENSIONS.has(ext);
  if (!ext && cleanPath) {
    // Kiterjesztés nélküli fájl vagy könyvtár a public alatt:
    // könyvtár listázás tiltva, fájl csak védett assetként mehet.
    const fullPath = path.join(publicDir, cleanPath);
    try {
      const stat = fs.statSync(fullPath);
      if (stat.isDirectory()) {
        if (!['szaby', 'freecheats', 'uptimer'].includes(lowerPath.replace(/\/+$/, ''))) {
          return res.status(403).send('403 Forbidden');
        }
        return next();
      }
      if (stat.isFile()) isAsset = true;
    } catch { /* nem létezik: a szokásos 404 útvonal */ }
  }
  if (!isAsset) return next();

  if (!checkAssetRateLimit(req, res)) return;
  if (!assetRequestAllowed(req)) {
    return res.status(403).send('403 Forbidden');
  }
  // Aláírt, lejáró, sessionhöz kötött token kötelező minden védett
  // fájlhoz: token nélkül, lejárt tokennel vagy másik session
  // tokenjével tiltott a letöltés.
  if (!verifyAssetToken(req, cleanPath)) {
    return res.status(403).send('403 Forbidden');
  }
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  // JS kódolt, CSS minifikált és aláírt belső hivatkozásokkal megy ki.
  if (ext === '.js' || ext === '.mjs' || ext === '.css') {
    if (serveTransformedAsset(
      req, res, cleanPath, ext, assetSessionId(req))) return;
    return res.status(404).send('404 Not Found');
  }
  next();
});

// Saját CDN (2027-01-01, 3. szakasz): Font Awesome + Three.js
// a saját szerverről, npm csomagból, nem külső CDN-ről.
// Vendor fájlok külön oldalon nem nyithatók meg: csak az oldal
// betöltéseként (script/style/font) szolgálnak ki, közvetlen
// megnyitásra 403 jár.
app.use('/vendor', (req, res, next) => {
  const dest = String(req.headers['sec-fetch-dest'] || '').toLowerCase();
  const referer = String(req.headers.referer || '');
  if (dest === 'document' || dest === 'iframe' || (!referer && !dest)) {
    return res.status(403).send('403 Forbidden');
  }
  next();
});
app.use('/vendor/three', express.static(
  path.join(__dirname, 'node_modules', 'three', 'build'),
  { etag: true, maxAge: '30d', dotfiles: 'deny' }));
app.use('/vendor/fontawesome', express.static(
  path.join(__dirname, 'node_modules', '@fortawesome', 'fontawesome-free'),
  { etag: true, maxAge: '30d', dotfiles: 'deny' }));

app.use(express.static(path.join(__dirname, 'public'), {
  etag: true,
  maxAge: '1d',
  dotfiles: 'deny',
  setHeaders: (res, filePath) => {
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (filePath.endsWith('.html')) {
      res.setHeader('Cache-Control', 'no-cache');
    } else {
      // Védett fájlok ne kerüljenek megosztott gyorsítótárba, és csak
      // az aláírt link élettartamáig maradjanak böngésző cache-ben.
      const remaining = res.req ? assetTokenRemainingSeconds(res.req) : 0;
      res.setHeader('Cache-Control', `private, max-age=${remaining}`);
      res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    }
    // A heartbeat a védelem része: régi, eszközazonosítót még nem küldő
    // verzió ne ragadjon a böngésző gyorsítótárában. A HTML hivatkozás
    // verzióparamétere a már gyorsítótárazott példányt is megkerüli.
    if (filePath.endsWith(`${path.sep}heartbeat.js`)) {
      res.setHeader('Cache-Control', 'no-cache, must-revalidate');
    }
  }
}));

app.get('/api/counter', asyncHandler(async (req, res) => {
  if (COUNTER_API_URL) {
    try {
      const r = await axios.get(COUNTER_API_URL, { timeout: 5000 });
      return res.json(r.data);
    } catch {
      return res.status(500).json({ error: 'Hiba' });
    }
  }
  // Saját számláló, ha nincs külső beállítva.
  res.json(counterSummary());
}));

app.get('/', (req, res) => {
  const indexPath = path.join(__dirname, 'public', 'szaby', 'index.html');
  if (fs.existsSync(indexPath)) return res.sendFile(indexPath);
  res.sendStatus(404);
});

app.use((req, res) => res.status(404).send('404 Not Found'));

// Globális hibakezelő: egy hiba se állítsa le a szervert.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('Szerver hiba:', err.message);
  if (res.headersSent) return;
  if (err instanceof URIError || err.status === 400) {
    return res.status(400).send('400 Bad Request');
  }
  res.status(500).send('500 Internal Server Error');
});

process.on('unhandledRejection', err => {
  console.error('Kezeletlen promise hiba (a szerver fut tovább):', err?.message || err);
});


// Turso tartós mentés: tiltások, eszközök, számlálók és látogatók
// újraindítás után is megmaradnak. A token csak Render env-ben van.
const TURSO_DATABASE_URL = (process.env.M_TURSO_DATABASE_URL || '').trim();
const TURSO_AUTH_TOKEN = (process.env.N_TURSO_AUTH_TOKEN || '').trim();
let tursoLastSnapshotHash = '';
let tursoSaveChain = Promise.resolve();
function savePersistentStateNow() {
  tursoSaveChain = tursoSaveChain
    .then(() => savePersistentState())
    .catch(e => console.error('Turso azonnali mentési hiba:', e.message));
  return tursoSaveChain;
}
function tursoEnabled() { return !!(TURSO_DATABASE_URL && TURSO_AUTH_TOKEN); }
async function tursoExecute(sql, args = []) {
  const base = TURSO_DATABASE_URL.replace(/^libsql:\/\//, 'https://').replace(/\/$/, '');
  const response = await axios.post(base + '/v2/pipeline', {
    requests: [
      { type: 'execute', stmt: { sql, args: args.map(value => ({ type: 'text', value: String(value) })) } },
      { type: 'close' }
    ]
  }, {
    timeout: 10000,
    headers: { Authorization: 'Bearer ' + TURSO_AUTH_TOKEN, 'Content-Type': 'application/json' }
  });
  const result = response.data && response.data.results && response.data.results[0];
  if (!result || result.type === 'error') {
    throw new Error((result && result.error && result.error.message) || 'Turso hiba');
  }
  return result.response && result.response.result;
}
function serializeStateValue(value) {
  if (value instanceof Set) return { __set: [...value].map(serializeStateValue) };
  if (value instanceof Map) return { __map: [...value.entries()].map(([k, v]) => [k, serializeStateValue(v)]) };
  if (Array.isArray(value)) return value.map(serializeStateValue);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = serializeStateValue(v);
    return out;
  }
  return value;
}
function deserializeStateValue(value) {
  if (Array.isArray(value)) return value.map(deserializeStateValue);
  if (value && typeof value === 'object') {
    if (Array.isArray(value.__set)) return new Set(value.__set.map(deserializeStateValue));
    if (Array.isArray(value.__map)) return new Map(value.__map.map(([k, v]) => [k, deserializeStateValue(v)]));
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = deserializeStateValue(v);
    return out;
  }
  return value;
}
function persistentSnapshot() {
  return serializeStateValue({
    bannedIPs: [...bannedIPs.entries()],
    bannedDevices: [...bannedDevices.entries()],
    permanentBannedIPs: [...permanentBannedIPs],
    badCombAttempts: [...badCombAttempts.entries()],
    devtoolsAttemptRecords: [...devtoolsAttemptRecords.entries()],
    counterData,
    recentVisitors,
    learnedDeviceProfiles: [...learnedDeviceProfiles.entries()],
    adminPasskeys,
    adminTotp,
    securityChain,
    learnedProfileSeq
  });
}
async function savePersistentState() {
  if (!tursoEnabled()) return;
  const json = JSON.stringify(persistentSnapshot());
  const hash = crypto.createHash('sha256').update(json).digest('hex');
  if (hash === tursoLastSnapshotHash) return;
  await tursoExecute(
    "INSERT INTO szaby_state(key,value,updated_at) VALUES('main',?,datetime('now')) " +
    "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
    [json]);
  tursoLastSnapshotHash = hash;
}
async function loadPersistentState() {
  if (!tursoEnabled()) return;
  await tursoExecute(
    'CREATE TABLE IF NOT EXISTS szaby_state(key TEXT PRIMARY KEY,value TEXT NOT NULL,updated_at TEXT)');
  const result = await tursoExecute("SELECT value FROM szaby_state WHERE key='main'");
  const row = result && result.rows && result.rows[0];
  const cell = row && row[0];
  const json = cell && (cell.value !== undefined ? cell.value : cell);
  if (!json) return;
  const state = deserializeStateValue(JSON.parse(json));
  const now = Date.now();
  bannedIPs.clear();
  for (const [ip, ban] of state.bannedIPs || []) if (ban.until > now) bannedIPs.set(ip, ban);
  bannedDevices.clear();
  for (const [key, entry] of state.bannedDevices || []) {
    if (entry.permanent || entry.until > now) bannedDevices.set(key, entry);
  }
  permanentBannedIPs = new Set((state.permanentBannedIPs || []).filter(ip => !localPermanentBanIps.has(normalizeIp(ip))));
  badCombAttempts.clear();
  for (const [key, value] of state.badCombAttempts || []) badCombAttempts.set(key, value);
  devtoolsAttemptRecords.clear(); devtoolsAttemptIndex.clear();
  for (const [id, record] of state.devtoolsAttemptRecords || []) {
    devtoolsAttemptRecords.set(id, record);
    for (const ip of record.ips || []) devtoolsAttemptIndex.set('ip:' + ip, id);
    for (const hash of record.sessionHashes || []) devtoolsAttemptIndex.set('session:' + hash, id);
    for (const hash of record.deviceIdHashes || []) devtoolsAttemptIndex.set('device:' + hash, id);
  }
  if (state.counterData) counterData = state.counterData;
  recentVisitors.length = 0;
  if (Array.isArray(state.recentVisitors)) recentVisitors.push(...state.recentVisitors.slice(-50));
  learnedDeviceProfiles.clear();
  for (const [id, profile] of state.learnedDeviceProfiles || []) learnedDeviceProfiles.set(id, profile);
  learnedProfileSeq = Number(state.learnedProfileSeq || learnedDeviceProfiles.size || 0);
  if (Array.isArray(state.adminPasskeys)) adminPasskeys = state.adminPasskeys;
  if (Array.isArray(state.securityChain)) securityChain = state.securityChain.slice(-200);
  if (state.adminTotp && typeof state.adminTotp === 'object') adminTotp = state.adminTotp;
  tursoLastSnapshotHash = crypto.createHash('sha256').update(json).digest('hex');
  console.log('💾 Turso mentés betöltve: tiltások és számlálók visszaállítva.');
}

// ==========================================
// INDÍTÁS
// ==========================================
if (require.main === module) {
  checkEnv();
  proxyAutoRefillEnabled = true;
  proxyPool = loadProxiesFromFile();
  loadPersistentState().catch(e => console.error('Turso betöltési hiba:', e.message))
    .finally(() => {
      app.listen(PORT, () => console.log(`Szerver elindult: http://localhost:${PORT}`));
      setTimeout(() => {
        try {
          const walk = dir => {
            for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
              const full = path.join(dir, entry.name);
              if (entry.isDirectory()) walk(full);
              else if (entry.name.endsWith('.js')) {
                obfuscateOnce(fs.readFileSync(full, 'utf8'));
              }
            }
          };
          walk(path.join(__dirname, 'public'));
          console.log('⚡ Script obfuszkálás gyorsítótár kész.');
        } catch (e) {
          console.error('Obfuszkálás előkészítési hiba:', e.message);
        }
      }, 100).unref?.();
      setInterval(() => {
        savePersistentState().catch(e => console.error('Turso mentési hiba:', e.message));
      }, 15000).unref?.();
    });
  // Proxy lista első frissítése indulás után, utána ütemezetten.
  setTimeout(() => {
    refreshProxyPool('indulási frissítés').catch(e => console.error('Proxy frissítési hiba:', e.message));
    scheduleProxyRefresh();
  }, 5000).unref?.();
}

module.exports = {
  app, parseProxyList, normalizeIp, isPrivateIp, getClientIp,
  hasValidProxyKey, getTrustedProxyClientIp, getPublicHost,
  getPublicProtocol, ALLOWED_ORIGINS,
  // Teszteléshez (mockolt HTTP-vel, hálózat nélkül):
  fetchGeo, isGeoLimitResponse, isProviderLimitResponse, geoFailureReason,
  GEO_PROVIDERS, testProxy, isProxyExhausted, selectFastProxies,
  refreshProxyPool, getIpInfo, formatGeoData, enrichGeoData, fetchVpn,
  countryFlagEmoji, timezoneOffsetMinutes, ensureProxyRefill,
  parseUserAgent, formatDeviceData, sanitizeClientDevice, rememberDeviceInfo,
  geoBlockLines, resolveGeoForLog, notifyBan, notifyVpn,
  banIp, unbanIp, getBanInfo, formatRemainingBanTime, BAN_DURATION_MS, VPN_HEARTBEAT_BAN_MS,
  banDevice, unbanDevice, checkDeviceBan, checkDeviceBanDetailed,
  learnDeviceProfile, smartSignalsFromDevice, smartDeviceMatchScore,
  notifyNearDeviceMatch, sanitizeFingerprint,
  bindDeviceIdentityToActiveBans, getSessionBanForRequest,
  fingerprintMatchScore, serverFingerprintComponent, hashDeviceId,
  banPermanentIp, unbanPermanentIp,
  DEVTOOLS_WARNING_PATH, DEVTOOLS_TEMP_BAN_AT, DEVTOOLS_PERMANENT_BAN_AT,
  devtoolsIdentity, findDevtoolsRecord, devtoolsStatus,
  recordDevtoolsAttempt, resetDevtoolsAttemptsById, devtoolsAdminList,
  _clearDevtoolsAttemptsForTest() {
    devtoolsAttemptRecords.clear();
    devtoolsAttemptIndex.clear();
    saveDevtoolsAttempts();
  },
  PROXY_REFRESH_MS, VPN_CHECK_TIMEOUT_MS, getNextProxyRefreshAt, proxyStatusInfoLines, logProxyStatus,
  _setVpnFetcherForTest(fn) { vpnFetcher = fn || fetchVpn; },
  _setGeoFetcherForTest(fn) { geoFetcher = fn || fetchGeo; },
  _setProxyTesterForTest(fn) { proxyTester = fn || testProxy; },
  _setProxyStateForTest(pool, master) {
    proxyPool = [...pool];
    CURRENT_MASTER_PROXY = master || null;
    exhaustedProxies.clear();
    failedProxies.clear();
  },
  _getMasterProxyForTest() { return CURRENT_MASTER_PROXY; },
  _getProxyPoolForTest() { return [...proxyPool]; },
  _setProxyCandidateSourceForTest(fn) { proxyCandidateSourceForTest = fn || null; },
  _setProxyAutoRefillForTest(on) { proxyAutoRefillEnabled = !!on; },
  _clearIpInfoCacheForTest() {
    ipInfoCache.clear(); ipInfoInFlight.clear(); vpnNotifiedIps.clear();
    deviceInfoCache.clear(); visitorSessions.clear();
    learnedDeviceProfiles.clear();
  },
  _clearDeviceBansForTest() { bannedDevices.clear(); learnedDeviceProfiles.clear(); },
  _clearAssetRateForTest() { assetRateState.clear(); },
  assetRequestAllowed, isSensitivePath,
  ASSET_TOKEN_TTL_MS, createAssetToken, signedAssetUrl,
  resolveLocalAssetUrl, rewriteHtmlAssets, rewriteCssAssetUrls,
  verifyAssetToken, minifyCss, protectJavaScript, injectFileProtection,
  _clearBansForTest() {
    bannedIPs.clear(); bannedDevices.clear(); visitorSessions.clear();
    devtoolsAttemptRecords.clear(); devtoolsAttemptIndex.clear();
    saveDevtoolsAttempts();
    deviceInfoCache.clear(); vpnNotifiedIps.clear();
    learnedDeviceProfiles.clear();
  },
  _getBannedDevicesForTest() {
    return [...bannedDevices.entries()].map(([key, e]) => ({
      key, until: e.until, permanent: e.permanent, reason: e.reason,
      ips: [...e.ips], fingerprint: e.fingerprint,
      variants: e.variants || [],
      contexts: e.contexts ? [...e.contexts.values()] : [],
      bannedAt: e.bannedAt || null
    }));
  },
  _getIpInfoCacheEntryForTest(ip) { return ipInfoCache.get(ip) || null; },
  _getLearnedProfilesForTest() {
    return [...learnedDeviceProfiles.values()].map(p => ({
      id: p.id, ips: [...p.ips], sessionIds: [...p.sessionIds],
      deviceIdHashes: [...p.deviceIdHashes], variants: p.variants,
      contexts: [...p.contexts.values()]
    }));
  },
  _setProxyRefreshTimesForTest({ last = null, next = null, refillAt = null, refillReason = null } = {}) {
    lastProxyRefreshAt = last;
    nextProxyRefreshAt = next;
    lastProxyRefillAt = refillAt;
    lastProxyRefillReason = refillReason;
    lastProxyNotifyAt = 0;
  },
  _getProxyRefreshTimesForTest() {
    return { lastProxyRefreshAt, nextProxyRefreshAt, lastProxyRefillAt, lastProxyRefillReason };
  }
};
