// Szaby weboldal – Cloudflare Pages proxy
//
// A szaby.pages.dev a fő cím: minden kérést továbbítunk a Render
// originre, az útvonal és a query string megőrzésével (pl.
// szaby.pages.dev/szaby -> weboldalam-sz4by.onrender.com/szaby),
// így a böngészőben végig a pages.dev cím marad.
//
// A valódi látogatói IP-t (CF-Connecting-IP) külön fejlécben adjuk át,
// közös titokkal hitelesítve. A titok a Pages környezeti változóiban
// van (PROXY_SHARED_SECRET), ugyanaz az érték kell Renderen is.
// A titok soha nem kerül a kódba vagy GitHubra.

const ORIGIN = 'https://weboldalam-sz4by.onrender.com';
const ORIGIN_HOST = 'weboldalam-sz4by.onrender.com';

// ==========================================
// LETÖLTŐ / BOT BLOKKOLÁS (már a proxy előtt)
// Ismert letöltő eszközök, szkript könyvtárak és headless
// böngészők 403-at kapnak, el sem jutnak a Render originig.
// Őszinte korlát: a User-Agent hamisítható, ezért ez csak az
// egyik réteg a fájlvédelem, az aláírt linkek, a VPN/tiltás és
// a sebességkorlát mellett. A /healthz kivétel, hogy a külső
// monitorozás (curl-lel is) működjön. A Discord/Google stb.
// link-előnézet eddig is engedélyezett volt, azt nem blokkoljuk.
// Ugyanez a lista fut az origin oldalon is (server.js), hogy a
// közvetlen Render cím se legyen kerülőút.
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
  [/sqlmap|nmap|nikto|whatweb/i, 'sebezhetőség-szkenner'],
  [/webcopier|site ?ripper|teleport pro|offline explorer|webzip|saveweb2zip/i,
    'oldalletöltő program'],
  [/free download manager|downloadmanager|downloader|grabber|\baxel\b/i,
    'letöltéskezelő'],
  [/ahrefs|semrush|mj12bot|dotbot|netcraft/i, 'SEO/scraper bot']
];
// Link-előnézet botok: eddig is átmehettek (HTML előnézethez).
const PREVIEW_BOTS =
  /discordbot|googlebot|bingbot|facebookexternalhit|twitterbot|telegrambot|whatsapp|slackbot|linkedinbot|applebot/i;
const ASSET_PATH =
  /\.(js|mjs|css|png|jpe?g|gif|webp|svg|bmp|avif|mp3|wav|ogg|m4a|flac|mp4|webm|mov|m4v|woff2?|ttf|otf|eot|json|xml|txt|pdf|wasm)$/i;

// Visszaadja a blokkolás okát (eszköz neve), vagy null-t, ha átmehet.
function blockedToolReason(request, url) {
  if (url.pathname === '/healthz') return null;
  // HilltopAds oldaligazolás: az ellenőrző botnak el kell érnie.
  if (url.pathname === '/cb6a2e1e71ed5bcad5d2.txt') return null;
  const ua = request.headers.get('user-agent') || '';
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
    .some(name => request.headers.get(name));
  if (hasSecFetch) return null;
  const hasRefererOrigin = !!(request.headers.get('referer') ||
    request.headers.get('origin'));
  if (ASSET_PATH.test(url.pathname)) {
    if (!hasRefererOrigin) {
      return 'gyanús fejléc (böngésző UA, de nincs Sec-Fetch/referer)';
    }
    return null;
  }
  if (!url.pathname.startsWith('/api/')) {
    const accept = (request.headers.get('accept') || '').trim();
    const acceptLanguage = request.headers.get('accept-language');
    if ((!accept || accept === '*/*') && !acceptLanguage) {
      return 'gyanús fejléc (böngésző UA, de nincs Sec-Fetch/Accept-Language)';
    }
  }
  return null;
}

// HilltopAds oldaligazolás: a txt fájlt és a meta taget az
// ellenőrző botnak is el kell érnie, pedig a bot-szűrő egyébként
// 403-at adna neki. A txt-t közvetlenül innen szolgáljuk ki, a
// főoldalon pedig nem-böngésző/bot UA csak egy minimál oldalt kap
// a meta taggel — a valódi oldal tartalma nem jut ki, a valódi
// böngészők és a link-előnézet botok változatlanul az originre
// mennek. Így a védelem nem gyengül, csak az igazolás látszik.
const HILLTOPADS_CODE =
  'cb6a2e1e71ed5bcad5d2e416c7a638f547fc0901';
const HILLTOPADS_TXT_PATH = '/cb6a2e1e71ed5bcad5d2.txt';

function hilltopAdsTxtResponse() {
  return new Response(HILLTOPADS_CODE, {
    status: 200,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store'
    }
  });
}

function hilltopAdsMetaStubResponse() {
  return new Response(
    '<!DOCTYPE html><html><head><meta charset="utf-8">' +
    `<meta name="${HILLTOPADS_CODE}" content="${HILLTOPADS_CODE}" />` +
    '<title>SZABY</title></head><body>SZABY</body></html>',
    {
      status: 200,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store'
      }
    });
}

function isBrowserLikeUa(ua) {
  return /mozilla\//i.test(ua) &&
    /(chrome\/|safari\/|firefox\/|edg\/|samsungbrowser|opr\/)/i.test(ua);
}

function clientIpFrom(request) {
  const cfIp = request.headers.get('cf-connecting-ip');
  if (cfIp) return cfIp.trim();
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) return forwarded.split(',')[0].trim();
  return '';
}

// Átirányítás céljának átírása a fő (pages.dev) címre, hogy a
// böngésző ne ugorjon át a Render címre. Relatív Location változatlan.
function rewriteLocation(location, publicUrl) {
  if (!location) return location;
  try {
    const target = new URL(location, ORIGIN);
    if (target.host.toLowerCase() !== ORIGIN_HOST) return location;
    target.protocol = publicUrl.protocol;
    target.host = publicUrl.host;
    return target.toString();
  } catch {
    return location;
  }
}

// Süti Domain attribútumának eltávolítása: a süti így ahhoz a címhez
// kötődik, amelyen a böngésző elérte az oldalt (szaby.pages.dev),
// nem a Render originhez.
function rewriteSetCookie(cookie) {
  return cookie.replace(/;\s*domain=[^;]*/gi, '');
}

export default {
  async fetch(request, env) {
    const publicUrl = new URL(request.url);
    const requestMethod = request.method.toUpperCase();

    // HilltopAds igazoló txt: közvetlenül innen, bot UA-val is.
    if (publicUrl.pathname === HILLTOPADS_TXT_PATH &&
        (requestMethod === 'GET' || requestMethod === 'HEAD')) {
      return hilltopAdsTxtResponse();
    }

    // Letöltő/bot blokkolás már itt, a proxy előtt: az ilyen kérés
    // el sem jut a Render originig. (/healthz kivétel monitorozáshoz.)
    const blockedReason = blockedToolReason(request, publicUrl);

    // HilltopAds meta igazolás: a főoldalon bot/nem-böngésző UA
    // csak a meta taget tartalmazó minimál oldalt kapja (a
    // link-előnézet botok kivételek, azok az originre mennek).
    if (publicUrl.pathname === '/' &&
        (requestMethod === 'GET' || requestMethod === 'HEAD')) {
      const ua = request.headers.get('user-agent') || '';
      if (!PREVIEW_BOTS.test(ua) &&
          (blockedReason || !isBrowserLikeUa(ua))) {
        return hilltopAdsMetaStubResponse();
      }
    }
    if (blockedReason) {
      return new Response('403 Forbidden', {
        status: 403,
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
          'x-robots-tag': 'noindex'
        }
      });
    }

    const originUrl = new URL(
      publicUrl.pathname + publicUrl.search, ORIGIN);

    const headers = new Headers(request.headers);
    // Beérkező, hamisítható saját fejléceket mindig felülírunk.
    headers.delete('host');
    headers.delete('x-szaby-client-ip');
    headers.delete('x-szaby-proxy-key');
    headers.delete('x-szaby-forwarded-host');
    headers.delete('x-szaby-forwarded-proto');

    const clientIp = clientIpFrom(request);
    if (clientIp) {
      headers.set('x-szaby-client-ip', clientIp);
      headers.set('x-forwarded-for', clientIp);
    }
    if (env && env.PROXY_SHARED_SECRET) {
      headers.set('x-szaby-proxy-key', env.PROXY_SHARED_SECRET);
    }
    // A böngészőben látható fő cím átadása a naplókhoz és az
    // eredet-ellenőrzéshez (a szerver csak érvényes kulccsal hiszi el).
    headers.set('x-szaby-forwarded-host', publicUrl.host);
    headers.set('x-szaby-forwarded-proto', publicUrl.protocol.replace(':', ''));
    headers.set('x-forwarded-host', publicUrl.host);
    headers.set('x-forwarded-proto', publicUrl.protocol.replace(':', ''));

    const method = request.method.toUpperCase();
    // A törzset pufferelve adjuk tovább: így a metódus, a fejléc és a
    // tartalom minden környezetben megbízhatóan megmarad.
    const body = method === 'GET' || method === 'HEAD'
      ? undefined
      : await request.arrayBuffer();
    const originRequest = new Request(originUrl.toString(), {
      method,
      headers,
      body: body && body.byteLength ? body : undefined,
      redirect: 'manual'
    });

    let originResponse;
    try {
      originResponse = await fetch(originRequest);
    } catch {
      return new Response(
        'A szerver átmenetileg nem elérhető. Próbáld újra később.',
        {
          status: 502,
          headers: { 'content-type': 'text/plain; charset=utf-8' }
        });
    }

    const responseHeaders = new Headers(originResponse.headers);
    // A fetch által kibontott válaszhoz a régi hossz/kódolás fejléc
    // nem feltétlenül illik; a Cloudflare újraszámolja őket.
    responseHeaders.delete('content-length');
    responseHeaders.delete('content-encoding');

    const location = responseHeaders.get('location');
    if (location) {
      responseHeaders.set('location', rewriteLocation(location, publicUrl));
    }

    const setCookies = typeof originResponse.headers.getSetCookie === 'function'
      ? originResponse.headers.getSetCookie()
      : (originResponse.headers.get('set-cookie')
        ? [originResponse.headers.get('set-cookie')]
        : []);
    if (setCookies.length) {
      responseHeaders.delete('set-cookie');
      for (const cookie of setCookies) {
        responseHeaders.append('set-cookie', rewriteSetCookie(cookie));
      }
    }

    const nullBodyStatus = [101, 204, 205, 304].includes(originResponse.status);
    return new Response(nullBodyStatus ? null : originResponse.body, {
      status: originResponse.status,
      statusText: originResponse.statusText,
      headers: responseHeaders
    });
  }
};
