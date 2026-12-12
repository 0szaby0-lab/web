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
