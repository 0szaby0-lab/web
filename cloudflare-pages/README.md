# Szaby weboldal – Cloudflare Pages proxy

A `szaby.pages.dev` a fő cím. Ez a mappa egy Cloudflare Pages
„advanced mode” proxy: a `_worker.js` minden kérést továbbít a
Render originre (`https://weboldalam-sz4by.onrender.com`), az útvonal
és a query megőrzésével. Például:

```text
https://szaby.pages.dev/szaby
  -> https://weboldalam-sz4by.onrender.com/szaby
```

A böngészőben végig a `szaby.pages.dev` cím marad, átirányításnál is.

A proxy emellett már a Render előtt blokkolja (403) az ismert
letöltő eszközöket és botokat: curl, wget, python-requests,
python-urllib, Go-http-client, libwww-perl, HTTrack, yt-dlp,
youtube-dl, aria2, IDM, JDownloader, Scrapy, OkHttp, Postman,
Insomnia, headless böngészők (Headless Chrome, PhantomJS, Selenium,
Puppeteer, Playwright), üres User-Agent, valamint a gyanús fejléc
kombinációk (böngészőnek látszó UA, de fájlkérésnél nincs
Sec-Fetch/referer, oldalnyitásnál nincs Sec-Fetch/Accept-Language).
A `/healthz` kivétel monitorozáshoz, a Discord/Google link-előnézet
továbbra is átmehet. Ugyanez a lista az origin szerveren is fut,
ott a blokkolás deduplikált Discord riasztást is küld. Korlát: a
User-Agent hamisítható, ez réteges védelem.
A valódi látogatói IP-t a proxy `X-Szaby-Client-IP` fejlécben adja át,
közös titokkal (`PROXY_SHARED_SECRET`) hitelesítve, így a VPN
észlelés, a Discord naplózás és a tiltás a látogató valódi IP-jére
működik, nem a Cloudflare/Render címre.

## Beállítás

### 1. Közös titok

Készíts egy hosszú, véletlen titkot (például jelszógenerátorral).
Ugyanazt az értéket kell beállítani mindkét helyen, csak a hoszting
felületeken — soha ne írd chatbe, kódba vagy GitHubra.

### 2. Render

A weboldal Render szolgáltatásán: **Environment** fül, új változó:

```text
PROXY_SHARED_SECRET=<a közös titok>
```

Mentés után a szolgáltatás újraindul. Az `ALLOWED_ORIGINS` alapból
tartalmazza a `szaby.pages.dev` címet is; ha kézzel állítottad be,
így nézzen ki:

```text
ALLOWED_ORIGINS=szaby.is-a.dev,szaby.pages.dev
```

### 3. Cloudflare Pages

1. Cloudflare dashboard → **Workers & Pages** → **Create** → **Pages**.
2. Projekt neve: `szaby` (így lesz a cím `szaby.pages.dev`, ha szabad).
3. Feltöltés: vagy közvetlenül ezt a mappát (`cloudflare-pages/`,
   benne a `_worker.js` fájllal) töltsd fel Direct Upload módban,
   vagy Git kapcsolatnál a projekt gyökérkönyvtára legyen
   `cloudflare-pages`, build parancs nélkül.
4. A projekt **Settings → Environment variables** részében add meg
   Production környezetben:

   ```text
   PROXY_SHARED_SECRET=<ugyanaz a közös titok, mint Renderen>
   ```

   Titokként (Secret) mentsd, ha a felület felajánlja.
5. Deploy után nyisd meg: `https://szaby.pages.dev/` és
   `https://szaby.pages.dev/szaby`.

## Ellenőrzés

- Az oldal a `szaby.pages.dev` címen töltődik be, és ott is marad.
- A Discord látogató naplóban a valódi IP-d és a
  `https://szaby.pages.dev/...` oldal szerepel.
- VPN-nel megnyitva a VPN napló a VPN IP-t mutatja, és tiltott
  oldalt kapsz.
- A Render cím közvetlen megnyitása továbbra is működik, de onnan
  az `X-Szaby-Client-IP` fejléc hamisítása nem lehetséges: kulcs
  nélkül vagy rossz kulccsal a szerver figyelmen kívül hagyja.

## Megjegyzés

Ha a `PROXY_SHARED_SECRET` hiányzik valamelyik oldalon, az oldal
betöltődik a pages.dev címen, de a szerver nem tudja a valódi
látogatói IP-t átvenni, ezért a naplózás/VPN észlelés pontatlan
lehet. Mindkét helyen ugyanaz a titok kell.
