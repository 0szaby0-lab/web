# Szaby weboldal szerver

Express alapú weboldal szerver Discord naplózással és IP védelemmel.

## Mit tud?

- **Látogató naplózás Discordra**: minden HTML oldalletöltésnél üzenet megy a
  Discord webhookra a látogató IP-jével, országával, városával, szolgáltatójával.
  Az IP/VPN/eszköz ellenőrzés, a Discord naplózás, a számláló és a
  heartbeat már az oldal megnyitásakor elindul, a „SZABÁLYOK ELFOGADÁSA &
  BELÉPÉS” gomb megnyomása előtt; a szabályzat ablak csak a belépést
  takarja, az észlelést nem késlelteti. A heartbeat script a fő oldalak
  `<head>` részének elején töltődik.
  A geo adatokat az ipwhois.app adja, proxyval lekérdezve, hogy a napi limit
  ne a szerver saját IP-jét terhelje.
- **Automatikus proxy lista**: a szerver alapból 24 óránként
  (`PROXY_REFRESH_HOURS`) friss, ellenőrzött ingyenes proxy listát tölt le,
  leteszteli a jelölteket, és csak a gyors, működő proxyk maradnak bent.
  Alacsony készletnél háttérben utánpótlás is indul. Minden proxy-állapot
  Discord üzenet (stabil proxy, csere, limit-váltás, direkt geo) tartalmazza,
  összesen hány működő gyors proxy van bent, mikor lesz a következő
  ütemezett frissítés (dátum, óra:perc és hány óra múlva), és jelzi, ha
  alacsony készlet miatt utánpótlás történt. A kézi `proxies.txt` lista is
  megmarad.
- **Geo szolgáltató lánc + limit miatti proxyváltás**: a geo lekérdezés
  mindig proxyn keresztül megy, szolgáltató lánccal: elsődleges az
  ipwhois.app, sikertelen válasz esetén (pl. `success:false` limit nélkül)
  ugyanazon a proxyn az ipwho.is, majd az ip-api.com következik. Ha egy
  proxy eléri valamelyik szolgáltató napi limitet (HTTP 429 vagy limitre
  utaló hibaüzenet), a szerver azt a proxyt 24 órára kihagyja, és ugyanazt a
  látogatói IP-t azonnal a következő proxyval kérdezi le újra — hálózati
  hiba esetén is így vált, legfeljebb 10 proxyt próbál ki egymás után.
  A készletbe csak olyan proxy kerülhet, amelyik legalább egy geo
  szolgáltatótól sikeres választ ad. Sikertelen geo válaszok okát
  (HTTP státusz + üzenet) a szerver logolja. Geo nélküli napló csak akkor
  megy ki, ha minden szolgáltató minden próbált proxyn elbukott.
  Direkt (proxy nélküli) lekérés csak akkor van, ha egyetlen proxy sem
  működik; ez az `ALLOW_DIRECT_GEO=false` beállítással teljesen kikapcsolható,
  ilyenkor a napló geo adat nélkül megy ki. A limit miatti váltást a Discord
  proxy-értesítés is jelzi (spam védelemmel, legfeljebb félóránként).
- **Teljes geo napló**: a zászló emoji országkódból képződik, a főváros,
  hívószám, szomszédos országok és valuta adatok beágyazott
  ország-/valutatáblából töltődnek ki (RO és HU teljes), az időzóna GMT
  és nyári idő eltolás az Intl API-val számolódik, a típus pedig az
  ip-api.com proxy/hosting/mobile mezőiből jön. Amely mezőre nincs adat,
  az nem szerepel a naplóban „Ismeretlen” felirattal; valuta árfolyam csak
  akkor jelenik meg, ha a szolgáltató megadta.
- **VPN/proxy ellenőrzés**: elsődlegesen ingyenes ip-api.com proxy mezőjével
  (45 kérés/perc, kulcs nélkül), proxycheck.io tartalékkal hiba/limit esetén;
  ismert VPN-es IP tiltott oldalt kap, a VPN napló jelzi, melyik
  szolgáltató észlelte. Ha a geo ip-api.com-tól jön, nincs dupla lekérdezés.
  Az eredmény IP-nként 24 órára gyorsítótárazódik. Ismeretlen IP-nél az
  oldal megvárja az ellenőrzést (`VPN_CHECK_TIMEOUT_MS`, alap 8 mp), így a
  VPN már az első látogatásnál tiltott oldalt kap; időtúllépésnél az oldal
  betölt, és az ellenőrzés háttérben kerül gyorsítótárba.
- **Heartbeat VPN észlelés**: a fő oldalak (`public/heartbeat.js`)
  5 másodpercenként lekérdezik a `GET /api/presence` végpontot, így az is
  észlelhető, ha a látogató az oldal betöltése közben kapcsolja be a VPN-t
  (IP váltás). Az oldal betöltésekor HttpOnly session cookie
  (`szaby_session`) rögzíti szerver oldalon az eredeti (nem VPN) IP-t;
  a session azonosító localStorage-ban is tárolódik, és a heartbeat
  tartaléknak elküldi, ha a cookie hiányzik vagy blokkolva van. VPN
  bekapcsolás után a heartbeat ugyanazzal a sessionnel érkezik, ezért
  a 48 órás tiltás az **eredeti IP-t** éri, a VPN IP csak sima VPN blokkot
  kap (`banned-vpn.html`). A Discord VPN napló és a tiltás napló
  egyértelműen jelzi: „Tiltott IP (eredeti): X” és „VPN IP: Y (csak
  blokkolva)”. Az időszakos tiltás oldala a tényleges hátralévő időt és
  az okot mutatja (nem statikus „24 órára” szöveget). Session/eredeti IP
  hiányában tartalékként a VPN IP kapja a 48 órás tiltást. A VPN napló
  egyszer megy ki Discordra, az ellenőrzés gyorsítótárazott, ezért nem
  spammeli a Discordot és nem égeti az észlelési limitet; IP váltás
  önmagában, VPN nélkül nem tilt, saját és fehérlistás IP sem tiltódik.
  Az eredeti IP tiltása az admin felületen látszik és feloldható.
- **Eszköz információ a naplókban**: a látogató, VPN és tiltás naplók
  eszköz adatokat is tartalmaznak. Szerver oldalon a User-Agent alapján:
  eszköz típusa (telefon/tablet/PC), operációs rendszer és verzió,
  böngésző és verzió. Kliens oldalon a heartbeat script küldi, amit a
  böngésző enged: modell (User-Agent Client Hints, pl. SM-S918B),
  platform és verzió, architektúra, GPU (WebGL renderer), RAM
  (`deviceMemory`), CPU magok, érintőképernyő, képernyő felbontás és
  pixelarány, színmélység, tájolás, hálózat (effectiveType/downlink/rtt),
  nyelvek, időzóna. Az adat IP alapján gyorsítótárazódik; csak ismert
  mezők szerepelnek a naplóban. Az első látogató naplóban a User-Agent
  adatok mindig benne vannak, a kliens adatok a heartbeat után
  gyorsítótárból kerülnek a következő naplókba.
- **Külön Discord szobák**: a VPN napló (`B_VPN_WEBHOOK`) és minden tiltási
  esemény (`C_BAN_WEBHOOK`: rossz kombináció, külső támadás, manipulált
  üzenet, admin tiltás/feloldás) külön szobába küldhető; üresen hagyva a
  korábbi webhookokra esik vissza, duplázás nélkül.
- **IP tiltás**: 24 órás és végleges tiltás admin felületről (`/admin`),
  jelszóval védve, próbálkozás-korlátozással. Az admin oldalon látszanak a
  tiltott IP-k és az utolsó látogatók is.
- **F12 / Ctrl kombináció védelem jelentése**: a böngészőoldali blokkolás
  eseményei Discordra mennek; sok próbálkozás után 24 órás tiltás jár,
  manipulált jelentésnél végleges.
- **DevTools észlelés és fokozatos tiltás**: a saját
  `public/devtools-guard.js` mobilon is fut, és a külön lapon/ablakban,
  de az oldalhoz csatolt DevTools-t is több független jellel keresi
  (konzolcsapdák, konzol- és worker-időzítés, workerben futó debugger-megállás (így a fő oldal nem fagy meg „Paused in debugger” állapotban),
  asztali gépen dokkolt méret). Az F12 és a Ctrl+Shift+I/J/C is ugyanazt
  a számlálót növeli. Külső CDN-től nem függ, egyetlen téves jel nem
  számít próbálkozásnak; csak megerősített jelzés kerül a szerveroldali
  számlálóba. **1-4 próbálkozásnál** a modern
  `/biztonsagi-figyelmeztetes.html` oldal magyarázza el, mi történt, és
  DevTools bezárása után vissza lehet lépni. Az **5. próbálkozás 24 órás
  IP+eszköz tiltást** ad. További próbálkozások a figyelmeztető oldalon
  vagy a tiltás lejárta után is számolnak; **összesen 10 után végleges
  IP+eszköz tiltás** jár. A számláló IP, session és eszköz alapján is
  összekötődik, admin felületen nullázható/feloldható. Korlát: kikapcsolt
  breakpointok és a konzol-mellékhatásokat elrejtő böngésző esetén nincs
  100%-os webes észlelés.
- **Saját látogatószámláló**: ha nincs külső számláló beállítva, a
  `/api/counter` belső számlálót ad (összes látogatás + mai egyedi látogató).
- **Állapot végpont**: `GET /healthz` JSON állapot uptimer szolgáltatásoknak.
- **Fájlvédelem**: statikus fájlok (kép, zene, videó, JS, CSS, betűtípus)
  csak az oldal saját kéréseire és rövid életű (alap: 10 perc),
  sessionhöz kötött aláírt tokennel töltődnek be. Token nélkül, lejárt
  tokennel vagy másik session tokenjével tiltott a letöltés; a kliens
  a tokeneket lejárat előtt automatikusan frissíti, dinamikusan
  betöltött fájlokhoz is kér. Emellett saját referer vagy
  `Sec-Fetch-Site: same-origin` kell, dokumentum-navigációként fájl nem
  nyitható meg. Közvetlen link, idegen oldal beágyazása (hotlink),
  referer nélküli szkriptelt letöltés és ismert letöltő programok
  (wget, curl, HTTrack, yt-dlp, aria2, IDM stb.) tiltva vannak.
  A letöltő/bot blokkolás két rétegben fut: a Cloudflare Pages proxy
  már a Render előtt 403-at ad az ismert letöltő eszközöknek,
  szkript könyvtáraknak (python-requests, Go-http-client, OkHttp,
  Postman stb.), headless böngészőknek (Headless Chrome, Puppeteer,
  Playwright, Selenium), üres User-Agentnek és a gyanús fejléc
  kombinációknak (böngészőnek látszó UA Sec-Fetch/referer nélkül);
  ugyanez a lista az origin szerveren is fut, így a közvetlen Render
  cím sem kerülőút. Az origin oldali blokkolás deduplikált Discord
  riasztást küld a riasztások szobába (IP + eszköz neve). A `/healthz`
  kivétel monitorozáshoz, a Discord/Google link-előnézet továbbra is
  átmehet. Korlát: a User-Agent hamisítható, ezért ez réteges
  védelem a többi réteggel együtt, nem önálló garancia.
  Könyvtár listázás nincs, érzékeny fájlok (`.env`, `package.json`,
  `server.js`, `proxies.txt`, source map stb.) webesen nem érhetők el.
  Gyors tömeges fájlletöltés IP-nként korlátozott
  (`ASSET_RATE_LIMIT_PER_MIN`, alap: 240/perc, utána
  `ASSET_RATE_BLOCK_MINUTES`, alap: 5 perc blokk) és Discord riasztást
  küld. A megjelenített képeken/videón finom, áttetsző SZABY vízjel
  van; jobbklikk, húzás és szövegkijelölés korlátozott. A kiszolgált
  JS kódolt, nehezen olvasható formában, a CSS minifikálva megy ki
  (a repo forrása olvasható marad). Őszinte korlát: amit a böngésző
  megjelenít, azt a látogató elvileg le tudja menteni (képernyőkép,
  gyorsítótár); a védelem a közvetlen, továbbküldött, idegen
  beágyazott és tömeges/szkriptelt letöltést zárja ki.
- **Cloudflare Pages fő cím**: a `szaby.pages.dev` cím a fő cím, a
  `cloudflare-pages/_worker.js` proxy minden kérést továbbít a Render
  originre, útvonallal és queryvel (pl. `szaby.pages.dev/szaby`), a
  böngészőben végig a pages.dev cím marad. A valódi látogatói IP-t a
  proxy közös titokkal (`PROXY_SHARED_SECRET`) hitelesítve adja át,
  így a VPN észlelés, a Discord naplózás és a tiltás a látogató
  valódi IP-jére működik. Kulcs nélkül vagy rossz kulccsal a szerver
  az átadott IP fejlécet figyelmen kívül hagyja, ezért a Render címre
  közvetlenül érkező kérés nem hamisíthat látogatói IP-t.
  Beállítás: `cloudflare-pages/README.md`.
- Gyors oldalkiszolgálás: a naplózás háttérben fut, az oldal nem vár az
  ellenőrzésekre. Tömörítés és böngésző-gyorsítótár a statikus fájlokhoz.

Oldalak: `/` (főoldal), `/freecheats/`, `/uptimer/`, `/admin`.

## Telepítés Renderre (ingyen, bankkártya nélkül)

1. Render dashboard → **New** → **Web Service** (vagy Blueprint a `render.yaml`
   alapján).
2. Válaszd ki ezt a GitHub tárolót. Build parancs: `npm install`,
   Start parancs: `node server.js`, csomag: **Free**.
3. Az **Environment** fülön add meg a környezeti változókat (lásd lentebb,
   minta: `.env.example`). A titkokat csak itt add meg, GitHubra soha.
4. Deploy. A szolgáltatás címe valami ilyesmi lesz:
   `https://weboldalam.onrender.com`

Fontos: az ingyenes Render szolgáltatás 15 perc tétlenség után elalszik,
az első látogató kb. egy percet vár az ébredésre. A fájlba mentett adatok
(végleges tiltások, számláló, DevTools próbálkozások) újraindításkor/újratelepítéskor elveszhetnek,
mert az ingyenes csomag fájlrendszere nem állandó.

## Fő cím: szaby.pages.dev (Cloudflare Pages proxy)

1. Készíts egy hosszú, véletlen közös titkot. Ugyanazt az értéket add
   meg Renderen az **Environment** fülön `PROXY_SHARED_SECRET` néven,
   és a Cloudflare Pages projekt környezeti változói között is
   (Production, titokként). A titkot csak a hoszting felületeken add
   meg, GitHubra és chatbe soha.
2. Cloudflare dashboard → **Workers & Pages** → **Create** → **Pages**,
   projekt neve: `szaby`. Töltsd fel a `cloudflare-pages/` mappát
   (benne a `_worker.js` fájllal), vagy Git kapcsolatnál a projekt
   gyökérkönyvtára legyen `cloudflare-pages`, build parancs nélkül.
3. Deploy után a fő cím: `https://szaby.pages.dev/` (útvonalakkal,
   pl. `https://szaby.pages.dev/szaby`). Részletek és ellenőrzési
   lépések: `cloudflare-pages/README.md`.

## Helyi futtatás

```bash
npm install
cp .env.example .env   # töltsd ki a saját értékeiddel
npm start
```

Node.js 18 vagy újabb kell.

## Környezeti változók

A fontos változók betű-előtagot kaptak (`A_`, `B_`, `C_` ...), hogy a Render
Environment oldalán ábécérendben is a kitöltési sorrendben jelenjenek meg.
A régi, előtag nélküli nevek visszafelé kompatibilisen továbbra is működnek.

| Változó | Mire való |
| --- | --- |
| `A_MAIN_WEBHOOK` | Discord webhook, látogató napló |
| `B_VPN_WEBHOOK` | VPN/proxy/TOR napló külön szobába (üresen a D_ALERT-re megy) |
| `C_BAN_WEBHOOK` | Tiltások és feloldások naplója külön szobába (üresen az E_REPORT-ra, különben a D_ALERT-re megy) |
| `D_ALERT_WEBHOOK` | Discord webhook, F12/rossz kombináció figyelmeztetések |
| `E_REPORT_WEBHOOK` | Discord webhook, támadások naplója |
| `F_PROXY_WEBHOOK` | Proxy állapot üzenetek (üresen a D_ALERT-re megy) |
| `G_ADMIN_PASSWORD` | Admin jelszó; ha nincs beállítva, az admin le van tiltva |
| `H_MY_IP` | Saját IP-k vesszővel: nincs napló, nincs tiltás |
| `I_PROXYCHECK_API_KEY` | Opcionális proxycheck.io tartalék kulcs a VPN észleléshez (elsődleges az ingyenes ip-api.com; tartalék kulcs nélkül 100, ingyenes kulccsal 1000 ellenőrzés/nap) |
| `COUNTER_API_URL` | Külső számláló címe; üresen saját számláló fut |
| `ALLOWED_VPN_IPS` | VPN-ről is beengedett IP-k vesszővel |
| `IP_CACHE_HOURS` | Geo/VPN gyorsítótár órában (alap: 24) |
| `LOG_EVERY_VISIT` | Napló minden látogatásnál (alap: true) |
| `GEO_LOG_TIMEOUT_MS` | A látogató napló legfeljebb ennyi ms-t vár a geo/VPN lekérdezésre (alap: 15000); lassú proxyknál geo adat nélkül megy ki időben |
| `VPN_CHECK_TIMEOUT_MS` | Ismeretlen IP-nél az oldal ennyi ms-t vár a geo/VPN ellenőrzésre (alap: 8000), hogy VPN már az első látogatásnál tiltva legyen; időtúllépésnél az oldal betölt, az ellenőrzés háttérben gyorsítótárba kerül. Ismert/saját/fehérlistás IP nem vár; `0` esetén nincs várakozás |
| `ASSET_RATE_LIMIT_PER_MIN` | Statikus fájlkérések korlátja IP-nként percenként (alap: 240); túllépéskor blokk és Discord riasztás |
| `ASSET_RATE_BLOCK_MINUTES` | Tömeges fájlletöltés blokkjának hossza percben (alap: 5) |
| `ASSET_TOKEN_TTL_MINUTES` | Aláírt, sessionhöz kötött fájllinkek élettartama percben (alap: 10) |
| `ASSET_TOKEN_SECRET` | Opcionális titok az aláírt fájllinkekhez; üresen induláskor véletlen titok készül |
| `PROXY_MAX_MS` | Csak ennél gyorsabb, letesztelt proxyk maradnak a készletben (alap: 2000 ms), sebesség szerint rendezve |
| `PROXY_TARGET_COUNT` | Legalább ennyi gyors proxy gyűlik össze utánpótlással (alap: 10) |
| `PROXY_LOW_WATERMARK` | Ez alá csökkenve háttérben proxy utánpótlás indul (alap: 3) |
| `PROXY_REFILL_WAIT_MS` | Üres készletnél a geo lekérdezés ennyit vár az utánpótlásra (alap: 12000) |
| `GEO_FAIL_CACHE_MS` | Sikertelen geo gyorsítótár ideje ms-ben (alap: 180000, sikeres geo 24 óra) |
| `PROXY_REFRESH_HOURS` | Ütemezett proxy generálás/frissítés órában (alap: 24) |
| `DISABLE_AUTO_PROXY` | `true` esetén csak a kézi `proxies.txt` használata |
| `ALLOW_DIRECT_GEO` | Alapból `true`: ha egy proxy sem működik, végső esetben direkt geo lekérés. `false` esetén soha nem kérdez proxy nélkül, inkább geo adat nélkül naplóz |
| `PROXY_LIST_URLS` | Saját proxy lista URL-ek vesszővel |
| `PROXY_SHARED_SECRET` | Cloudflare Pages proxy közös titka: csak ezzel a kulccsal fogadja el a szerver a proxy által átadott valódi látogatói IP-t. Ugyanaz az érték kell Renderen és a Pages környezeti változói között, csak a hoszting felületeken |
| `ALLOWED_ORIGINS` | Jelentő API elfogadott domainei (alap: szaby.is-a.dev,szaby.pages.dev) |
| `TRUST_CLOUDFLARE` | Csak Cloudflare mögött legyen `true` |
| `TRUST_PROXY_HOPS` | Megbízható proxy ugrások (Renderen alap: 1) |
| `DATA_DIR` | Adatfájlok mappája (alap: projekt mappa) |
| `PORT` | Port (hosztingnál automatikus) |

## Proxy lista kézzel

A `proxies.txt` fájlba soronként írhatsz saját proxykat, például:

```
1.2.3.4:8080
socks5://5.6.7.8:1080
```

Ezek az automatikus listával egyesítve használódnak.

## Eszköz szintű tiltás

A tiltás az eszközre is vonatkozik, hogy ugyanarról az eszközről másik
internettel/IP-ről se lehessen belépni, amíg a tiltás tart:

1. **Tartós eszköz azonosító** cookie-ban és localStorage-ban (a
   szerver már HTML betöltéskor eszköz cookie-t ad, a heartbeat kliens
   localStorage azonosítója pedig elsődleges, ha eltér a cookie-tól; a
   szerver csak a hash-ét tárolja). A session szerver oldalon tárolja az
   eszköz azonosítót/ujjlenyomatot és a tiltási állapotot is. IP
   tiltáskor (48 órás közben-VPN tiltás és egyéb IP tiltások) az eszköz
   azonosító is tiltás alá kerül ugyanarra az időtartamra, végleges
   tiltásnál véglegesen. Ha az eszköz adat csak a tiltás után érkezik
   meg ugyanazzal a sessionnel, utólag hozzákötődik a tiltáshoz.
   Tiltott session eredeti IP-jét internetváltás/frissítés nem írja
   felül, ezért másik IP-ről is blokkolva marad.
2. **Eszköz ujjlenyomat**: a kliens minden elérhető jelből
   komponensenként hash-t küld (canvas, WebGL renderer/vendor,
   paraméterek és shader precízió, audio, betűtípusok, speech
   synthesis hangok listája, math függvények eredményei, Intl
   formázási sajátosságok és dátumformátum, kijelző képességek
   (színskála, HDR, csökkentett mozgás), beviteli eszköz (érintés,
   pointer típus, hover), billentyűzet elrendezés, képernyő
   tájolás-függetlenül, érintőpontok, RAM, CPU magok, GPU, időzóna,
   nyelvek, platform, böngésző motor verziószám nélkül, média
   eszközök darabszáma, tároló becslés, akkumulátor, hálózat,
   színmélység, pixelarány, doNotTrack). A szerver ehhez saját jelet
   tesz a fejlécekből (Client Hints márkák verzió nélkül,
   mobil/platform jel, Accept-Language, verzió nélküli User-Agent).
   Inkognitóban eltérő jelek (modell, platform-verzió, pluginok,
   sötét mód, tárolók elérhetősége) szándékosan nincsenek benne.
   Hiányzó jel nem kerül a hash-ek közé, így nem számít egyezésnek
   és nem is eltérésnek. Nyers ujjlenyomat adat nem kerül sem
   tárolásra, sem Discord naplóba. A gyűjtés az oldal betöltésekor
   azonnal, párhuzamosan, jelenkénti időkorláttal fut, hogy
   inkognitóban is pár másodpercen belül blokkoljon. Azonosító
   hiányában (adattörlés/inkognitó) csak erős egyezés blokkol, a
   döntés a rendelkezésre álló jelekhez igazodik: legalább 62%-os
   egyezési arány, legalább 2 magas entrópiájú jel, legalább 5
   komponens és 9 pont (vagy 4 komponens, 10 pont, 80% arány, 3
   magas entrópiájú jel), és horgony jel egyezése (canvas vagy
   audio, hiányukban WebGL + betűtípusok együtt). Ha a canvas és az
   audio is összehasonlítható és mindkettő eltér, az általános
   ujjlenyomat nem blokkol, így azonos modellű másik eszköz nem
   blokkolódik tévesen. A változékony jelek (akku, hálózat, tároló,
   média eszközök száma) az általános pontozásban súly nélküliek,
   nem rontják az egyezést.
3. **Böngészők közötti hardver profil**: külön pontozás a
   böngészőtől lehetőleg független jelekből — fizikai képernyő
   felbontás/pixelarány, normalizált GPU renderer és gyártó, WebGL
   hardver korlátok, rendszer betűtípusok, időzóna/nyelv, CPU
   magok, RAM, érintőpontok, platform/modell, színskála/HDR,
   pointer/hover és média eszközök száma. Másik böngészőben a
   canvas, audio, hanglista, pluginok és UA/motor eltérhet, de ez
   nem vétózza a hardver profilt. A hardver profil önmagában csak
   szigorú kombinációval blokkol: fizikai képernyő + GPU +
   betűtípusok + időzóna/nyelv kötelezően egyezik, CPU vagy RAM is
   megerősíti, legalább 7 hardver komponens és 13 pont egyezik, az
   arány legalább 82%, és legfeljebb egy nem kötelező hardver jel
   tér el. Ha a GPU vagy a betűtípusok összehasonlítható és eltér,
   a hardver profil nem blokkol, így azonos modellű másik eszköz
   eltérő GPU/font jellel nem blokkolódik tévesen.
4. **Tanuló eszközprofil + valószínűségi pontozás** másik
   böngészőre: minden látogatáskor session/IP/eszközazonosító
   alapján gyűjtjük és egyesítjük az eszköz profilváltozatait több
   böngészőből is (IP alapján csak kompatibilis jelekkel, hogy
   ugyanazon IP mögötti másik eszköz ne olvadjon bele). Tiltáskor az
   összes ismert profilváltozat és környezeti jel (ország/város/
   régió/ISP) tiltás alá kerül. Másik böngészőben — ahol a GPU
   maszkolva vagy más formában jöhet, a fontlista eltérhet, RAM/
   modell hiányozhat, canvas/audio eltér — valószínűségi pontozás
   dönt 100 pontból: fizikai képernyő+pixelarány (18), érintőpontok
   (5), időzóna (7), nyelv (5), platform (6), színskála/HDR (5),
   CPU magok (8), RAM (6), GPU (12), GPU gyártó (4), GPU korlátok
   (6), betűtípusok (8), modell (8), plusz környezeti pontok
   (ország 4, régió 3, város 10, ISP/hálózat 8, IP-alhálózat 3–8,
   tiltás óta eltelt idő 1–5, összesen legfeljebb 30). Blokkoláshoz
   legalább 68 összpont, 42 eszközpont, képernyő+időzóna+nyelv
   egyezés, legalább két további stabil jel, és környezeti kapu
   kell: legalább 14 környezeti pont, közte város, ISP vagy /24
   alhálózat egyezés. GPU/font eltérés vagy hiány nem vétó, de
   környezeti megerősítés nélkül nem blokkolunk: azonos modellű
   másik eszköz másik városból/ISP-től beengedést kap. Közeli
   egyezésnél (legalább 50 összpont vagy 42 eszközpont) a
   riasztások szobába pontszám, egyező/eltérő jelek és a döntés
   (blokkolva/beengedve) megy, eszköz+IP+döntésenként egyszer.
5. Másik IP-ről érkező tiltott eszköz/session tiltott oldalt kap
   hátralévő idővel és okkal, a tiltás naplóba pedig „Tiltott eszköz
   próbált belépni másik IP-ről” üzenet megy, eszköz+IP páronként
   egyszer. A `heartbeat.js` verzióparaméterrel és `no-cache`
   fejléccel megy ki, hogy régi, eszközadatot még nem küldő verzió ne
   ragadjon a böngésző gyorsítótárában.
6. Az admin felületen látszanak a tiltott eszközök és feloldhatók;
   az IP feloldása az eszköz- és sessiontiltást is oldja, és fordítva.
7. Saját/fehérlistás IP eszköze nem kerül eszköz tiltás alá, és
   saját/fehérlistás IP-ről nem blokkol az eszköz tiltás.

Korlát őszintén: 100%-os eszközazonosítás weben nincs, másik
böngésző a legnehezebb eset. Az okos profil GPU/font eltérés
mellett is blokkol, de környezeti megerősítést kér: ha az eszköz
másik városból és másik ISP-ről, másik böngészőből jön vissza,
és tárolt azonosító sincs, beengedheti (közeli egyezés riasztással),
mert ugyanez a jelszett azonos modellű másik eszköztől is jöhetne.
Azonos modellű eszközök jelei erősen hasonlíthatnak; ugyanabból a
városból/ISP-től érkező azonos modell tévesen is blokkolódhat, ha
minden stabil jele egyezik — a riasztás pontszáma ilyenkor segít
admin feloldással korrigálni. Geo adat hiányában a környezeti
pontok egy része nem szerezhető meg. Az eszköz tiltások és tanuló
profilok memóriában vannak, szerver újrainduláskor törlődnek (mint
az időszakos IP tiltások), élesítés után a tesztet újra kell
futtatni.
