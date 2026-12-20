// Heartbeat: ha a látogató az oldal betöltése közben kapcsolja be a
// VPN-t, a szerver 5 másodpercenként ellenőrzi az aktuális IP-t.
// VPN/proxy/Tor észlelésekor átirányít a tiltott oldalra.
// Emellett eszköz információt is küld a naplókhoz (modell, GPU, RAM,
// képernyő, nyelv, időzóna, hálózat stb.), amit a böngésző enged.
// Eszköz szintű tiltáshoz tartós eszköz azonosítót (cookie +
// localStorage) és ujjlenyomat hash-eket is küld: minden elérhető
// jelből (canvas, WebGL + precízió, audio, betűtípusok, hangok,
// math, Intl formázás, kijelző/input képességek, billentyűzet
// elrendezés, képernyő, hardver, nyelv/időzóna, böngésző motor,
// pluginok, média eszközök száma, tároló, akku, hálózat stb.)
// komponensenként hash készül kliens oldalon, nyers ujjlenyomat adat
// nem hagyja el a böngészőt. Külön hardver profil is készül a
// böngészőtől lehetőleg független jelekből (fizikai képernyő,
// normalizált GPU, rendszer betűtípusok, időzóna/nyelv, CPU/RAM,
// platform/modell, kijelző, érintés, média eszközök), hogy másik
// böngészőben is felismerhető legyen a tiltott eszköz. A szerver
// tanuló eszközprofilt és valószínűségi pontozást is használ:
// stabil jelek (képernyő, érintőpontok, időzóna, nyelv, platform,
// színskála/HDR, magok) és környezeti jelek (város/ISP/alhálózat)
// együtt döntenek, ha GPU/font másik böngészőben eltér vagy hiányzik.
(function () {
  window.__szabyHeartbeat = true;
  var checking = false;
  var stopped = false;
  // Session azonosító localStorage-ban is, tartaléknak: ha a cookie
  // hiányzik/blokkolva van, ezzel is összeköthető az eredeti IP a
  // VPN bekapcsolása után érkező heartbeat kéréssel.
  var SESSION_KEY = 'szaby_session_id';
  var sessionId = null;
  try { sessionId = window.localStorage.getItem(SESSION_KEY); } catch (e) {}
  if (!sessionId || !/^[A-Za-z0-9_-]{32,128}$/.test(sessionId)) {
    sessionId = '';
    try {
      var buf = new Uint8Array(32);
      window.crypto.getRandomValues(buf);
      for (var i = 0; i < buf.length; i++) {
        sessionId += ('0' + buf[i].toString(16)).slice(-2);
      }
    } catch (e) {
      sessionId = (Date.now().toString(36) +
        Math.random().toString(36).slice(2) +
        Math.random().toString(36).slice(2)).slice(0, 64);
      while (sessionId.length < 32) sessionId += '0';
    }
    try { window.localStorage.setItem(SESSION_KEY, sessionId); } catch (e) {}
  }
  // Tartós eszköz azonosító localStorage-ban; a szerver cookie-ban is
  // eltárolja, így adattörlés után is felismerhető maradhat az eszköz.
  var DEVICE_KEY = 'szaby_device_id';
  var deviceId = null;
  try { deviceId = window.localStorage.getItem(DEVICE_KEY); } catch (e) {}
  if (!deviceId || !/^[A-Za-z0-9_-]{32,128}$/.test(deviceId)) {
    deviceId = '';
    try {
      var dbuf = new Uint8Array(32);
      window.crypto.getRandomValues(dbuf);
      for (var di = 0; di < dbuf.length; di++) {
        deviceId += ('0' + dbuf[di].toString(16)).slice(-2);
      }
    } catch (e) {
      deviceId = (Date.now().toString(36) +
        Math.random().toString(36).slice(2) +
        Math.random().toString(36).slice(2)).slice(0, 64);
      while (deviceId.length < 32) deviceId += '0';
    }
    try { window.localStorage.setItem(DEVICE_KEY, deviceId); } catch (e) {}
  }
  // Eszköz azonosító tükrözése IndexedDB-be és Cache Storage-ba is:
  // ha a localStorage/cookie törlődik, innen visszaáll, és fordítva.
  function mirrorDeviceId(id) {
    try {
      var req = window.indexedDB.open('szaby-store', 1);
      req.onupgradeneeded = function () {
        req.result.createObjectStore('kv');
      };
      req.onsuccess = function () {
        try {
          var tx = req.result.transaction('kv', 'readwrite');
          tx.objectStore('kv').put(id, DEVICE_KEY);
        } catch (e) {}
      };
    } catch (e) {}
    try {
      if (window.caches) {
        window.caches.open('szaby-cache').then(function (cache) {
          cache.put('/__szaby_device', new Response(id));
        }).catch(function () {});
      }
    } catch (e) {}
  }
  (function restoreDeviceId() {
    var local = null;
    try { local = window.localStorage.getItem(DEVICE_KEY); } catch (e) {}
    function adopt(id) {
      if (id && /^[A-Za-z0-9_-]{32,128}$/.test(id) && id !== deviceId) {
        deviceId = id;
        try { window.localStorage.setItem(DEVICE_KEY, id); } catch (e) {}
      }
      mirrorDeviceId(deviceId);
    }
    try {
      var req = window.indexedDB.open('szaby-store', 1);
      req.onupgradeneeded = function () {
        req.result.createObjectStore('kv');
      };
      req.onsuccess = function () {
        try {
          var get = req.result.transaction('kv', 'readonly')
            .objectStore('kv').get(DEVICE_KEY);
          get.onsuccess = function () {
            if (get.result) adopt(get.result);
            else if (window.caches) {
              window.caches.match('/__szaby_device').then(function (res) {
                if (res) return res.text().then(adopt);
                adopt(null);
              }).catch(function () { adopt(null); });
            } else adopt(null);
          };
          get.onerror = function () { adopt(null); };
        } catch (e) { adopt(null); }
      };
      req.onerror = function () { adopt(null); };
    } catch (e) { mirrorDeviceId(deviceId); }
  })();
  var deviceInfo = null;
  var deviceInfoPromise = null;
  var fingerprint = null;
  var fingerprintPromise = null;

  // Hash kliens oldalon (SHA-256, tartalék egyszerű hash), hogy nyers
  // ujjlenyomat adat ne kerüljön a szerverre/Discord naplóba.
  function hashText(text) {
    var str = String(text);
    try {
      if (window.crypto && window.crypto.subtle && window.TextEncoder) {
        return window.crypto.subtle.digest(
          'SHA-256', new TextEncoder().encode(str)
        ).then(function (buf) {
          var bytes = new Uint8Array(buf);
          var hex = '';
          for (var i = 0; i < bytes.length; i++) {
            hex += ('0' + bytes[i].toString(16)).slice(-2);
          }
          return hex;
        }).catch(function () { return simpleHash(str); });
      }
    } catch (e) { /* tartalék hash alább */ }
    return Promise.resolve(simpleHash(str));
  }
  function simpleHash(str) {
    var h1 = 0xdeadbeef;
    var h2 = 0x41c6ce57;
    for (var i = 0; i < str.length; i++) {
      var ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^
      Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^
      Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    var out = (h2 >>> 0).toString(16).padStart(8, '0') +
      (h1 >>> 0).toString(16).padStart(8, '0');
    return (out + out + out + out).slice(0, 64);
  }
  function safe(fn, fallback) {
    try {
      var v = fn();
      return v === undefined || v === null ? fallback : v;
    } catch (e) { return fallback; }
  }
  function canvasSignal() {
    return safe(function () {
      var canvas = document.createElement('canvas');
      canvas.width = 280;
      canvas.height = 60;
      var ctx = canvas.getContext('2d');
      if (!ctx) return '';
      ctx.textBaseline = 'top';
      ctx.font = '16px Arial';
      ctx.fillStyle = '#f60';
      ctx.fillRect(120, 1, 62, 20);
      ctx.fillStyle = '#069';
      ctx.fillText('Szaby \u{1F600} fingerprint', 2, 15);
      ctx.fillStyle = 'rgba(102,204,0,0.7)';
      ctx.fillText('Szaby \u{1F600} fingerprint', 4, 17);
      var grad = ctx.createLinearGradient(0, 0, 280, 60);
      grad.addColorStop(0, 'red');
      grad.addColorStop(0.5, 'green');
      grad.addColorStop(1, 'blue');
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(240, 30, 20, 0, Math.PI * 2);
      ctx.fill();
      return canvas.toDataURL();
    }, '');
  }
  function webglSignal() {
    return safe(function () {
      var canvas = document.createElement('canvas');
      var gl = canvas.getContext('webgl') ||
        canvas.getContext('experimental-webgl');
      if (!gl) return '';
      var parts = [];
      var ext = gl.getExtension('WEBGL_debug_renderer_info');
      if (ext) {
        parts.push(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
        parts.push(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL));
      }
      var params = [
        'MAX_TEXTURE_SIZE', 'MAX_CUBE_MAP_TEXTURE_SIZE',
        'MAX_RENDERBUFFER_SIZE', 'MAX_VIEWPORT_DIMS',
        'MAX_VERTEX_ATTRIBS', 'MAX_VERTEX_UNIFORM_VECTORS',
        'MAX_FRAGMENT_UNIFORM_VECTORS', 'MAX_VARYING_VECTORS',
        'ALIASED_LINE_WIDTH_RANGE', 'ALIASED_POINT_SIZE_RANGE',
        'RED_BITS', 'GREEN_BITS', 'BLUE_BITS', 'ALPHA_BITS',
        'DEPTH_BITS', 'STENCIL_BITS', 'SAMPLES'
      ];
      params.forEach(function (name) {
        var v = safe(function () { return gl.getParameter(gl[name]); }, '');
        parts.push(name + '=' + (v && v.length ? Array.from(v).join(',') : v));
      });
      var extensions = safe(function () {
        return (gl.getSupportedExtensions() || []).sort().join(',');
      }, '');
      parts.push('ext=' + extensions);
      ['VERTEX_SHADER', 'FRAGMENT_SHADER'].forEach(function (shader) {
        ['LOW_FLOAT', 'MEDIUM_FLOAT', 'HIGH_FLOAT', 'LOW_INT', 'HIGH_INT']
          .forEach(function (precision) {
            var fmt = safe(function () {
              var f = gl.getShaderPrecisionFormat(gl[shader], gl[precision]);
              return f ? [f.rangeMin, f.rangeMax, f.precision].join(',') : '';
            }, '');
            parts.push(shader + ':' + precision + '=' + fmt);
          });
      });
      var lose = gl.getExtension('WEBGL_lose_context');
      if (lose) lose.loseContext();
      return parts.join('|');
    }, '');
  }
  function audioSignal() {
    return new Promise(function (resolve) {
      try {
        var Ctx = window.OfflineAudioContext ||
          window.webkitOfflineAudioContext;
        if (!Ctx) { resolve(''); return; }
        var ctx = new Ctx(1, 44100, 44100);
        var osc = ctx.createOscillator();
        osc.type = 'triangle';
        osc.frequency.value = 10000;
        var comp = ctx.createDynamicsCompressor();
        comp.threshold.value = -50;
        comp.knee.value = 40;
        comp.ratio.value = 12;
        comp.attack.value = 0;
        comp.release.value = 0.25;
        osc.connect(comp);
        comp.connect(ctx.destination);
        osc.start(0);
        var done = false;
        var timer = setTimeout(function () {
          if (!done) { done = true; resolve(''); }
        }, 1200);
        ctx.startRendering().then(function (buffer) {
          if (done) return;
          done = true;
          clearTimeout(timer);
          var data = buffer.getChannelData(0);
          var sum = 0;
          for (var i = 4500; i < 5000 && i < data.length; i++) {
            sum += Math.abs(data[i]);
          }
          resolve(String(sum));
        }).catch(function () {
          if (!done) { done = true; clearTimeout(timer); resolve(''); }
        });
      } catch (e) { resolve(''); }
    });
  }
  function fontsSignal() {
    return safe(function () {
      var fonts = [
        'Arial', 'Arial Black', 'Calibri', 'Cambria', 'Comic Sans MS',
        'Consolas', 'Courier New', 'Georgia', 'Helvetica', 'Impact',
        'Lucida Console', 'Microsoft Sans Serif', 'Palatino Linotype',
        'Segoe UI', 'Tahoma', 'Times New Roman', 'Trebuchet MS',
        'Verdana', 'Roboto', 'Noto Sans', 'DejaVu Sans', 'Liberation Sans',
        'Ubuntu', 'Cantarell', 'Fira Sans', 'Open Sans'
      ];
      var canvas = document.createElement('canvas');
      var ctx = canvas.getContext('2d');
      if (!ctx) return '';
      var text = 'mmmmmmmmmmlliWWWW@#0123';
      var baselines = {};
      ['monospace', 'sans-serif', 'serif'].forEach(function (base) {
        ctx.font = '72px ' + base;
        baselines[base] = ctx.measureText(text).width;
      });
      var detected = [];
      fonts.forEach(function (font) {
        var found = false;
        ['monospace', 'sans-serif', 'serif'].forEach(function (base) {
          ctx.font = '72px "' + font + '",' + base;
          if (ctx.measureText(text).width !== baselines[base]) found = true;
        });
        if (found) detected.push(font);
      });
      return detected.join(',');
    }, '');
  }
  // GPU név normalizálása böngészők között: az ANGLE/Direct3D/OpenGL
  // csomagolást, gyártónevet és driver verziókat levágjuk, hogy pl.
  // „ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)” és
  // „Adreno (TM) 740” ugyanazt a hardver jelet adja.
  function normalizeGpuText(value) {
    var text = String(value || '').toLowerCase();
    var angle = text.match(/angle\s*\((.*)\)\s*$/);
    if (angle) text = angle[1];
    text = text
      .replace(/\b(direct3d|opengl es|opengl|vulkan|metal)\s*\d+(\.\d+)*\b/g, ' ')
      .replace(/\b(direct3d|opengl es|opengl|vulkan|metal|angle|renderer|graphics|tm)\b/g, ' ')
      .replace(/\b(qualcomm|arm|apple|intel|nvidia|amd|google|samsung|mediatek|imagination technologies)\b/g, ' ')
      .replace(/\b\d+(\.\d+){2,}\b/g, ' ')
      .replace(/[^a-z0-9]+/g, ' ')
      .trim().replace(/\s+/g, ' ');
    var seen = {};
    return text.split(' ').filter(function (token) {
      if (!token || seen[token]) return false;
      seen[token] = true;
      return true;
    }).join(' ');
  }
  function hardwareGpuVendorSignal(device) {
    var raw = String((device && device.gpuVendor) || '') + ' ' +
      String((device && device.gpu) || '');
    var text = raw.toLowerCase();
    var vendors = ['qualcomm', 'arm', 'apple', 'intel', 'nvidia', 'amd',
      'google', 'samsung', 'mediatek', 'imagination'];
    for (var i = 0; i < vendors.length; i++) {
      if (text.indexOf(vendors[i]) !== -1) return vendors[i];
    }
    if (/adreno/.test(text)) return 'qualcomm';
    if (/mali/.test(text)) return 'arm';
    if (/xclipse/.test(text)) return 'samsung';
    if (/powervr/.test(text)) return 'imagination';
    return '';
  }
  // WebGL hardver korlátok kiterjesztéslista és shader precízió
  // nélkül: ezek inkább a GPU-tól, mint a böngészőtől függenek.
  function hardwareGpuCapsSignal() {
    return safe(function () {
      var canvas = document.createElement('canvas');
      var gl = canvas.getContext('webgl') ||
        canvas.getContext('experimental-webgl');
      if (!gl) return '';
      var parts = [];
      ['MAX_TEXTURE_SIZE', 'MAX_CUBE_MAP_TEXTURE_SIZE',
        'MAX_RENDERBUFFER_SIZE', 'MAX_VIEWPORT_DIMS',
        'MAX_VERTEX_ATTRIBS', 'MAX_VERTEX_UNIFORM_VECTORS',
        'MAX_FRAGMENT_UNIFORM_VECTORS', 'MAX_VARYING_VECTORS',
        'MAX_TEXTURE_IMAGE_UNITS', 'MAX_VERTEX_TEXTURE_IMAGE_UNITS',
        'MAX_COMBINED_TEXTURE_IMAGE_UNITS', 'ALIASED_LINE_WIDTH_RANGE',
        'ALIASED_POINT_SIZE_RANGE', 'RED_BITS', 'GREEN_BITS', 'BLUE_BITS',
        'ALPHA_BITS', 'DEPTH_BITS', 'STENCIL_BITS', 'SAMPLES']
        .forEach(function (name) {
          var v = safe(function () { return gl.getParameter(gl[name]); }, '');
          parts.push(name + '=' +
            (v && v.length ? Array.from(v).join(',') : v));
        });
      var lose = gl.getExtension('WEBGL_lose_context');
      if (lose) lose.loseContext();
      return parts.join('|');
    }, '');
  }
  // Kijelző hardver képességek felhasználói preferenciák nélkül.
  function hardwareDisplaySignal() {
    return [
      'gamut-srgb=' + mediaQuery('(color-gamut: srgb)'),
      'gamut-p3=' + mediaQuery('(color-gamut: p3)'),
      'gamut-rec2020=' + mediaQuery('(color-gamut: rec2020)'),
      'hdr=' + mediaQuery('(dynamic-range: high)'),
      'video-hdr=' + mediaQuery('(video-dynamic-range: high)'),
      'monochrome=' + mediaQuery('(monochrome)'),
      'colorDepth=' + safe(function () { return screen.colorDepth; }, '')
    ].join('|');
  }
  // Platform hardver profilhoz: operációs rendszer család, eszköz
  // forma és architektúra, böngészőnév/verzió nélkül.
  function hardwarePlatformSignal() {
    var ua = navigator.userAgent || '';
    var platform = String(navigator.platform || '').toLowerCase();
    var os = 'other';
    if (/android/i.test(ua)) os = 'android';
    else if (/iphone|ipad|ipod/i.test(ua)) os = 'ios';
    else if (/windows/i.test(ua)) os = 'windows';
    else if (/macintosh|mac os x/i.test(ua)) os = 'macos';
    else if (/cros/i.test(ua)) os = 'chromeos';
    else if (/linux/i.test(ua)) os = 'linux';
    var form = 'desktop';
    if (/ipad|tablet/i.test(ua) ||
        (/android/i.test(ua) && !/mobile/i.test(ua))) form = 'tablet';
    else if (/iphone|ipod|mobile/i.test(ua)) form = 'mobile';
    var arch = '';
    var archText = (ua + ' ' + platform).toLowerCase();
    if (/aarch64|arm64|armv8|armv9/.test(archText)) arch = 'arm64';
    else if (/x86_64|amd64|win64|x64/.test(archText)) arch = 'x64';
    else if (/armv7|arm/.test(archText)) arch = 'arm';
    else if (/i686|i386|x86/.test(archText)) arch = 'x86';
    return [os, form, arch].join('|');
  }
  // Modell, ha a böngésző kiadja. Másik böngészőben hiányozhat;
  // ilyenkor nem számít eltérésnek, csak megerősítő jel.
  function hardwareModelSignal(device) {
    var model = device && device.model ? String(device.model) : '';
    if (!model) {
      var match = String(navigator.userAgent || '')
        .match(/Android[^;)]*;\s*([^;)]+?)(?:\s+Build\/|\))/i);
      if (match) model = match[1];
    }
    model = model.toLowerCase()
      .replace(/\b(build|mobile|tablet)\b/g, ' ')
      .replace(/[^a-z0-9]+/g, ' ')
      .trim().replace(/\s+/g, ' ');
    return model.length >= 3 ? model : '';
  }
  // Speech synthesis hangok listája: eszközönként/böngészőnként
  // jellegzetes, stabil jel. A lista néha csak esemény után töltődik.
  function voicesSignal() {
    return new Promise(function (resolve) {
      try {
        var synth = window.speechSynthesis;
        if (!synth || !synth.getVoices) { resolve(''); return; }
        var read = function () {
          var voices = synth.getVoices() || [];
          return voices.map(function (v) {
            return [v.name, v.lang, v.default ? '1' : '0',
              v.localService ? '1' : '0'].join(':');
          }).sort().join('|');
        };
        var first = read();
        if (first) { resolve(first); return; }
        var done = false;
        var timer = setTimeout(function () {
          if (!done) { done = true; resolve(read()); }
        }, 250);
        synth.addEventListener('voiceschanged', function () {
          if (done) return;
          var v = read();
          if (v) { done = true; clearTimeout(timer); resolve(v); }
        });
      } catch (e) { resolve(''); }
    });
  }
  // WebGL precíziós formátumok és kontextus tulajdonságok külön
  // komponensként (a renderer paraméterektől függetlenül is egyezhet).
  function webglPrecisionSignal() {
    return safe(function () {
      var canvas = document.createElement('canvas');
      var gl = canvas.getContext('webgl') ||
        canvas.getContext('experimental-webgl');
      if (!gl) return '';
      var parts = [];
      var attrs = safe(function () { return gl.getContextAttributes(); }, null);
      if (attrs) {
        parts.push(['alpha', 'antialias', 'depth', 'stencil',
          'premultipliedAlpha', 'preserveDrawingBuffer',
          'failIfMajorPerformanceCaveat', 'desynchronized']
          .map(function (k) { return k + '=' + attrs[k]; }).join(','));
      }
      ['VERTEX_SHADER', 'FRAGMENT_SHADER'].forEach(function (shader) {
        ['LOW_FLOAT', 'MEDIUM_FLOAT', 'HIGH_FLOAT', 'LOW_INT',
          'MEDIUM_INT', 'HIGH_INT'].forEach(function (precision) {
          var fmt = safe(function () {
            var f = gl.getShaderPrecisionFormat(gl[shader], gl[precision]);
            return f ? [f.rangeMin, f.rangeMax, f.precision].join(',') : '';
          }, '');
          parts.push(shader + ':' + precision + '=' + fmt);
        });
      });
      ['MAX_TEXTURE_IMAGE_UNITS', 'MAX_VERTEX_TEXTURE_IMAGE_UNITS',
        'MAX_COMBINED_TEXTURE_IMAGE_UNITS', 'MAX_CUBE_MAP_TEXTURE_SIZE',
        'MAX_RENDERBUFFER_SIZE', 'MAX_VIEWPORT_DIMS', 'SAMPLE_BUFFERS',
        'SAMPLES', 'SUBPIXEL_BITS'].forEach(function (name) {
        var v = safe(function () { return gl.getParameter(gl[name]); }, '');
        parts.push(name + '=' + (v && v.length ? Array.from(v).join(',') : v));
      });
      var lose = gl.getExtension('WEBGL_lose_context');
      if (lose) lose.loseContext();
      return parts.join('|');
    }, '');
  }
  // Math függvények eredményei: böngésző motoronként/hardware-enként
  // apró eltéréseket mutathatnak, frissítésen át is nagyrészt stabilak.
  function mathSignal() {
    return safe(function () {
      var vals = [
        Math.acos(0.123456789), Math.asin(0.123456789),
        Math.atan(0.123456789), Math.atan2(1.2345, 6.789),
        Math.cos(1.23456789), Math.sin(1.23456789),
        Math.tan(1.23456789), Math.exp(1.2345), Math.log(1234.5678),
        Math.log2(1234.5678), Math.log10(1234.5678),
        Math.pow(1.2345, 6.789), Math.sqrt(1234.5678),
        Math.cbrt(1234.5678), Math.sinh(1.2345), Math.cosh(1.2345),
        Math.tanh(1.2345), Math.hypot(3.456, 7.891),
        Math.expm1(1.2345), Math.log1p(1.2345)
      ];
      return vals.map(function (v) { return v.toPrecision(17); }).join('|');
    }, '');
  }
  // Intl formázási sajátosságok + dátum/idő formátum rögzített
  // időponttal (a helyi időzóna/nyelv beállításokat tükrözi).
  function intlSignal() {
    return safe(function () {
      var parts = [];
      var fixed = new Date(Date.UTC(2024, 0, 15, 13, 45, 30));
      parts.push(safe(function () {
        return new Intl.NumberFormat().format(1234567.891);
      }, ''));
      parts.push(safe(function () {
        return new Intl.NumberFormat(undefined, {
          style: 'currency', currency: 'EUR'
        }).format(1234.5);
      }, ''));
      parts.push(safe(function () {
        return new Intl.DateTimeFormat().format(fixed);
      }, ''));
      parts.push(safe(function () {
        return new Intl.DateTimeFormat(undefined, {
          dateStyle: 'full', timeStyle: 'long'
        }).format(fixed);
      }, ''));
      parts.push(safe(function () {
        var o = Intl.DateTimeFormat().resolvedOptions();
        return [o.locale, o.calendar, o.numberingSystem, o.hourCycle,
          o.timeZone].join(':');
      }, ''));
      parts.push(safe(function () {
        var o = Intl.NumberFormat().resolvedOptions();
        return [o.locale, o.numberingSystem].join(':');
      }, ''));
      parts.push(safe(function () {
        var c = new Intl.Collator();
        return [['a', 'á'], ['z', 'ä'], ['10', '2'], ['a', 'A']]
          .map(function (p) { return c.compare(p[0], p[1]); }).join(',');
      }, ''));
      parts.push(safe(function () {
        var pr = new Intl.PluralRules();
        return [0, 1, 2, 5, 21].map(function (n) {
          return pr.select(n);
        }).join(',');
      }, ''));
      parts.push(safe(function () {
        return new Intl.ListFormat().format(['a', 'b', 'c']);
      }, ''));
      parts.push(safe(function () {
        return new Intl.RelativeTimeFormat().format(-3, 'day');
      }, ''));
      // Nyári/téli időszámítás eltolása rögzített dátumokon.
      parts.push(new Date(2024, 0, 15).getTimezoneOffset());
      parts.push(new Date(2024, 6, 15).getTimezoneOffset());
      return parts.join('|');
    }, '');
  }
  function mediaQuery(query) {
    return safe(function () {
      return window.matchMedia(query).matches ? '1' : '0';
    }, '');
  }
  // Kijelző képességek és preferenciák (színskála, HDR, sötét mód,
  // csökkentett mozgás stb.).
  function displaySignal() {
    return [
      'gamut-srgb=' + mediaQuery('(color-gamut: srgb)'),
      'gamut-p3=' + mediaQuery('(color-gamut: p3)'),
      'gamut-rec2020=' + mediaQuery('(color-gamut: rec2020)'),
      'hdr=' + mediaQuery('(dynamic-range: high)'),
      'video-hdr=' + mediaQuery('(video-dynamic-range: high)'),
      'forced-colors=' + mediaQuery('(forced-colors: active)'),
      'inverted=' + mediaQuery('(inverted-colors: inverted)'),
      'contrast-more=' + mediaQuery('(prefers-contrast: more)'),
      'contrast-less=' + mediaQuery('(prefers-contrast: less)'),
      'reduced-motion=' + mediaQuery('(prefers-reduced-motion: reduce)'),
      'reduced-transparency=' +
        mediaQuery('(prefers-reduced-transparency: reduce)'),
      'reduced-data=' + mediaQuery('(prefers-reduced-data: reduce)'),
      // Sötét mód preferencia szándékosan nincs benne: inkognitóban
      // a böngésző sötét témát kényszeríthet ugyanannál az eszköznél.
      'monochrome=' + mediaQuery('(monochrome)'),
      'update-fast=' + mediaQuery('(update: fast)'),
      'update-slow=' + mediaQuery('(update: slow)'),
      'scripting=' + mediaQuery('(scripting: enabled)')
    ].join('|');
  }
  // Beviteli eszköz: érintés események, pointer típus, hover támogatás.
  function inputSignal() {
    return [
      'touchstart=' + ('ontouchstart' in window ? '1' : '0'),
      'TouchEvent=' + (typeof window.TouchEvent !== 'undefined' ? '1' : '0'),
      'PointerEvent=' +
        (typeof window.PointerEvent !== 'undefined' ? '1' : '0'),
      'maxTouchPoints=' + (navigator.maxTouchPoints || 0),
      'pointer-coarse=' + mediaQuery('(pointer: coarse)'),
      'pointer-fine=' + mediaQuery('(pointer: fine)'),
      'pointer-none=' + mediaQuery('(pointer: none)'),
      'any-pointer-coarse=' + mediaQuery('(any-pointer: coarse)'),
      'any-pointer-fine=' + mediaQuery('(any-pointer: fine)'),
      'hover=' + mediaQuery('(hover: hover)'),
      'any-hover=' + mediaQuery('(any-hover: hover)')
    ].join('|');
  }
  // Billentyűzet elrendezés, ha a böngésző kiadja (Keyboard API).
  function keyboardSignal() {
    return new Promise(function (resolve) {
      try {
        var kb = navigator.keyboard;
        if (!kb || !kb.getLayoutMap) { resolve(''); return; }
        var done = false;
        var timer = setTimeout(function () {
          if (!done) { done = true; resolve(''); }
        }, 300);
        kb.getLayoutMap().then(function (map) {
          if (done) return;
          done = true;
          clearTimeout(timer);
          var codes = ['KeyQ', 'KeyW', 'KeyE', 'KeyA', 'KeyS', 'KeyD',
            'KeyZ', 'KeyX', 'KeyY', 'Digit1', 'Digit2', 'Minus', 'Equal',
            'BracketLeft', 'Semicolon', 'Quote', 'Comma', 'Period'];
          resolve(codes.map(function (code) {
            return code + '=' + (map.get(code) || '');
          }).join('|'));
        }).catch(function () {
          if (!done) { done = true; clearTimeout(timer); resolve(''); }
        });
      } catch (e) { resolve(''); }
    });
  }
  // Minden elérhető jel komponensenként hash-elve.
  function collectFingerprint(device) {
    if (fingerprint) return Promise.resolve(fingerprint);
    if (fingerprintPromise) return fingerprintPromise;
    var d = device || {};
    var nav = navigator;
    // Képernyő tájolás-függetlenül (forgatás ne változtassa a jelet),
    // elérhető méret nélkül (böngésző sávok miatt változékony).
    var screenDims = [
      safe(function () { return screen.width; }, 0),
      safe(function () { return screen.height; }, 0)
    ].sort(function (a, b) { return a - b; });
    var screenParts = [
      screenDims[0], screenDims[1],
      safe(function () { return screen.colorDepth; }, ''),
      safe(function () { return screen.pixelDepth; }, ''),
      window.devicePixelRatio || '',
      nav.maxTouchPoints || 0
    ].join('|');
    // Modell/platform-verzió/architektúra szándékosan nincs benne:
    // inkognitóban üresen adhatja a böngésző, ami eltérést okozna
    // ugyanannál az eszköznél. A GPU + magok + RAM + érintőpontok
    // inkognitóban is ugyanazok.
    var hardwareParts = [
      d.platform || d.navigatorPlatform || nav.platform || '',
      nav.hardwareConcurrency || '', nav.deviceMemory || '',
      nav.maxTouchPoints || 0, d.gpu || '', d.gpuVendor || ''
    ].join('|');
    var localeParts = [
      nav.language || '',
      (nav.languages || []).join(','),
      safe(function () {
        return Intl.DateTimeFormat().resolvedOptions().timeZone;
      }, '')
      // Aktuális UTC eltolás nélkül: nyári időszámítás váltáskor
      // változna, az időzóna neve stabilabb jel.
    ].join('|');
    // Böngészők közötti hardver profil jelei. A fizikai képernyőméret
    // CSS méret × pixelarány, tájolás-függetlenül rendezve, hogy
    // zoom/forgatás/másik böngésző sávjai ne változtassák meg.
    var pixelRatio = Number(window.devicePixelRatio || 1);
    var physicalDims = screenDims.map(function (dim) {
      return Math.round(dim * pixelRatio);
    }).sort(function (a, b) { return a - b; });
    var hwScreenParts = [
      physicalDims[0], physicalDims[1],
      Math.round(pixelRatio * 1000) / 1000,
      safe(function () { return screen.colorDepth; }, ''),
      safe(function () { return screen.pixelDepth; }, ''),
      nav.maxTouchPoints || 0
    ].join('|');
    var hwLocaleParts = [
      safe(function () {
        return Intl.DateTimeFormat().resolvedOptions().timeZone;
      }, ''),
      String(nav.language || '').toLowerCase(),
      (nav.languages || []).slice(0, 3).map(function (lang) {
        return String(lang).toLowerCase();
      }).join(',')
    ].join('|');
    var hwCoresParts = [
      nav.hardwareConcurrency || '', nav.maxTouchPoints || 0
    ].join('|');
    var hwMemoryParts = nav.deviceMemory
      ? String(nav.deviceMemory) : '';
    var hwInputParts = [
      nav.maxTouchPoints || 0,
      'pointer-coarse=' + mediaQuery('(pointer: coarse)'),
      'pointer-fine=' + mediaQuery('(pointer: fine)'),
      'hover=' + mediaQuery('(hover: hover)'),
      'any-hover=' + mediaQuery('(any-hover: hover)')
    ].join('|');
    // Böngésző jel verziószámok nélkül, hogy böngésző frissítés után
    // is egyezzen (a motor/platform marad).
    var uaStable = (nav.userAgent || '')
      .replace(/\/[\d.]+/g, '')
      .replace(/\b\d+(\.\d+)+\b/g, '');
    // Plugin/mime lista szándékosan nincs benne: inkognitóban eltérhet.
    var browserParts = [
      uaStable, nav.platform || '', nav.vendor || '',
      nav.product || ''
    ].join('|');
    // Tárolók elérhetősége, cookie/PDF jel szándékosan nincs benne:
    // inkognitóban eltérhet ugyanannál az eszköznél.
    var miscParts = [
      nav.doNotTrack || window.doNotTrack || '',
      nav.webdriver ? 'webdriver' : '',
      'ontouchstart' in window
    ].join('|');
    var conn = nav.connection || nav.mozConnection || nav.webkitConnection;
    var networkParts = conn ? [
      conn.effectiveType || '', conn.downlink || '', conn.rtt || '',
      conn.saveData || ''
    ].join('|') : '';
    var mediaPromise = Promise.resolve('');
    try {
      if (nav.mediaDevices && nav.mediaDevices.enumerateDevices) {
        mediaPromise = nav.mediaDevices.enumerateDevices()
          .then(function (devices) {
            var counts = { audioinput: 0, videoinput: 0, audiooutput: 0 };
            devices.forEach(function (dev) {
              if (counts.hasOwnProperty(dev.kind)) counts[dev.kind]++;
            });
            return [counts.audioinput, counts.videoinput,
              counts.audiooutput].join('|');
          }).catch(function () { return ''; });
      }
    } catch (e) { /* média eszközök nem elérhetők */ }
    var storagePromise = Promise.resolve('');
    try {
      if (nav.storage && nav.storage.estimate) {
        storagePromise = nav.storage.estimate().then(function (est) {
          // Kerekített sáv, hogy ne változzon minden látogatásnál.
          var quotaGb = est && est.quota
            ? Math.round(est.quota / 1073741824) : '';
          return String(quotaGb);
        }).catch(function () { return ''; });
      }
    } catch (e) { /* tároló becslés nem elérhető */ }
    var batteryPromise = Promise.resolve('');
    try {
      if (nav.getBattery) {
        batteryPromise = nav.getBattery().then(function (b) {
          return [b.charging, Math.round((b.level || 0) * 20) / 20].join('|');
        }).catch(function () { return ''; });
      }
    } catch (e) { /* akku nem elérhető */ }
    // Csak nem üres jelek hash-elődnek: a hiányzó jel (pl. nincs audio
    // vagy hanglista) ne számítson egyezésnek két eszköz között.
    var fontsPromise = Promise.resolve(fontsSignal());
    var rawSignals = [
      ['canvas', Promise.resolve(canvasSignal())],
      ['webgl', Promise.resolve(webglSignal())],
      ['audio', audioSignal()],
      ['fonts', fontsPromise],
      ['voices', voicesSignal()],
      ['math', Promise.resolve(mathSignal())],
      ['intl', Promise.resolve(intlSignal())],
      ['webglPrecision', Promise.resolve(webglPrecisionSignal())],
      ['display', Promise.resolve(displaySignal())],
      ['input', Promise.resolve(inputSignal())],
      ['keyboard', keyboardSignal()],
      ['screen', Promise.resolve(screenParts)],
      ['hardware', Promise.resolve(hardwareParts)],
      ['locale', Promise.resolve(localeParts)],
      ['browser', Promise.resolve(browserParts)],
      ['media', mediaPromise],
      ['storage', storagePromise],
      ['battery', batteryPromise],
      ['network', Promise.resolve(networkParts)],
      ['misc', Promise.resolve(miscParts)],
      // Hardver profil: ezeket a szerver külön pontozza, hogy másik
      // böngésző eltérő canvas/audio/UA/hanglista jelei ne vétózzák.
      ['hwScreen', Promise.resolve(hwScreenParts)],
      ['hwGpu', Promise.resolve(normalizeGpuText(d.gpu))],
      ['hwGpuVendor', Promise.resolve(hardwareGpuVendorSignal(d))],
      ['hwGpuCaps', Promise.resolve(hardwareGpuCapsSignal())],
      ['hwFonts', fontsPromise],
      ['hwLocale', Promise.resolve(hwLocaleParts)],
      ['hwCores', Promise.resolve(hwCoresParts)],
      ['hwMemory', Promise.resolve(hwMemoryParts)],
      ['hwPlatform', Promise.resolve(hardwarePlatformSignal())],
      ['hwModel', Promise.resolve(hardwareModelSignal(d))],
      ['hwDisplay', Promise.resolve(hardwareDisplaySignal())],
      ['hwInput', Promise.resolve(hwInputParts)],
      ['hwMedia', mediaPromise]
    ];
    // Minden jel időkorláttal, párhuzamosan: lassú jel (hanglista,
    // média, akku, tároló) nem késlelteti a blokkolást, legfeljebb
    // kimarad az első körből.
    var withSignalTimeout = function (promise, ms) {
      return Promise.race([
        Promise.resolve(promise).catch(function () { return ''; }),
        new Promise(function (resolve) {
          setTimeout(function () { resolve(''); }, ms);
        })
      ]);
    };
    fingerprintPromise = Promise.all(rawSignals.map(function (pair) {
      var limit = pair[0] === 'audio' ? 1300 : 700;
      return withSignalTimeout(pair[1], limit).then(function (raw) {
        if (!raw) return null;
        return hashText(raw).then(function (hash) {
          return [pair[0], hash];
        });
      }).catch(function () { return null; });
    })).then(function (pairs) {
      var out = {};
      pairs.forEach(function (pair) {
        if (pair && pair[1]) out[pair[0]] = pair[1];
      });
      fingerprint = out;
      return out;
    }).catch(function () { return {}; });
    return fingerprintPromise;
  }

  function collectBasicDevice() {
    var d = {};
    try {
      d.screenWidth = window.screen && window.screen.width;
      d.screenHeight = window.screen && window.screen.height;
      d.availWidth = window.screen && window.screen.availWidth;
      d.availHeight = window.screen && window.screen.availHeight;
      d.pixelRatio = window.devicePixelRatio;
      d.colorDepth = window.screen && window.screen.colorDepth;
      if (window.screen && window.screen.orientation &&
          window.screen.orientation.type) {
        d.orientation = window.screen.orientation.type;
      } else if (window.innerWidth && window.innerHeight) {
        d.orientation = window.innerWidth >= window.innerHeight
          ? 'landscape' : 'portrait';
      }
    } catch (e) { /* képernyő adat nem elérhető */ }
    try {
      d.language = navigator.language;
      if (navigator.languages && navigator.languages.length) {
        d.languages = navigator.languages.join(', ');
      }
      d.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
      d.navigatorPlatform = navigator.platform;
      d.cpuCores = navigator.hardwareConcurrency;
      d.deviceMemory = navigator.deviceMemory;
      d.maxTouchPoints = navigator.maxTouchPoints;
      d.touch = (navigator.maxTouchPoints || 0) > 0 ||
        'ontouchstart' in window;
      // Színskála/HDR külön mezőként is: az okos eszközprofil
      // böngészők között ezeket hasonlítja össze.
      d.colorGamut = window.matchMedia('(color-gamut: rec2020)').matches
        ? 'rec2020'
        : window.matchMedia('(color-gamut: p3)').matches ? 'p3' : 'srgb';
      d.hdr = window.matchMedia('(dynamic-range: high)').matches;
      var conn = navigator.connection ||
        navigator.mozConnection || navigator.webkitConnection;
      if (conn) {
        d.networkType = conn.effectiveType;
        d.downlink = conn.downlink;
        d.rtt = conn.rtt;
        d.saveData = conn.saveData;
      }
    } catch (e) { /* navigator adat nem elérhető */ }
    // GPU neve WebGL-ből (pl. Adreno, Mali, Apple GPU)
    try {
      var canvas = document.createElement('canvas');
      var gl = canvas.getContext('webgl') ||
        canvas.getContext('experimental-webgl');
      if (gl) {
        var ext = gl.getExtension('WEBGL_debug_renderer_info');
        if (ext) {
          d.gpu = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
          d.gpuVendor = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL);
        }
        var lose = gl.getExtension('WEBGL_lose_context');
        if (lose) lose.loseContext();
      }
    } catch (e) { /* WebGL nem elérhető */ }
    return d;
  }

  // User-Agent Client Hints: pontos modell, platform verzió stb.
  // (főleg Chromium alapú böngészőkben érhető el)
  function collectDeviceInfo() {
    if (deviceInfo) return Promise.resolve(deviceInfo);
    if (deviceInfoPromise) return deviceInfoPromise;
    var d = collectBasicDevice();
    deviceInfoPromise = Promise.resolve().then(function () {
      var uaData = navigator.userAgentData;
      if (!uaData) return d;
      d.mobile = uaData.mobile;
      if (uaData.platform) d.platform = uaData.platform;
      if (!uaData.getHighEntropyValues) return d;
      return uaData.getHighEntropyValues([
        'model', 'platform', 'platformVersion', 'architecture',
        'bitness', 'fullVersionList', 'uaFullVersion', 'mobile'
      ]).then(function (v) {
        if (v.model) d.model = v.model;
        if (v.platform) d.platform = v.platform;
        if (v.platformVersion) d.platformVersion = v.platformVersion;
        if (v.architecture) d.architecture = v.architecture;
        if (v.bitness) d.bitness = v.bitness;
        if (v.fullVersionList) d.fullVersionList = v.fullVersionList;
        if (v.uaFullVersion) d.uaFullVersion = v.uaFullVersion;
        if (typeof v.mobile === 'boolean') d.mobile = v.mobile;
        return d;
      }).catch(function () { return d; });
    }).then(function (result) {
      deviceInfo = result;
      return result;
    });
    return deviceInfoPromise;
  }

  function checkPresence() {
    if (checking || stopped) return;
    checking = true;
    var page = window.location.pathname || '/';
    // Eszköz adat és ujjlenyomat párhuzamosan: az ujjlenyomat nem vár
    // a Client Hints lekérdezésre, így inkognitóban is pár
    // másodpercen belül blokkol a szerver.
    Promise.all([
      collectDeviceInfo(),
      collectFingerprint(collectBasicDevice())
    ]).then(function (results) {
      var device = results[0];
      var fp = results[1];
      return fetch('/api/presence', {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          headers: {
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'X-Szaby-Session': sessionId,
            'X-Szaby-Device': deviceId
          },
        body: JSON.stringify({
          page: page, device: device, sessionId: sessionId,
          deviceId: deviceId, fingerprint: fp
        })
      });
    }).then(function (res) {
      return res.json().catch(function () { return null; }).then(function (data) {
        if (data && data.sessionId &&
            /^[A-Za-z0-9_-]{32,128}$/.test(data.sessionId) &&
            data.sessionId !== sessionId) {
          sessionId = data.sessionId;
          try {
            window.localStorage.setItem(SESSION_KEY, sessionId);
          } catch (e) {}
        }
        if (data && data.deviceId &&
            /^[A-Za-z0-9_-]{32,128}$/.test(data.deviceId) &&
            data.deviceId !== deviceId) {
          deviceId = data.deviceId;
          try {
            window.localStorage.setItem(DEVICE_KEY, deviceId);
            mirrorDeviceId(deviceId);
          } catch (e) {}
        }
        if (data && data.banned) {
          stopped = true;
          window.location.replace(data.redirect || '/');
        } else if (res.status === 403) {
          stopped = true;
          window.location.replace('/');
        }
      });
    }).catch(function () {
      // Hálózati hiba (pl. VPN kapcsolás közben): következő körben újra.
    }).then(function () {
      checking = false;
    });
  }

  // Ujjlenyomat gyűjtés azonnal, script betöltésekor indul, és az
  // első heartbeat is azonnal fut (nem vár az 5 másodperces körre).
  collectFingerprint(collectBasicDevice());
  checkPresence();
  setInterval(checkPresence, 5000);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) checkPresence();
  });
})();
