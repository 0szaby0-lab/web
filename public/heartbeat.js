// Heartbeat: ha a látogató az oldal betöltése közben kapcsolja be a
// VPN-t, a szerver 5 másodpercenként ellenőrzi az aktuális IP-t.
// VPN/proxy/Tor észlelésekor átirányít a tiltott oldalra.
// Emellett eszköz információt is küld a naplókhoz (modell, GPU, RAM,
// képernyő, nyelv, időzóna, hálózat stb.), amit a böngésző enged.
// Eszköz szintű tiltáshoz tartós eszköz azonosítót (cookie +
// localStorage) és ujjlenyomat hash-eket is küld: minden elérhető
// jelből (canvas, WebGL, audio, betűtípusok, képernyő, hardver,
// nyelv/időzóna, böngésző motor, pluginok, média eszközök száma,
// tároló, akku, hálózat stb.) komponensenként hash készül kliens
// oldalon, nyers ujjlenyomat adat nem hagyja el a böngészőt.
(function () {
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
        }, 2000);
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
  // Minden elérhető jel komponensenként hash-elve.
  function collectFingerprint(device) {
    if (fingerprint) return Promise.resolve(fingerprint);
    if (fingerprintPromise) return fingerprintPromise;
    var d = device || {};
    var nav = navigator;
    var screenParts = [
      safe(function () { return screen.width; }, ''),
      safe(function () { return screen.height; }, ''),
      safe(function () { return screen.availWidth; }, ''),
      safe(function () { return screen.availHeight; }, ''),
      safe(function () { return screen.colorDepth; }, ''),
      safe(function () { return screen.pixelDepth; }, ''),
      window.devicePixelRatio || '',
      safe(function () {
        return screen.orientation && screen.orientation.type;
      }, ''),
      nav.maxTouchPoints || 0
    ].join('|');
    var hardwareParts = [
      d.model || '', d.platform || '', d.platformVersion || '',
      d.architecture || '', d.bitness || '',
      nav.hardwareConcurrency || '', nav.deviceMemory || '',
      nav.maxTouchPoints || 0, d.gpu || '', d.gpuVendor || ''
    ].join('|');
    var localeParts = [
      nav.language || '',
      (nav.languages || []).join(','),
      safe(function () {
        return Intl.DateTimeFormat().resolvedOptions().timeZone;
      }, ''),
      new Date().getTimezoneOffset()
    ].join('|');
    var browserParts = [
      nav.userAgent || '', nav.platform || '', nav.vendor || '',
      nav.product || '', d.uaFullVersion || '', d.fullVersionList || '',
      safe(function () { return nav.plugins ? nav.plugins.length : ''; }, ''),
      safe(function () {
        return nav.mimeTypes ? nav.mimeTypes.length : '';
      }, ''),
      safe(function () {
        return Array.from(nav.plugins || []).map(function (pl) {
          return pl.name;
        }).sort().join(',');
      }, '')
    ].join('|');
    var miscParts = [
      nav.doNotTrack || window.doNotTrack || '',
      nav.cookieEnabled, nav.pdfViewerEnabled,
      nav.webdriver ? 'webdriver' : '',
      safe(function () { return !!window.localStorage; }, ''),
      safe(function () { return !!window.sessionStorage; }, ''),
      safe(function () { return !!window.indexedDB; }, ''),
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
    fingerprintPromise = Promise.all([
      hashText(canvasSignal()),
      hashText(webglSignal()),
      audioSignal().then(hashText),
      hashText(fontsSignal()),
      hashText(screenParts),
      hashText(hardwareParts),
      hashText(localeParts),
      hashText(browserParts),
      mediaPromise.then(hashText),
      storagePromise.then(hashText),
      batteryPromise.then(hashText),
      hashText(networkParts),
      hashText(miscParts)
    ]).then(function (hashes) {
      var keys = ['canvas', 'webgl', 'audio', 'fonts', 'screen',
        'hardware', 'locale', 'browser', 'media', 'storage', 'battery',
        'network', 'misc'];
      var out = {};
      keys.forEach(function (key, i) {
        if (hashes[i]) out[key] = hashes[i];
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
    collectDeviceInfo().then(function (device) {
      return collectFingerprint(device).then(function (fp) {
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
          } catch (e) {}
        }
        if (data && data.banned) {
          stopped = true;
          window.location.replace(data.redirect || '/banned-vpn.html');
        } else if (res.status === 403) {
          stopped = true;
          window.location.replace('/banned-vpn.html');
        }
      });
    }).catch(function () {
      // Hálózati hiba (pl. VPN kapcsolás közben): következő körben újra.
    }).then(function () {
      checking = false;
    });
  }

  checkPresence();
  setInterval(checkPresence, 5000);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) checkPresence();
  });
})();
