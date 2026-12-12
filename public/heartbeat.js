// Heartbeat: ha a látogató az oldal betöltése közben kapcsolja be a
// VPN-t, a szerver 5 másodpercenként ellenőrzi az aktuális IP-t.
// VPN/proxy/Tor észlelésekor átirányít a tiltott oldalra.
// Emellett eszköz információt is küld a naplókhoz (modell, GPU, RAM,
// képernyő, nyelv, időzóna, hálózat stb.), amit a böngésző enged.
(function () {
  var checking = false;
  var stopped = false;
  var deviceInfo = null;
  var deviceInfoPromise = null;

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
      return fetch('/api/presence', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ page: page, device: device })
      });
    }).then(function (res) {
      return res.json().catch(function () { return null; }).then(function (data) {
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
