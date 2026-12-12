// Heartbeat: ha a látogató az oldal betöltése közben kapcsolja be a
// VPN-t, a szerver 15 másodpercenként ellenőrzi az aktuális IP-t.
// VPN/proxy/Tor észlelésekor átirányít a tiltott oldalra.
(function () {
  var checking = false;
  var stopped = false;

  function checkPresence() {
    if (checking || stopped) return;
    checking = true;
    var page = window.location.pathname || '/';
    fetch('/api/presence?page=' + encodeURIComponent(page), {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Accept': 'application/json' }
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

  setInterval(checkPresence, 15000);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) checkPresence();
  });
})();
