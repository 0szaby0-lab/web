window.__szabyExtra = true;
document.addEventListener("keydown", function (e) {
  var key = (e.key || "").toLowerCase();
  var mod = e.ctrlKey || e.metaKey;
  if (e.key === "F12" || (mod && e.shiftKey && (key === "i" || key === "j" || key === "c"))) {
    e.preventDefault();
    if (window.__szabyDevtoolsAttempt) window.__szabyDevtoolsAttempt("key");
    return;
  }
  if (!mod) return;
  var reasons = {
    u: "Ctrl+U kombináció blokkolva (forráskód megtekintés)",
    s: "Ctrl+S kombináció blokkolva (oldal mentése)",
    p: "Ctrl+P kombináció blokkolva (oldal nyomtatása)",
    a: "Ctrl+A kombináció blokkolva (minden kijelölése)",
    c: "Ctrl+C kombináció blokkolva (másolás)",
    x: "Ctrl+X kombináció blokkolva (kivágás)",
    d: "Ctrl+D kombináció blokkolva (könyvjelző/mentés)",
    o: "Ctrl+O kombináció blokkolva (fájl megnyitása)"
  };
  if (e.shiftKey && key === "s") {
    e.preventDefault();
    reportBadActivity("Ctrl+Shift+S kombináció blokkolva (mentés másként)");
    return;
  }
  if (!e.shiftKey && reasons[key]) {
    // Beviteli mezőben a másolás/kijelölés normális használat.
    var target = e.target;
    var editable = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
    if (editable && (key === "a" || key === "c" || key === "x")) return;
    e.preventDefault();
    reportBadActivity(reasons[key]);
  }
});
document.addEventListener("contextmenu", _0x440092 => {
  _0x440092.preventDefault();
  reportBadActivity("Jobb kattintás blokkolva (kontextus menü)");
});
function showBadComboWarning(reason, count, max, banned) {
  count = Math.max(1, Math.min(max, count || 1));
  var remaining = Math.max(0, max - count);
  // Újévi téma: 2027. január 4-ig arany az értesítő, utána visszaáll pirosra.
  var szabyNewYear = new Date() < new Date("2027-01-05T00:00:00");
  var accent = szabyNewYear ? "#f3d27a" : "#ff304f";
  var toast = document.getElementById("szaby-bad-combo-warning");
  if (!toast) {
    toast = document.createElement("div");
    toast.id = "szaby-bad-combo-warning";
    toast.setAttribute("role", "alert");
    toast.style.cssText = "position:fixed;left:50%;top:18px;transform:translateX(-50%);z-index:99999;width:min(430px,calc(100vw - 24px));padding:18px 20px;border:1px solid " + (szabyNewYear ? "rgba(212,175,55,.75)" : "rgba(255,48,79,.65)") + ";border-radius:22px;background:" + (szabyNewYear ? "linear-gradient(145deg,rgba(64,48,12,.98),rgba(5,5,6,.98))" : "rgba(5,5,6,.96)") + ";color:#fff;box-shadow:0 24px 70px rgba(0,0,0,.78),0 0 44px rgba(212,175,55,.16);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);font-family:Inter,system-ui,sans-serif;text-align:left";
    document.body.appendChild(toast);
  }
  var consequence = banned
    ? "Elérted a határt: 24 órás IP- és eszköztiltást kaptál."
    : "A " + max + ". próbálkozás után 24 órás IP- és eszköztiltás jár. Még " + remaining + " próbálkozásod maradt.";
  toast.innerHTML =
    '<div style="display:flex;justify-content:space-between;gap:16px;align-items:center">' +
      '<strong style="font-size:1.15rem">⚠ Ezt ne csináld!</strong>' +
      '<strong style="color:' + accent + ';font-size:1.3rem">' + count + '/' + max + '</strong>' +
    '</div>' +
    (szabyNewYear ? '<p style="margin:6px 0 0;color:#f3d27a;font-size:.68rem;font-weight:900;letter-spacing:.24em">✦ BOLDOG ÚJ ÉVET 2027 ✦</p>' : '') +
    '<p style="margin:9px 0 6px;color:#e5e7eb;line-height:1.5">' + reason + '</p>' +
    '<p style="margin:0;color:#b7bbc4;line-height:1.55">' + consequence + '</p>' +
    '<div style="height:7px;margin-top:14px;border-radius:999px;background:rgba(255,255,255,.14);overflow:hidden">' +
      '<div style="height:100%;width:' + (count / max * 100) + '%;border-radius:999px;background:' + (szabyNewYear ? 'linear-gradient(90deg,#f3d27a,#b8860b)' : '#ff304f') + '"></div>' +
    '</div>';
  toast.style.display = "block";
  clearTimeout(window.__szabyBadComboTimer);
  window.__szabyBadComboTimer = setTimeout(function () {
    toast.style.display = "none";
  }, 6500);
}
var reportPath = window.__szabyReportPath || "__SZABY_REPORT_PATH__";
function solveReportProof(path) {
  for (var nonce = 0; nonce < 5000000; nonce++) {
    var h = 2166136261;
    var text = path + ":" + nonce;
    for (var i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    if ((h >>> 0) < 2147483648) return nonce;
  }
  return 0;
}
var reportQueue = Promise.resolve();
function freshTurnstileToken() {
  return new Promise(function (resolve) {
    var existing = window.__szabyTurnstileToken || "";
    var age = Date.now() - (window.__szabyTurnstileTokenAt || 0);
    if (existing && age < 240000) {
      resolve(existing);
      return;
    }
    if (!window.turnstile || window.__szabyTurnstileWidgetId === undefined) {
      resolve(existing);
      return;
    }
    var done = false;
    var startedAt = Date.now();
    var finish = function (token) {
      if (done) return;
      done = true;
      resolve(token || "");
    };
    var tryExecute = function () {
      window.__szabyTurnstileToken = "";
      window.__szabyTurnstileTokenAt = 0;
      try { window.turnstile.reset(window.__szabyTurnstileWidgetId); } catch (e) {}
      setTimeout(function () {
        try { window.turnstile.execute(window.__szabyTurnstileWidgetId); } catch (e) {}
      }, 600);
    };
    tryExecute();
    var timer = setInterval(function () {
      if (window.__szabyTurnstileToken && window.__szabyTurnstileTokenAt >= startedAt) {
        clearInterval(timer);
        finish(window.__szabyTurnstileToken);
      } else if (Date.now() - startedAt >= 3000) {
        clearInterval(timer);
        finish("");
      }
    }, 200);
    setTimeout(function () { window.__szabyTurnstileRetried = false; }, 21000);
  });
}
function reportBadActivity(reason) {
  var max = 5;
  var localCount = 1;
  try {
    var savedAt = parseInt(localStorage.getItem("szaby_bad_combo_at") || "0", 10) || 0;
    var savedCount = Date.now() - savedAt > 60 * 60 * 1000 ? 0 : (parseInt(localStorage.getItem("szaby_bad_combo_count") || "0", 10) || 0);
    localCount = Math.min(max, savedCount + 1);
    localStorage.setItem("szaby_bad_combo_count", String(localCount));
    localStorage.setItem("szaby_bad_combo_at", String(Date.now()));
  } catch (e) {}
  showBadComboWarning(reason, localCount, max, localCount >= max);
  reportQueue = reportQueue.then(async function () {
    for (var waitPath = 0; waitPath < 30 && !window.__szabyReportPath && reportPath.indexOf("/api/r-") !== 0; waitPath++) {
      await new Promise(function (resolve) { setTimeout(resolve, 100); });
    }
    if (window.__szabyReportPath) {
      reportPath = window.__szabyReportPath;
      window.__szabyReportPath = "";
    }
    for (var attempt = 0; attempt < 2; attempt++) {
      var token = await freshTurnstileToken();
      var data = null;
      try {
        var response = await fetch(reportPath, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reason: reason, page: window.location.pathname, proof: solveReportProof(reportPath), turnstileToken: token, turnstileError: window.__szabyTurnstileError || "", turnstileLoaded: !!window.turnstile })
        });
        data = await response.json();
      } catch (e) {
      }
      window.__szabyTurnstileToken = "";
      window.__szabyTurnstileTokenAt = 0;
      if (data && data.nextReportPath) reportPath = data.nextReportPath;
      if (data && data.ok) {
        if (data.count) {
          try { localStorage.setItem("szaby_bad_combo_count", String(data.count)); localStorage.setItem("szaby_bad_combo_at", String(Date.now())); } catch (e) {}
          showBadComboWarning(reason, data.count, data.max || max, !!data.banned);
        }
        return;
      }
      if (!data || !data.nextReportPath) return;
    }
  }).catch(function () {});
}
const acceptButton = document.getElementById("acceptBtn");
if (acceptButton) {
  acceptButton.onclick = function () {
    const blockModal = document.getElementById("blockModal");
    if (blockModal) blockModal.style.display = "none";
    const audioElement = document.getElementById("audio");
    if (audioElement) audioElement.play();
  };
}
function isDesktop() {
  var coarse = false;
  try { coarse = window.matchMedia && window.matchMedia("(pointer: coarse)").matches; } catch (e) {}
  return window.innerWidth > 768 && !coarse;
}
// Képernyőkép / másolás elleni extra rétegek, ugyanabba a riasztásba jelent.
(function () {
  var blurEl = null;
  function setBlur(on) {
    if (on && !blurEl) {
      blurEl = document.createElement("div");
      blurEl.style.cssText = "position:fixed;inset:0;z-index:99998;background:rgba(0,0,0,.92);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);display:flex;align-items:center;justify-content:center;color:#fff;font-family:Inter,system-ui,sans-serif;font-weight:800;letter-spacing:.2em";
      blurEl.textContent = "SZABY";
      document.body.appendChild(blurEl);
    } else if (!on && blurEl) {
      blurEl.remove();
      blurEl = null;
    }
  }
  document.addEventListener("visibilitychange", function () { setBlur(document.hidden); });
  window.addEventListener("blur", function () { setBlur(true); });
  window.addEventListener("focus", function () { setBlur(false); });
  document.addEventListener("keyup", function (e) {
    if (e.key === "PrintScreen") {
      setBlur(true);
      setTimeout(function () { setBlur(false); }, 2500);
      reportBadActivity("PrintScreen blokkolva (képernyőkép készítése)");
    }
  });
  var printStyle = document.createElement("style");
  printStyle.textContent = "@media print { body * { visibility: hidden !important; } body::after { content: 'SZABY'; visibility: visible; position: fixed; inset: 0; display: flex; align-items: center; justify-content: center; font-size: 48px; font-weight: 800; } }";
  document.head.appendChild(printStyle);
  document.addEventListener("copy", function (e) {
    var target = e.target;
    var editable = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
    if (editable) return;
    e.preventDefault();
    try { e.clipboardData.setData("text/plain", "SZABY — " + window.location.origin); } catch (err) {}
    reportBadActivity("Másolás blokkolva (vágólap)");
  });
  document.addEventListener("dragstart", function (e) {
    if (e.target && (e.target.tagName === "IMG" || e.target.tagName === "VIDEO")) {
      e.preventDefault();
      reportBadActivity("Kép/videó húzása blokkolva (mentési kísérlet)");
    }
  });
})();

// Admin nullázás szinkron: ha admin törli a számlálót, itt is eltűnik frissítés nélkül.
(function () {
  function syncAlertCount() {
    if (document.hidden) return;
    try { if (!localStorage.getItem("szaby_bad_combo_count")) return; } catch (e) { return; }
    fetch("/api/alert-count", { headers: { "Accept": "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        try {
          if (!data || !data.count) {
            localStorage.removeItem("szaby_bad_combo_count");
            localStorage.removeItem("szaby_bad_combo_at");
            var toast = document.getElementById("szaby-bad-combo-warning");
            if (toast) toast.style.display = "none";
          } else {
            localStorage.setItem("szaby_bad_combo_count", String(data.count));
            localStorage.setItem("szaby_bad_combo_at", String(Date.now()));
          }
        } catch (e) {}
      }).catch(function () {});
  }
  setInterval(syncAlertCount, 3000);
  document.addEventListener("visibilitychange", function () { if (!document.hidden) syncAlertCount(); });
  window.addEventListener("focus", syncAlertCount);
})();

// Console STOP figyelmeztetés + bővítmény-észlelés + canary (2027-01-01)
(function () {
  try {
    console.log("%cSTOP!", "color:#ff304f;font-size:64px;font-weight:900");
    console.log("%cNe illessz be ide semmit! Ha valaki azt mondta, hogy másolj be kódot, az csalás: a fiókodat és az adataidat lophatja el. A beillesztett kódot az oldal blokkolja és naplózza.", "color:#f3d27a;font-size:16px;font-weight:700");
  } catch (e) {}
  function scanExtensions() {
    try {
      var found = [];
      document.querySelectorAll("[src],[href]").forEach(function (el) {
        var v = el.getAttribute("src") || el.getAttribute("href") || "";
        if (/^(chrome|moz|safari-web)-extension:\/\//i.test(v)) found.push("extension-resource");
      });
      var markers = ["singlefile", "savepage", "web-scraper", "downthemall", "save-page", "page-saver"];
      var html = document.documentElement.innerHTML.slice(0, 200000).toLowerCase();
      markers.forEach(function (m) { if (html.indexOf(m) !== -1) found.push(m); });
      if (found.length) {
        fetch("/api/extension-event", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind: found.slice(0, 3).join(",") })
        }).catch(function () {});
      }
    } catch (e) {}
  }
  setTimeout(scanExtensions, 4000);
  try {
    var trap = document.createElement("a");
    trap.href = "/api/canary/szaby-trap-7f3a";
    trap.textContent = "szaby";
    trap.setAttribute("aria-hidden", "true");
    trap.tabIndex = -1;
    trap.style.cssText = "position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden";
    document.body.appendChild(trap);
  } catch (e) {}
})();
