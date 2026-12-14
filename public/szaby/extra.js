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
  var toast = document.getElementById("szaby-bad-combo-warning");
  if (!toast) {
    toast = document.createElement("div");
    toast.id = "szaby-bad-combo-warning";
    toast.setAttribute("role", "alert");
    toast.style.cssText = "position:fixed;left:50%;top:18px;transform:translateX(-50%);z-index:99999;width:min(430px,calc(100vw - 24px));padding:18px 20px;border:1px solid rgba(255,48,79,.65);border-radius:22px;background:rgba(5,5,6,.96);color:#fff;box-shadow:0 24px 70px rgba(0,0,0,.65);font-family:Inter,system-ui,sans-serif;text-align:left";
    document.body.appendChild(toast);
  }
  var consequence = banned
    ? "Elérted a határt: 24 órás IP- és eszköztiltást kaptál."
    : "A " + max + ". próbálkozás után 24 órás IP- és eszköztiltás jár. Még " + remaining + " próbálkozásod maradt.";
  toast.innerHTML =
    '<div style="display:flex;justify-content:space-between;gap:16px;align-items:center">' +
      '<strong style="font-size:1.15rem">⚠ Ezt ne csináld!</strong>' +
      '<strong style="color:#ff304f;font-size:1.3rem">' + count + '/' + max + '</strong>' +
    '</div>' +
    '<p style="margin:9px 0 6px;color:#e5e7eb;line-height:1.5">' + reason + '</p>' +
    '<p style="margin:0;color:#b7bbc4;line-height:1.55">' + consequence + '</p>' +
    '<div style="height:7px;margin-top:14px;border-radius:999px;background:rgba(255,255,255,.14);overflow:hidden">' +
      '<div style="height:100%;width:' + (count / max * 100) + '%;border-radius:999px;background:#ff304f"></div>' +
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
      } else if (Date.now() - startedAt >= 15000) {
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
    localCount = Math.min(max, (parseInt(sessionStorage.getItem("szaby_bad_combo_count") || "0", 10) || 0) + 1);
    sessionStorage.setItem("szaby_bad_combo_count", String(localCount));
  } catch (e) {}
  showBadComboWarning(reason, localCount, max, localCount >= max);
  try { navigator.sendBeacon("/api/report-diag", new Blob([JSON.stringify({stage:"click",path:window.__szabyReportPath||reportPath,token:!!window.__szabyTurnstileToken,error:window.__szabyTurnstileError||"",loaded:!!window.turnstile,widget:window.__szabyTurnstileWidgetId!==undefined})],{type:"application/json"})); } catch (e) {}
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
      try { navigator.sendBeacon("/api/report-diag", new Blob([JSON.stringify({stage:"token",token:!!token,error:window.__szabyTurnstileError||""})],{type:"application/json"})); } catch (e) {}
      var data = null;
      try { navigator.sendBeacon("/api/report-diag", new Blob([JSON.stringify({stage:"before-fetch",path:reportPath})],{type:"application/json"})); } catch (e) {}
      try {
        var response = await fetch(reportPath, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reason: reason, page: window.location.pathname, proof: solveReportProof(reportPath), turnstileToken: token, turnstileError: window.__szabyTurnstileError || "", turnstileLoaded: !!window.turnstile })
        });
        try { navigator.sendBeacon("/api/report-diag", new Blob([JSON.stringify({stage:"fetch-status",status:response.status})],{type:"application/json"})); } catch (e) {}
        data = await response.json();
      } catch (e) {
        try { navigator.sendBeacon("/api/report-diag", new Blob([JSON.stringify({stage:"fetch-error",error:String(e&&e.message||e)})],{type:"application/json"})); } catch (e2) {}
      }
      window.__szabyTurnstileToken = "";
      window.__szabyTurnstileTokenAt = 0;
      if (data && data.nextReportPath) reportPath = data.nextReportPath;
      if (data && data.ok) {
        if (data.count) {
          try { sessionStorage.setItem("szaby_bad_combo_count", String(data.count)); } catch (e) {}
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
