window.__szabyExtra = true;
document.addEventListener("keydown", _0x57069f => {
  if ((_0x57069f.ctrlKey || _0x57069f.metaKey) && _0x57069f.key === "u") {
    _0x57069f.preventDefault();
    reportBadActivity("Ctrl+U kombináció blokkolva (forráskód megtekintés)");
  }
  if ((_0x57069f.ctrlKey || _0x57069f.metaKey) && _0x57069f.shiftKey && _0x57069f.key === "I") {
    _0x57069f.preventDefault();
    if (window.__szabyDevtoolsAttempt) window.__szabyDevtoolsAttempt("key");
  }
  if ((_0x57069f.ctrlKey || _0x57069f.metaKey) && _0x57069f.shiftKey && _0x57069f.key === "J") {
    _0x57069f.preventDefault();
    if (window.__szabyDevtoolsAttempt) window.__szabyDevtoolsAttempt("key");
  }
  if (_0x57069f.key === "F12") {
    _0x57069f.preventDefault();
    if (window.__szabyDevtoolsAttempt) window.__szabyDevtoolsAttempt("key");
  }
  if ((_0x57069f.ctrlKey || _0x57069f.metaKey) && _0x57069f.key === "s") {
    _0x57069f.preventDefault();
    reportBadActivity("Ctrl+S kombináció blokkolva (oldal mentése)");
  }
  if ((_0x57069f.ctrlKey || _0x57069f.metaKey) && _0x57069f.key === "p") {
    _0x57069f.preventDefault();
    reportBadActivity("Ctrl+P kombináció blokkolva (oldal nyomtatása)");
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
var reportPath = "__SZABY_REPORT_PATH__";
function solveReportProof(path) {
  for (var nonce = 0; nonce < 5000000; nonce++) {
    var h = 2166136261;
    var text = path + ":" + nonce;
    for (var i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    if ((h >>> 0) < 4096) return nonce;
  }
  return 0;
}
function reportBadActivity(reason) {
  var max = 10;
  var localCount = 1;
  try {
    localCount = Math.min(max, (parseInt(sessionStorage.getItem("szaby_bad_combo_count") || "0", 10) || 0) + 1);
    sessionStorage.setItem("szaby_bad_combo_count", String(localCount));
  } catch (e) {}
  showBadComboWarning(reason, localCount, max, localCount >= max);
  var sendReport = function () {
  fetch(reportPath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ reason: reason, page: window.location.pathname, proof: solveReportProof(reportPath), turnstileToken: window.__szabyTurnstileToken || "", turnstileError: window.__szabyTurnstileError || "", turnstileLoaded: !!window.turnstile })
  }).then(function (response) { return response.json(); }).then(function (data) {
    if (data && data.nextReportPath) reportPath = data.nextReportPath;
    window.__szabyTurnstileToken = "";
    if (window.turnstile && window.__szabyTurnstileWidgetId !== undefined) {
      try { window.turnstile.reset(window.__szabyTurnstileWidgetId); window.turnstile.execute(window.__szabyTurnstileWidgetId); } catch (e) {}
    }
    if (data && data.count) {
      try { sessionStorage.setItem("szaby_bad_combo_count", String(data.count)); } catch (e) {}
      showBadComboWarning(reason, data.count, data.max || max, !!data.banned);
    }
  }).catch(function () {});
  };
  var waited = 0;
  var waitTimer = setInterval(function () {
    waited += 250;
    if (window.__szabyTurnstileToken || waited >= 8000) {
      clearInterval(waitTimer);
      sendReport();
    }
  }, 250);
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
if (isDesktop()) {
  var devtoolsSizeHits = 0;
  setInterval(() => {
    const threshold = 160;
    if (window.outerWidth - window.innerWidth > threshold || window.outerHeight - window.innerHeight > threshold) {
      devtoolsSizeHits++;
      // Csak tartós, három egymást követő jel számít próbálkozásnak (zoom/oldalsáv nem).
      if (devtoolsSizeHits >= 3) {
        if (window.__szabyDevtoolsAttempt) window.__szabyDevtoolsAttempt("size"); else window.location.replace("/biztonsagi-figyelmeztetes.html");
      }
    } else {
      devtoolsSizeHits = 0;
    }
  }, 1000);
}