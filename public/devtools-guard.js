// SZABY DevTools guard.
//
// A böngésző nem ad hivatalos jelet arról, hogy a DevTools nyitva van,
// ezért több, egymástól független mellékhatást mérünk és csak megerősített
// jelzésre számolunk próbálkozást. Így a külön lapon/ablakban, de ehhez
// az oldalhoz csatolt DevTools is észlelhető mobilon (például Kiwi
// Browserben), miközben egy sima mobilos megnyitás, a CDN hiba vagy
// egyetlen téves jel nem elég a próbálkozás számolásához. A szerver
// 1-4 próbálkozásnál figyelmeztető oldalra irányít, az 5. után 24 órás,
// összesen 10 után végleges IP+eszköz tiltást ad.
//
// Korlát: ha valaki kikapcsolja a breakpointokat és a böngészője a konzol
// mellékhatásokat sem mutatja, nincs 100%-os webes észlelés.
(function () {
  if (window.__szabyDevtoolsGuard) return;
  window.__szabyDevtoolsGuard = true;

  var startedAt = Date.now();
  var stopped = false;
  var timer = null;
  var scheduledFor = 0;
  var cycleSeq = 0;
  var lastCycleAt = 0;
  var lastDebuggerAt = 0;
  var events = [];
  var familyCycles = {};
  var worker = null;
  var workerPending = false;
  var workerFailed = false;
  var debuggerWorker = null;
  var debuggerWorkerReady = false;
  var debuggerWorkerFailed = false;
  var debuggerWorkerPending = false;
  var debuggerWorkerTimeout = null;
  var debuggerWorkerSeq = 0;
  var debuggerWorkerPingId = 0;
  var debuggerWorkerPingAt = 0;
  var debuggerTimeoutCount = 0;
  var debuggerConfirmPending = false;
  var debuggerWakePending = false;
  var debuggerCheckStartedAt = 0;
  var debuggerHiddenDuringCheck = false;
  var hiddenSince = 0;

  function nowMs() {
    try {
      if (window.performance && typeof window.performance.now === 'function') {
        return window.performance.now();
      }
    } catch (e) {}
    return Date.now();
  }

  function isTouchDevice() {
    try {
      return !!(
        (window.matchMedia && window.matchMedia('(pointer: coarse)').matches) ||
        (navigator.maxTouchPoints > 0 &&
          Math.min(screen.width || 9999, screen.height || 9999) < 900)
      );
    } catch (e) {
      return false;
    }
  }
  var touchDevice = isTouchDevice();
  var warningMode = window.__szabyDevtoolsMode === 'warning';
  var warningPath = '/biztonsagi-figyelmeztetes.html';
  var suppressWarningLoad = false;
  if (warningMode) {
    try {
      // A főoldalról átirányított első figyelmeztető-oldal betöltés nem
      // új próbálkozás: ugyanaz a nyitott DevTools okozta. A jelölést
      // egyszer használjuk el; újratöltés vagy újabb megnyitás már új
      // próbálkozásnak számít.
      suppressWarningLoad =
        sessionStorage.getItem('szaby_devtools_redirect_guard') === '1';
      sessionStorage.removeItem('szaby_devtools_redirect_guard');
    } catch (e) {}
  }

  function storedId(key) {
    try {
      var value = window.localStorage.getItem(key);
      return /^[A-Za-z0-9_-]{32,128}$/.test(value || '') ? value : null;
    } catch (e) {
      return null;
    }
  }

  function makeAttemptId() {
    var random = '';
    try {
      var bytes = new Uint8Array(18);
      window.crypto.getRandomValues(bytes);
      bytes.forEach(function (byte) {
        random += ('0' + byte.toString(16)).slice(-2);
      });
    } catch (e) {
      random = String(Date.now()) + String(Math.random()).slice(2);
    }
    return ('dt_' + Date.now().toString(36) + '_' + random).slice(0, 80);
  }

  function reportAttempt(source) {
    var sessionId = storedId('szaby_session_id');
    var deviceId = storedId('szaby_device_id');
    var headers = { 'Content-Type': 'application/json' };
    if (sessionId) headers['X-Szaby-Session'] = sessionId;
    if (deviceId) headers['X-Szaby-Device'] = deviceId;
    var request = fetch('/api/devtools-report-v1', {
      method: 'POST',
      credentials: 'same-origin',
      headers: headers,
      body: JSON.stringify({
        source: warningMode ? 'warning' : (source || 'guard'),
        page: window.location.pathname,
        attemptId: makeAttemptId(),
        sessionId: sessionId,
        deviceId: deviceId
      })
    }).then(function (response) {
      return response.json().catch(function () { return null; });
    }).catch(function () { return null; });
    var timeout = new Promise(function (resolve) {
      setTimeout(function () { resolve(null); }, 1800);
    });
    return Promise.race([request, timeout]);
  }

  function punish(source) {
    if (stopped) return;
    stopped = true;
    if (timer) clearTimeout(timer);
    timer = null;
    try {
      if (worker) worker.terminate();
    } catch (e) {}
    try {
      if (debuggerWorkerTimeout) clearTimeout(debuggerWorkerTimeout);
      if (debuggerWorker) debuggerWorker.terminate();
    } catch (e) {}

    if (warningMode && suppressWarningLoad) return;

    if (warningMode) {
      reportAttempt(source || 'warning').then(function (status) {
        try {
          if (typeof window.__szabyDevtoolsStatus === 'function') {
            window.__szabyDevtoolsStatus(status);
          }
        } catch (e) {}
      });
      return;
    }

    try {
      sessionStorage.setItem('szaby_devtools_redirect_guard', '1');
    } catch (e) {}
    try { document.documentElement.innerHTML = ''; } catch (e) {}
    try { document.documentElement.style.backgroundColor = 'black'; } catch (e) {}
    reportAttempt(source || 'guard').then(function (status) {
      var target = status && typeof status.redirect === 'string' &&
        status.redirect.charAt(0) === '/'
        ? status.redirect : warningPath;
      window.location.replace(target);
    });
  }

  // F12 / Ctrl+Shift+I/J/C és a dokkolt méretjel ugyanazt a számlálót
  // használja, mint a csatolt DevTools észlelése.
  window.__szabyDevtoolsAttempt = function (source) {
    punish(source || 'key');
  };

  function pruneEvents() {
    var cutoff = Date.now() - 10000;
    events = events.filter(function (event) { return event.at >= cutoff; });
  }

  function recordSignal(name, family, points) {
    if (stopped || !points || points <= 0) return;
    var at = Date.now();
    events = events.filter(function (event) { return event.name !== name; });
    events.push({ name: name, family: family, points: points, at: at });

    var state = familyCycles[family] || { count: 0, lastCycle: -1, lastAt: 0 };
    if (state.lastCycle !== cycleSeq) {
      state.count = (at - state.lastAt <= 5000) ? state.count + 1 : 1;
      state.lastCycle = cycleSeq;
      state.lastAt = at;
      familyCycles[family] = state;
    }
  }

  function currentScore() {
    pruneEvents();
    var total = 0;
    var getterTotal = 0;
    var timingTotal = 0;
    var decisive = 0;
    var families = {};
    events.forEach(function (event) {
      total += event.points;
      families[event.family] = true;
      if (event.family === 'getter') getterTotal += event.points;
      if (event.family === 'timing') timingTotal += event.points;
      if (event.points > decisive) decisive = event.points;
    });
    return {
      total: total,
      getterTotal: getterTotal,
      timingTotal: timingTotal,
      decisive: decisive,
      families: families,
      familyCount: Object.keys(families).length
    };
  }

  function shouldPunish() {
    var score = currentScore();
    if (score.decisive >= 90) return true;
    // Mobilon/Kiwiben a konzolcsapdák és az időzítés önmagukban téves
    // jelzést adhatnak lassú eszközön vagy alacsony akkumulátornál.
    // Érintős eszközön ezért csak debugger-megállás vagy debug-könyvtár
    // jele számíthat próbálkozásnak; a getter/timing csak kiegészítő jel.
    if (touchDevice && !score.families.debugger &&
        !score.families['debug-lib']) {
      return false;
    }
    if (score.total >= (touchDevice ? 80 : 70) && score.familyCount >= 2) {
      return true;
    }
    // Asztali gépen több külön konzolcsapda együtt már erős jel.
    if (!touchDevice && score.getterTotal >= 80) return true;
    if (!touchDevice && familyCycles.getter &&
        familyCycles.getter.count >= 3 && score.getterTotal >= 70) return true;
    if (!touchDevice && familyCycles.timing &&
        familyCycles.timing.count >= 3 && score.timingTotal >= 35) return true;
    if (familyCycles.debugger && familyCycles.debugger.count >= 2 &&
        score.total >= 55) return true;
    return false;
  }

  function evaluate() {
    if (!stopped && shouldPunish()) punish('guard');
    return stopped;
  }

  // --- Konzolcsapdák -----------------------------------------------------
  var trapCounts = {
    element: 0,
    tableReg: 0,
    logReg: 0,
    date: 0,
    fn: 0,
    formatter: 0
  };
  var trapElement = null;
  try {
    trapElement = document.createElement('div');
    Object.defineProperty(trapElement, 'id', {
      configurable: true,
      get: function () {
        trapCounts.element++;
        return 'szaby-devtools-probe';
      }
    });
  } catch (e) { trapElement = null; }

  var tableReg = /szaby-table-probe/;
  tableReg.toString = function () {
    trapCounts.tableReg++;
    return 'szaby-table-probe';
  };
  var logReg = /szaby-log-probe/;
  logReg.toString = function () {
    trapCounts.logReg++;
    return 'szaby-log-probe';
  };
  var trapDate = new Date(0);
  trapDate.toString = function () {
    trapCounts.date++;
    return '';
  };
  function trapFunction() {}
  trapFunction.toString = function () {
    trapCounts.fn++;
    return '';
  };
  var formatterProbe = { __szabyDevtoolsProbe: true };
  try {
    if (!Array.isArray(window.devtoolsFormatters)) {
      window.devtoolsFormatters = [];
    }
    window.devtoolsFormatters.push({
      header: function (obj) {
        if (obj && obj.__szabyDevtoolsProbe) trapCounts.formatter++;
        return null;
      },
      hasBody: function () { return false; }
    });
  } catch (e) {}

  function runGetterTraps() {
    if (!window.console) return;
    Object.keys(trapCounts).forEach(function (key) { trapCounts[key] = 0; });
    try { if (trapElement && console.log) console.log(trapElement); } catch (e) {}
    try { if (console.table) console.table({ dep: tableReg }); } catch (e) {}
    try { if (console.log) console.log(logReg); } catch (e) {}
    try { if (console.log) console.log(trapDate); } catch (e) {}
    try { if (console.log) console.log(trapFunction); } catch (e) {}
    try { if (console.log) console.log(formatterProbe); } catch (e) {}

    if (trapCounts.element > 0) recordSignal('element-id', 'getter', 45);
    if (trapCounts.tableReg > 0) recordSignal('table-reg-to-string', 'getter', 45);
    if (trapCounts.logReg > 0) recordSignal('reg-to-string', 'getter', 35);
    if (trapCounts.date >= 2) recordSignal('date-to-string', 'getter', 25);
    else if (trapCounts.date === 1) recordSignal('date-to-string', 'getter', 8);
    // Ez ismert mobilos téves jelforrás lehet, ezért önmagában sosem elég.
    if (trapCounts.fn >= 2) recordSignal('function-to-string', 'getter', 10);
    else if (trapCounts.fn === 1) recordSignal('function-to-string', 'getter', 3);
    if (trapCounts.formatter > 0) recordSignal('devtools-formatter', 'formatter', 90);
  }

  // --- Konzol időzítés ---------------------------------------------------
  var largeProbe = {};
  for (var i = 0; i < 72; i++) {
    largeProbe['szaby_' + i] = [i, 'x'.repeat(24), { value: i * 17 }];
  }
  var smallProbe = { a: 1 };

  function benchmarkConsole(arg, count) {
    var method = window.console && (console.debug || console.log);
    if (!method) return 0;
    var start = nowMs();
    for (var j = 0; j < count; j++) {
      try { method.call(console, arg); } catch (e) { break; }
    }
    return nowMs() - start;
  }

  function timingPoints(largeTime, smallTime, maxPoints) {
    var diff = largeTime - smallTime;
    var ratio = largeTime / Math.max(smallTime, 0.05);
    var points = 0;
    if (largeTime >= 8 && diff >= 6 && ratio >= 5) points = 50;
    else if (largeTime >= 5 && diff >= 3.5 && ratio >= 4) points = 42;
    else if (largeTime >= 3 && diff >= 2 && ratio >= 3) points = 32;
    else if (largeTime >= 2 && diff >= 1.2 && ratio >= 2.5) points = 20;
    // Háttérben lévő lapnál nagyobb a mérési zaj. A külön DevTools-lap
    // mellett az oldal háttérben van, ezért nem kapcsoljuk ki, csak
    // valamivel óvatosabban pontozzuk.
    try { if (document.hidden && points > 0) points = Math.max(0, points - 8); } catch (e) {}
    return Math.min(points, maxPoints);
  }

  function runConsoleTiming() {
    var largeTime;
    var smallTime;
    // A sorrend váltogatása csökkenti a bemelegedésből adódó torzítást.
    if (cycleSeq % 2 === 0) {
      largeTime = benchmarkConsole(largeProbe, 28);
      smallTime = benchmarkConsole(smallProbe, 28);
    } else {
      smallTime = benchmarkConsole(smallProbe, 28);
      largeTime = benchmarkConsole(largeProbe, 28);
    }
    recordSignal(
      'console-timing', 'timing', timingPoints(largeTime, smallTime, 50));
  }

  function ensureWorker() {
    if (worker || workerFailed) return worker;
    try {
      if (typeof Worker === 'undefined' || typeof Blob === 'undefined' ||
          !window.URL || typeof URL.createObjectURL !== 'function') {
        workerFailed = true;
        return null;
      }
      var script = [
        'var large={};',
        'for(var i=0;i<72;i++){large["szaby_"+i]=[i,"xxxxxxxxxxxxxxxxxxxxxxxx",{value:i*17}];}',
        'var small={a:1};',
        'function bench(arg){var start=performance.now();',
        'for(var j=0;j<28;j++){try{console.debug(arg);}catch(e){break;}}',
        'return performance.now()-start;}',
        'onmessage=function(){var largeTime=bench(large);var smallTime=bench(small);',
        'try{console.clear();}catch(e){}',
        'postMessage({largeTime:largeTime,smallTime:smallTime});};'
      ].join('');
      var url = URL.createObjectURL(new Blob([script], { type: 'text/javascript' }));
      worker = new Worker(url);
      try { URL.revokeObjectURL(url); } catch (e) {}
      worker.onmessage = function (event) {
        workerPending = false;
        if (!event || !event.data) return;
        recordSignal(
          'worker-console-timing', 'timing',
          timingPoints(event.data.largeTime || 0, event.data.smallTime || 0, 38));
        evaluate();
      };
      worker.onerror = function () {
        workerPending = false;
        workerFailed = true;
        try { worker.terminate(); } catch (e) {}
        worker = null;
      };
    } catch (e) {
      workerFailed = true;
      worker = null;
    }
    return worker;
  }

  function runWorkerTiming() {
    if (cycleSeq % 2 !== 0 || workerPending) return;
    var activeWorker = ensureWorker();
    if (!activeWorker) return;
    workerPending = true;
    try {
      activeWorker.postMessage({ cycle: cycleSeq });
      setTimeout(function () { workerPending = false; }, 2500);
    } catch (e) {
      workerPending = false;
      workerFailed = true;
    }
  }

  // --- Egyéb jelek -------------------------------------------------------
  function runDebugLibraryCheck() {
    try {
      if (window.eruda && window.eruda._devTools &&
          window.eruda._devTools._isShow) {
        recordSignal('eruda', 'debug-lib', 100);
        return;
      }
    } catch (e) {}
    try {
      var vConsole = document.getElementById('__vconsole');
      if (vConsole && vConsole.offsetParent !== null) {
        recordSignal('vconsole', 'debug-lib', 100);
      }
    } catch (e) {}
  }

  function runSizeCheck() {
    if (touchDevice) return;
    try {
      var widthGap = window.outerWidth - window.innerWidth;
      var heightGap = window.outerHeight - window.innerHeight;
      if (widthGap > 170 || heightGap > 170) {
        recordSignal('docked-size', 'size', 35);
      }
    } catch (e) {}
  }

  function controlLoopTime() {
    var start = nowMs();
    var sum = 0;
    for (var j = 0; j < 6000; j++) sum += (j % 17);
    if (sum === -1) window.__szabyGuardSink = sum;
    return nowMs() - start;
  }

  function ensureDebuggerWorker() {
    if (debuggerWorker || debuggerWorkerFailed) return debuggerWorker;
    try {
      if (typeof Worker === 'undefined' || typeof Blob === 'undefined' ||
          !window.URL || typeof URL.createObjectURL !== 'function') {
        debuggerWorkerFailed = true;
        return null;
      }
      var script = [
        'onmessage=function(event){var data=event.data||{};',
        'if(data.type==="ping"){postMessage({type:"pong",id:data.id});return;}',
        'if(data.type==="check"){debugger;',
        'postMessage({type:"done",id:data.id});}};'
      ].join('');
      var url = URL.createObjectURL(
        new Blob([script], { type: 'text/javascript' }));
      debuggerWorker = new Worker(url);
      try { URL.revokeObjectURL(url); } catch (e) {}
      debuggerWorkerReady = false;
      debuggerWorkerPingId = ++debuggerWorkerSeq;
      debuggerWorkerPingAt = Date.now();
      debuggerWorker.onmessage = function (event) {
        var data = event && event.data;
        if (!data) return;
        if (data.type === 'pong' && data.id === debuggerWorkerPingId) {
          var pingMs = Date.now() - debuggerWorkerPingAt;
          // Lassú bemelegítésnél a worker időzítése nem megbízható
          // bizonyíték. Ilyenkor a főszálas tartalék ellenőrzés marad.
          if (pingMs > 700 && !document.hidden) {
            debuggerWorkerFailed = true;
            try { debuggerWorker.terminate(); } catch (e) {}
            debuggerWorker = null;
            return;
          }
          debuggerWorkerReady = true;
          if (debuggerConfirmPending && !stopped) {
            debuggerConfirmPending = false;
            runDebuggerCheck(true);
          }
          return;
        }
        if (data.type === 'done' && debuggerWorkerPending &&
            data.id === debuggerWorkerSeq) {
          debuggerWorkerPending = false;
          debuggerTimeoutCount = 0;
          if (debuggerWorkerTimeout) clearTimeout(debuggerWorkerTimeout);
          debuggerWorkerTimeout = null;
        }
      };
      debuggerWorker.onerror = function () {
        debuggerWorkerPending = false;
        debuggerWorkerFailed = true;
        if (debuggerWorkerTimeout) clearTimeout(debuggerWorkerTimeout);
        debuggerWorkerTimeout = null;
        try { debuggerWorker.terminate(); } catch (e) {}
        debuggerWorker = null;
      };
      debuggerWorker.postMessage({ type: 'ping', id: debuggerWorkerPingId });
    } catch (e) {
      debuggerWorkerFailed = true;
      debuggerWorker = null;
    }
    return debuggerWorker;
  }

  function runMainDebuggerCheck() {
    // Tartalék, ha worker nem használható. Ez a fő oldalt megállíthatja
    // „Paused in debugger” állapotban, ezért csak worker hiányában fut.
    var busyTime = controlLoopTime();
    var start = nowMs();
    try {
      (function () {}).constructor('debugger')();
    } catch (e) {}
    var elapsed = nowMs() - start;
    var points = 0;
    if (touchDevice) {
      // Mobilon a főszálas tartalék csak hosszú, ismétlődő megállásnál
      // számít; lassú eszközön egy rövid akadozás nem bizonyíték.
      if (elapsed >= 1200 && busyTime <= 50) points = 60;
    } else {
      if (elapsed >= 1200) points = 100;
      else if (elapsed >= 450) points = 55;
      else if (elapsed >= 180) points = 30;
      if (busyTime > 50 && elapsed < 2500) points = Math.min(points, 35);
    }
    recordSignal('debugger-pause', 'debugger', points);
  }

  function runDebuggerCheck(force) {
    if (warningMode && suppressWarningLoad) return;
    var at = Date.now();
    // Hosszú ideig háttérben lévő lapot a böngésző lefagyaszthatja vagy
    // erősen lassíthatja. Ilyenkor nem számolunk worker-időtúllépést;
    // a lapra visszatérve azonnal ellenőrzünk.
    if (document.hidden && hiddenSince && at - hiddenSince > 45000) return;
    var score = currentScore();
    var suspicious = score.total >= 25;
    var periodic = at - startedAt >= 1700 && at - lastDebuggerAt >= 3500;
    var confirm = (suspicious || debuggerWakePending) &&
      at - lastDebuggerAt >= 1200;
    if (!force && !periodic && !confirm) return;

    var activeWorker = ensureDebuggerWorker();
    if (!activeWorker || debuggerWorkerFailed) {
      lastDebuggerAt = at;
      debuggerWakePending = false;
      runMainDebuggerCheck();
      return;
    }
    if (!debuggerWorkerReady || debuggerWorkerPending) return;
    if (controlLoopTime() > 60) return;

    lastDebuggerAt = at;
    debuggerWakePending = false;
    debuggerWorkerPending = true;
    debuggerCheckStartedAt = at;
    debuggerHiddenDuringCheck = !!document.hidden;
    var checkId = ++debuggerWorkerSeq;
    try {
      activeWorker.postMessage({ type: 'check', id: checkId });
    } catch (e) {
      debuggerWorkerPending = false;
      debuggerWorkerFailed = true;
      return;
    }
    // A debugger utasítás külön worker szálon fut. DevTools nélkül a
    // worker azonnal válaszol; csatolt DevTools esetén a worker megáll,
    // de a fő oldal nem fagy meg. Két egymás utáni időtúllépés kell a
    // próbálkozás számolásához, hogy egy lassú pillanat ne büntessen.
    debuggerWorkerTimeout = setTimeout(function () {
      debuggerWorkerTimeout = null;
      if (stopped || !debuggerWorkerPending ||
          checkId !== debuggerWorkerSeq) return;
      debuggerWorkerPending = false;
      var timeoutElapsed = Date.now() - debuggerCheckStartedAt;
      try { activeWorker.terminate(); } catch (e) {}
      if (debuggerWorker === activeWorker) debuggerWorker = null;
      debuggerWorkerReady = false;
      // Ha maga az időzítő is sokkal később futott le, vagy az oldal az
      // ellenőrzés közben háttérbe került, a böngésző lefagyása/lassítása
      // is okozhatta a worker válaszának elmaradását. Ez nem bizonyíték,
      // ezért nem számoljuk próbálkozásnak.
      if (timeoutElapsed > 1750 || document.hidden ||
          debuggerHiddenDuringCheck) {
        debuggerTimeoutCount = 0;
        debuggerConfirmPending = false;
        ensureDebuggerWorker();
        return;
      }
      debuggerTimeoutCount++;
      if (debuggerTimeoutCount >= 2) {
        recordSignal('worker-debugger-pause', 'debugger', 100);
        evaluate();
        return;
      }
      debuggerConfirmPending = true;
      if (!ensureDebuggerWorker() || debuggerWorkerFailed) {
        debuggerConfirmPending = false;
        runMainDebuggerCheck();
        evaluate();
      }
    }, 1100);
  }

  function clearConsole() {
    try { if (window.console && console.clear) console.clear(); } catch (e) {}
  }

  function schedule(delay) {
    if (stopped) return;
    if (timer) clearTimeout(timer);
    scheduledFor = Date.now() + delay;
    timer = setTimeout(runCycle, delay);
  }

  function runCycle() {
    if (stopped) return;
    if (warningMode && suppressWarningLoad) {
      stopped = true;
      return;
    }
    timer = null;
    cycleSeq++;
    lastCycleAt = Date.now();
    try { runDebugLibraryCheck(); } catch (e) {}
    try { runGetterTraps(); } catch (e) {}
    if (evaluate()) return;
    try { runConsoleTiming(); } catch (e) {}
    try { runWorkerTiming(); } catch (e) {}
    try { runSizeCheck(); } catch (e) {}
    clearConsole();
    if (evaluate()) return;
    try { runDebuggerCheck(); } catch (e) {}
    clearConsole();
    if (evaluate()) return;

    var age = Date.now() - startedAt;
    schedule(age < 30000 ? 1200 : 2500);
  }

  function wakeSoon() {
    if (stopped) return;
    debuggerWakePending = true;
    if (Date.now() - lastCycleAt < 900) {
      schedule(250);
      return;
    }
    schedule(250);
  }

  try {
    if (document.hidden) hiddenSince = Date.now();
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        hiddenSince = Date.now();
        if (debuggerWorkerPending) debuggerHiddenDuringCheck = true;
      } else {
        hiddenSince = 0;
        wakeSoon();
      }
    });
  } catch (e) {}
  try { window.addEventListener('focus', wakeSoon); } catch (e) {}

  if (!(warningMode && suppressWarningLoad)) {
    ensureDebuggerWorker();
    schedule(650);
  }
})();
