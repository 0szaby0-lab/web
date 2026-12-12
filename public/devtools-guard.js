// SZABY DevTools guard.
//
// A böngésző nem ad hivatalos jelet arról, hogy a DevTools nyitva van,
// ezért több, egymástól független mellékhatást mérünk és csak megerősített
// jelzésre büntetünk. Így a külön lapon/ablakban, de ehhez az oldalhoz
// csatolt DevTools is észlelhető mobilon (például Kiwi Browserben), miközben
// egy sima mobilos megnyitás, a CDN hiba vagy egyetlen téves jel nem elég
// az átirányításhoz.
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

  function punish() {
    if (stopped) return;
    stopped = true;
    if (timer) clearTimeout(timer);
    timer = null;
    try {
      if (worker) worker.terminate();
    } catch (e) {}
    try {
      if (typeof window.__szabyDevtoolsPunish === 'function') {
        window.__szabyDevtoolsPunish('https://www.google.com');
        return;
      }
    } catch (e) {}
    try { sessionStorage.setItem('banned', 'true'); } catch (e) {}
    try { document.documentElement.innerHTML = ''; } catch (e) {}
    window.location.replace('https://www.google.com');
  }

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
      familyCount: Object.keys(families).length
    };
  }

  function shouldPunish() {
    var score = currentScore();
    if (score.decisive >= 90) return true;
    if (score.total >= (touchDevice ? 80 : 70) && score.familyCount >= 2) {
      return true;
    }
    // Asztali gépen több külön konzolcsapda együtt már erős jel. Mobilon
    // ehhez ismétlés vagy másik jelcsalád is kell a téves riasztás ellen.
    if (!touchDevice && score.getterTotal >= 80) return true;
    if (familyCycles.getter && familyCycles.getter.count >= 3 &&
        score.getterTotal >= 70) return true;
    if (familyCycles.timing && familyCycles.timing.count >= 3 &&
        score.timingTotal >= 35) return true;
    if (familyCycles.debugger && familyCycles.debugger.count >= 2 &&
        score.total >= 55) return true;
    return false;
  }

  function evaluate() {
    if (!stopped && shouldPunish()) punish();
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

  function runDebuggerCheck() {
    var at = Date.now();
    var score = currentScore();
    var suspicious = score.total >= 25;
    var periodic = at - startedAt >= 3200 && at - lastDebuggerAt >= 6500;
    var confirm = suspicious && at - lastDebuggerAt >= 2500;
    if (!periodic && !confirm) return;
    lastDebuggerAt = at;

    // Ha a fő szál eleve akadozik, egy hosszú megállás önmagában nem
    // bizonyíték. Ilyenkor csak gyenge pontot adunk, ismétlés kell.
    var busyTime = controlLoopTime();
    var start = nowMs();
    try {
      (function () {}).constructor('debugger')();
    } catch (e) {}
    var elapsed = nowMs() - start;
    var points = 0;
    if (elapsed >= 1200) points = 100;
    else if (elapsed >= 450) points = 55;
    else if (elapsed >= 180) points = 30;
    if (busyTime > 50 && elapsed < 2500) points = Math.min(points, 35);
    recordSignal('debugger-pause', 'debugger', points);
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
    if (Date.now() - lastCycleAt < 900) return;
    schedule(250);
  }

  try {
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) wakeSoon();
    });
  } catch (e) {}
  try { window.addEventListener('focus', wakeSoon); } catch (e) {}

  schedule(650);
})();
