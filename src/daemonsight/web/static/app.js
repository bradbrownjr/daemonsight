// DaemonSight page tools: column sorting, a row filter, "hide empty
// sections" and the account menu. No dependencies; served from 'self' under the CSP.
//
// Markup it reads:
//   [data-section]          a card the filter and "hide empty" act on
//   [data-section][data-empty]  the card has no data from its source
//   [data-row]              a row or list item the filter can hide
//   table[data-table=key]   a sortable table; key names its saved sort
//   th[data-sort=num|text]  a sortable column
//   td[data-v]              raw value to sort by instead of the cell text
//   [data-status-filter]    a card whose rows carry data-status (unexpected, accepted, changed, expected);
//                           its [data-status-mode] buttons pick "all" or "attention" (Unexpected and Changed)
//
// Sort order, the hide-empty switch and the findings filter are saved in localStorage. All of it
// is applied again after every HTMX refresh.
(function () {
  "use strict";

  var store = {
    get: function (key) {
      try { return JSON.parse(window.localStorage.getItem("daemonsight:" + key)); } catch (e) { return null; }
    },
    set: function (key, value) {
      try { window.localStorage.setItem("daemonsight:" + key, JSON.stringify(value)); } catch (e) { /* private mode */ }
    }
  };
  var collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  var sorts = store.get("sort") || {};
  var filterInput, hideEmptySwitch;

  function each(list, fn) { Array.prototype.forEach.call(list, fn); }

  function cellValue(row, col, numeric) {
    var cell = row.cells[col];
    if (!cell) return null;
    var raw = cell.hasAttribute("data-v") ? cell.getAttribute("data-v") : cell.textContent.trim();
    if (raw === "" || raw === "—") return null;
    if (!numeric) return raw;
    var n = parseFloat(raw);
    return isNaN(n) ? null : n;
  }

  function addSortButtons(table) {
    each(table.querySelectorAll("th[data-sort]"), function (th) {
      if (th.querySelector(".ds-sort")) return;
      var button = document.createElement("button");
      button.type = "button";
      button.className = "ds-sort";
      while (th.firstChild) button.appendChild(th.firstChild);
      th.appendChild(button);
    });
  }

  function sortTable(table) {
    var key = table.getAttribute("data-table");
    var head = table.tHead && table.tHead.rows[0];
    if (!table.tBodies.length || !head) return;
    var state = sorts[key];
    var col = state ? state.col : -1;
    each(head.cells, function (th, i) {
      if (!th.hasAttribute("data-sort")) return;
      th.setAttribute("aria-sort", i === col ? (state.dir > 0 ? "ascending" : "descending") : "none");
    });
    var numeric = col >= 0 && head.cells[col] && head.cells[col].getAttribute("data-sort") === "num";
    // A table may hold several bodies (the containers, one per folder): each is sorted on its own, so a folder
    // heading stays above its rows.
    each(table.tBodies, function (body) { sortBody(body, col, state, numeric); });
  }

  function sortBody(body, col, state, numeric) {
    var rows = Array.prototype.filter.call(body.rows, function (r) { return r.hasAttribute("data-row"); });
    // Remember the server's order so "unsorted" can restore it.
    each(rows, function (r, i) { if (!r.hasAttribute("data-i")) r.setAttribute("data-i", String(i)); });
    rows.sort(function (a, b) {
      if (col >= 0) {
        var va = cellValue(a, col, numeric), vb = cellValue(b, col, numeric);
        if (va === null && vb !== null) return 1;   // blanks last either way
        if (vb === null && va !== null) return -1;
        if (va !== null && vb !== null) {
          var c = numeric ? va - vb : collator.compare(va, vb);
          if (c) return c * state.dir;
        }
      }
      return Number(a.getAttribute("data-i")) - Number(b.getAttribute("data-i"));
    });
    each(rows, function (r) { body.appendChild(r); });
  }

  function onSortClick(event) {
    var button = event.target.closest(".ds-sort");
    if (!button) return;
    var th = button.closest("th");
    var table = th.closest("table[data-table]");
    if (!table) return;
    var key = table.getAttribute("data-table");
    var col = th.cellIndex;
    // Numbers start largest first, text starts A to Z; the third click clears.
    var first = th.getAttribute("data-sort") === "num" ? -1 : 1;
    var state = sorts[key];
    if (!state || state.col !== col) sorts[key] = { col: col, dir: first };
    else if (state.dir === first) sorts[key] = { col: col, dir: -first };
    else delete sorts[key];
    store.set("sort", sorts);
    sortTable(table);
  }

  // A row's searchable text, without the hidden source panel inside it.
  function rowText(row) {
    if (row._dsText === undefined) {
      var copy = row.cloneNode(true);
      each(copy.querySelectorAll("[popover]"), function (p) { p.remove(); });
      row._dsText = copy.textContent.toLowerCase();
    }
    return row._dsText;
  }

  function popoverOpen() {
    try { return document.querySelector(":popover-open") !== null; } catch (e) { return false; }
  }

  // Copy the text next to a button (.ds-copy-text), or, with data-copy-from,
  // the text of the element with that id (a textarea). navigator.clipboard
  // is available only in secure contexts (HTTPS):
  // https://developer.mozilla.org/en-US/docs/Web/API/Clipboard/writeText
  // On plain HTTP it selects the text and tries the old copy command instead.
  function copyText(button) {
    var fromId = button.getAttribute("data-copy-from");
    var code = fromId ? document.getElementById(fromId) : button.parentNode.querySelector(".ds-copy-text");
    if (!code) return;
    var text = fromId ? code.value : code.textContent;
    var label = button.getAttribute("data-label-orig") || button.textContent;
    button.setAttribute("data-label-orig", label);
    var done = function () {
      button.textContent = "Copied";
      setTimeout(function () { button.textContent = label; }, 1500);
    };
    var fallback = function () {
      if (fromId) {
        code.select();
      } else {
        var range = document.createRange();
        range.selectNodeContents(code);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
      try { if (document.execCommand("copy")) { done(); return; } } catch (e) { /* not allowed */ }
      button.textContent = "Selected";
      setTimeout(function () { button.textContent = label; }, 1500);
    };
    if (window.isSecureContext && navigator.clipboard) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
  }

  function applyFilter() {
    var terms = filterInput ? filterInput.value.toLowerCase().split(/\s+/).filter(Boolean) : [];
    each(document.querySelectorAll("[data-section]"), function (section) {
      var rows = section.querySelectorAll("[data-row]:not(.ds-status-hidden)");
      var shown = 0;
      each(rows, function (row) {
        var text = rowText(row);
        var match = terms.every(function (t) { return text.indexOf(t) !== -1; });
        row.classList.toggle("ds-filtered", !match);
        if (match) shown += 1;
      });
      var noMatch = terms.length > 0 && rows.length > 0 && shown === 0;
      section.toggleAttribute("data-nomatch", noMatch);
      // A folder heading goes when the filter hides every row under it.
      each(section.querySelectorAll("tbody[data-group]"), function (body) {
        var visible = body.querySelectorAll("[data-row]:not(.ds-filtered)").length;
        each(body.querySelectorAll(".ds-group-head"), function (h) { h.classList.toggle("ds-filtered", visible === 0 && terms.length > 0); });
      });
      var count = section.querySelector(".ds-shown");
      if (count) count.textContent = terms.length && rows.length ? shown + " match · " : "";
    });
  }

  // "All" lists every finding, accepted ones included; "attention" hides the
  // ones that don't need any (Accepted, Expected). Saved; applied again after each refresh.
  function statusMode() { return store.get("findingsFilter") === "attention" ? "attention" : "all"; }

  function applyStatusFilter() {
    var mode = statusMode();
    each(document.querySelectorAll("[data-status-filter]"), function (section) {
      var rows = section.querySelectorAll("[data-row][data-status]");
      var hidden = 0;
      each(rows, function (row) {
        var st = row.getAttribute("data-status");
        var hide = mode === "attention" && st !== "unexpected" && st !== "changed";
        row.classList.toggle("ds-status-hidden", hide);
        if (hide) hidden += 1;
      });
      section.toggleAttribute("data-status-empty", rows.length > 0 && hidden === rows.length);
      each(section.querySelectorAll("[data-status-mode]"), function (b) {
        var on = b.getAttribute("data-status-mode") === mode;
        b.setAttribute("aria-pressed", on ? "true" : "false");
        b.classList.toggle("active", on);
      });
    });
  }

  function setHideEmpty(on) {
    document.documentElement.classList.toggle("ds-hide-empty", on);
    if (hideEmptySwitch) hideEmptySwitch.checked = on;
  }

  // The server writes UTC. Show a log line's time as the reader's clock does, with the UTC time in the tooltip.
  function localTimes() {
    each(document.querySelectorAll("time[data-ds-local]"), function (t) {
      var d = new Date(t.getAttribute("datetime"));
      t.removeAttribute("data-ds-local");
      if (isNaN(d)) return;
      function two(n) { return (n < 10 ? "0" : "") + n; }
      t.title = t.textContent;
      t.textContent = d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate()) + " " + two(d.getHours()) + ":" + two(d.getMinutes()) + ":" + two(d.getSeconds());
    });
    each(document.querySelectorAll("time[data-ds-clock]"), function (t) {
      var d = new Date(t.getAttribute("datetime")), today = d.toDateString() === new Date().toDateString();
      t.removeAttribute("data-ds-clock");
      t.title = t.textContent;
      t.textContent = d.toLocaleString(undefined, today ? { hour: "numeric", minute: "2-digit" } : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
    });
    each(document.querySelectorAll("time[data-ds-until]"), function (t) {
      var a = new Date(t.getAttribute("datetime")), b = new Date(t.getAttribute("data-ds-until"));
      t.removeAttribute("data-ds-until");
      t.title = t.textContent;
      t.textContent = timeSpan(a, b);
    });
    each(document.querySelectorAll("text[data-ds-tick]"), function (t) {
      var d = new Date(t.getAttribute("data-ds-at")), day = t.getAttribute("data-ds-tick") === "day" || (d.getHours() === 0 && d.getMinutes() === 0);
      t.removeAttribute("data-ds-tick");
      t.textContent = day ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
        : d.toLocaleTimeString(undefined, d.getMinutes() ? { hour: "numeric", minute: "2-digit" } : { hour: "numeric" });
    });
  }

  function timeSpan(a, b) {
    var f = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
    return f.formatRange ? f.formatRange(a, b) : f.format(a) + " to " + f.format(b);
  }

  // Charts. Every bar is a link to its own time, so they work without this. Here come the numbers under the pointer, one tab stop
  // for each chart with the arrow keys inside it, and dragging across several bars with a mouse or pen.
  var chartOver = false, chartDrag = null;
  function chartBars(figure) { return figure.querySelectorAll(".ds-bar"); }
  function chartMark(from, to, cls) {
    each(document.querySelectorAll(".ds-chart"), function (f) {
      each(chartBars(f), function (b, i) { b.classList.toggle(cls, from !== null && i >= Math.min(from, to) && i <= Math.max(from, to)); });
    });
  }
  function chartTip(figure, from, to) {
    var tip = figure.querySelector(".ds-chart-tip"), bars = chartBars(figure), other = document.querySelectorAll(".ds-chart");
    if (from === null) { if (tip) tip.remove(); return; }
    if (!tip) { tip = document.createElement("div"); tip.className = "ds-chart-tip"; figure.appendChild(tip); }
    var lo = Math.min(from, to), hi = Math.max(from, to), n = 0, bad = 0, unit = figure.getAttribute("data-ds-unit");
    for (var i = lo; i <= hi; i++) {
      n += Number(bars[i].getAttribute("data-n").replace(/,/g, ""));
      bad += Number(bars[i].getAttribute("data-bad").replace(/,/g, ""));
    }
    // The second chart's bars are the errors themselves. The first chart has both numbers.
    if (!unit && other.length > 1) { n = 0; for (i = lo; i <= hi; i++) n += Number(chartBars(other[0])[i].getAttribute("data-n").replace(/,/g, "")); }
    tip.textContent = "";
    var said;
    if (unit) {                                  // the History page: whole days on the hub's clock, and a count of its own
      if (figure.hasAttribute("data-ds-last")) n = Number(bars[hi].getAttribute("data-n").replace(/,/g, ""));
      var a0 = bars[lo].getAttribute("data-day"), b0 = bars[hi].getAttribute("data-day");
      said = [lo === hi ? a0 : a0.split(" to ")[0] + " to " + b0.split(" to ").pop(), n.toLocaleString() + " " + unit.split("|")[n === 1 ? 0 : 1]];
    } else said = [timeSpan(new Date(bars[lo].getAttribute("data-a") * 1000), new Date(bars[hi].getAttribute("data-b") * 1000)),
      n === bad && bad ? "" : n.toLocaleString() + (n === 1 ? " line" : " lines"), bad ? bad.toLocaleString() + (bad === 1 ? " error or warning" : " errors and warnings") : ""];
    said.forEach(function (text, k) {
      if (!text) return;
      var row = document.createElement(k === 1 ? "strong" : "div");
      row.textContent = text;
      tip.appendChild(row);
    });
    var box = figure.getBoundingClientRect(), a = bars[lo].getBoundingClientRect(), b = bars[hi].getBoundingClientRect();
    var left = b.right - box.left + 8;
    if (left + tip.offsetWidth > box.width) left = a.left - box.left - tip.offsetWidth - 8;
    tip.style.left = Math.max(0, left) + "px";
  }
  function chartAt(figure, x) {
    var plot = figure.querySelector(".ds-chart-plot").getBoundingClientRect(), n = chartBars(figure).length;
    return Math.max(0, Math.min(n - 1, Math.floor((x - plot.left) * n / plot.width)));
  }
  function chartLeave(figure) { chartOver = false; chartMark(null, null, "ds-bar-on"); chartTip(figure, null); }
  function initCharts() {
    each(document.querySelectorAll(".ds-chart:not([data-ds-ready]):not([data-ds-use])"), function (figure) {
      figure.setAttribute("data-ds-ready", "");
      var plot = figure.querySelector(".ds-chart-plot"), links = figure.querySelectorAll("a.ds-bar");
      each(links, function (a, i) { a.setAttribute("tabindex", i === links.length - 1 ? "0" : "-1"); });
      plot.addEventListener("pointermove", function (e) {
        var i = chartAt(figure, e.clientX);
        if (chartDrag) { if (chartDrag.figure !== figure) return; chartDrag.to = i; chartMark(chartDrag.from, i, "ds-bar-sel"); chartTip(figure, chartDrag.from, i); return; }
        chartOver = true;
        chartMark(i, i, "ds-bar-on");
        chartTip(figure, i, i);
      });
      plot.addEventListener("pointerleave", function () { if (!chartDrag) chartLeave(figure); });
      plot.addEventListener("dragstart", function (e) { e.preventDefault(); });
      plot.addEventListener("pointerdown", function (e) {
        if (e.button !== 0 || e.pointerType === "touch" || e.ctrlKey || e.metaKey || e.shiftKey) return;
        var i = chartAt(figure, e.clientX);
        chartDrag = { figure: figure, from: i, to: i };
      });
      plot.addEventListener("focusin", function (e) {
        var a = e.target.closest("a.ds-bar"), i = Array.prototype.indexOf.call(chartBars(figure), a);
        if (!a || !a.matches(":focus-visible")) return;
        chartMark(i, i, "ds-bar-on");
        chartTip(figure, i, i);
      });
      plot.addEventListener("focusout", function () { if (!chartDrag) chartLeave(figure); });
      plot.addEventListener("keydown", function (e) {
        var here = Array.prototype.indexOf.call(links, e.target.closest("a.ds-bar"));
        var to = { ArrowLeft: here - 1, ArrowRight: here + 1, Home: 0, End: links.length - 1 }[e.key];
        if (here < 0 || to === undefined || !links[to]) return;
        e.preventDefault();
        links[here].setAttribute("tabindex", "-1");
        links[to].setAttribute("tabindex", "0");
        links[to].focus();
      });
    });
  }
  document.addEventListener("pointerup", function () {
    var d = chartDrag;
    if (!d) return;
    chartDrag = null;
    chartMark(null, null, "ds-bar-sel");
    if (d.from === d.to) return;                 // one bar: its own link
    var bars = chartBars(d.figure), lo = Math.min(d.from, d.to), hi = Math.max(d.from, d.to);
    window.location.href = d.figure.getAttribute("data-ds-chart").replace("WINDOW", bars[lo].getAttribute("data-a") + "-" + bars[hi].getAttribute("data-b"));
  });
  document.addEventListener("pointercancel", function () { if (chartDrag) { chartMark(null, null, "ds-bar-sel"); chartLeave(chartDrag.figure); chartDrag = null; } });
  // The Usage page: lines instead of bars. The same time is marked on every chart, a drag zooms in, and the arrow keys move along.
  function initUse() {
    var card = document.querySelector("[data-ds-edges]:not([data-ds-ready])");
    if (!card) return;
    card.setAttribute("data-ds-ready", "");
    var edges = JSON.parse(card.getAttribute("data-ds-edges")), n = edges.length - 1, NS = "http://www.w3.org/2000/svg", drag = null;
    var figures = Array.prototype.map.call(card.querySelectorAll("[data-ds-use]"), function (f) {
      var plot = f.querySelector(".ds-use"), at = document.createElementNS(NS, "line"), box = document.createElementNS(NS, "rect");
      at.setAttribute("class", "ds-use-now"); at.setAttribute("y1", 6); at.setAttribute("y2", 126);
      box.setAttribute("class", "ds-use-sel"); box.setAttribute("y", 6); box.setAttribute("height", 120);
      at.setAttribute("visibility", "hidden"); box.setAttribute("visibility", "hidden");
      plot.appendChild(box); plot.appendChild(at);
      plot.setAttribute("tabindex", "0");
      return { figure: f, plot: plot, at: at, box: box, unit: f.getAttribute("data-ds-use"), points: JSON.parse(f.getAttribute("data-ds-points")), i: n - 1 };
    });
    function amount(v, unit) {
      if (unit === "pct") return (v < 10 ? v.toFixed(1) : Math.round(v)) + "%";
      return v >= 1e9 ? (v / 1e9).toFixed(1) + " Gbit/s" : v >= 1e6 ? (v / 1e6).toFixed(1) + " Mbit/s" : v >= 1e3 ? (v / 1e3).toFixed(1) + " kbit/s" : Math.round(v) + " bit/s";
    }
    function clear() {
      each(figures, function (g) {
        var tip = g.figure.querySelector(".ds-chart-tip");
        if (tip) tip.remove();
        g.at.setAttribute("visibility", "hidden"); g.box.setAttribute("visibility", "hidden");
      });
    }
    function show(g, i, from) {
      var lo = from === undefined ? i : Math.min(i, from), hi = from === undefined ? i : Math.max(i, from), p = g.points[i];
      g.i = i;
      each(figures, function (o) {
        o.at.setAttribute("visibility", "visible");
        o.at.setAttribute("x1", (i + 0.5) * 100 / n + "%"); o.at.setAttribute("x2", (i + 0.5) * 100 / n + "%");
        o.box.setAttribute("visibility", from === undefined ? "hidden" : "visible");
        o.box.setAttribute("x", lo * 100 / n + "%"); o.box.setAttribute("width", (hi - lo + 1) * 100 / n + "%");
      });
      var tip = g.figure.querySelector(".ds-chart-tip");
      if (!tip) { tip = document.createElement("div"); tip.className = "ds-chart-tip"; tip.setAttribute("role", "status"); g.figure.appendChild(tip); }
      tip.textContent = "";
      each([timeSpan(new Date(edges[lo] * 1000), new Date(edges[hi + 1] * 1000)), from !== undefined ? "" : p ? "average " + amount(p[0], g.unit) : "no figures", from === undefined && p ? "highest " + amount(p[1], g.unit) : ""], function (text, k) {
        if (!text) return;
        var row = document.createElement(k === 1 ? "strong" : "div");
        row.textContent = text;
        tip.appendChild(row);
      });
      var box = g.figure.getBoundingClientRect(), plot = g.plot.getBoundingClientRect(), x = plot.left - box.left + (i + 0.5) * plot.width / n, left = x + 10;
      if (left + tip.offsetWidth > box.width) left = x - tip.offsetWidth - 10;
      tip.style.left = Math.max(0, left) + "px";
    }
    function zoom(a, b) { window.location.href = card.getAttribute("data-ds-pattern").replace("WINDOW", edges[Math.min(a, b)] + "-" + edges[Math.max(a, b) + 1]); }
    each(figures, function (g) {
      function slot(e) { var r = g.plot.getBoundingClientRect(); return Math.max(0, Math.min(n - 1, Math.floor((e.clientX - r.left) * n / r.width))); }
      g.plot.addEventListener("pointermove", function (e) { if (drag && drag.g !== g) return; if (!drag) clear(); show(g, slot(e), drag ? drag.from : undefined); });
      g.plot.addEventListener("pointerleave", function (e) { if (!drag && e.pointerType !== "touch") clear(); });
      g.plot.addEventListener("pointerdown", function (e) {
        if (e.pointerType === "touch") { clear(); show(g, slot(e)); return; }
        if (e.button !== 0) return;
        e.preventDefault();
        drag = { g: g, from: slot(e) };
        g.plot.setPointerCapture(e.pointerId);
      });
      g.plot.addEventListener("pointerup", function (e) {
        var d = drag;
        drag = null;
        if (d && slot(e) !== d.from) zoom(d.from, slot(e)); else if (d) { clear(); show(g, slot(e)); }
      });
      g.plot.addEventListener("pointercancel", function () { drag = null; clear(); });
      g.plot.addEventListener("focus", function () { if (g.plot.matches(":focus-visible")) { clear(); show(g, g.i); } });
      g.plot.addEventListener("blur", clear);
      g.plot.addEventListener("keydown", function (e) {
        var to = { ArrowLeft: g.i - 1, ArrowRight: g.i + 1, Home: 0, End: n - 1 }[e.key];
        if (e.key === "Escape") { clear(); return; }
        if (to === undefined) return;
        e.preventDefault();
        clear();
        show(g, Math.max(0, Math.min(n - 1, to)));
      });
    });
  }

  function chartsHeld() {
    var all = document.getElementById("log-charts");
    return logPaused || document.hidden || chartOver || !!chartDrag || !!(all && all.contains(document.activeElement));
  }

  // The Logs page refreshes its lines. It waits while somebody pauses it, scrolls down, has a raw line open or selects text.
  var logPaused = false;
  function logReading() {
    var box = document.getElementById("log-box"), sel = window.getSelection && window.getSelection();
    return !!box && (box.scrollTop > 0 || !!box.querySelector("details[open]") || !!(sel && !sel.isCollapsed && box.contains(sel.anchorNode)));
  }
  function logHeld() { return logPaused || document.hidden || logReading(); }
  function logState() {
    var state = document.getElementById("log-state"), button = document.getElementById("log-pause");
    if (!state || !button) return;
    state.hidden = button.hidden = false;
    var text = logPaused ? "Paused" : !document.querySelector("#log-live[hx-get]") ? "Not refreshing" : logReading() ? "Waiting while you read" : "Live";
    if (state.textContent !== text) state.textContent = text;
    button.textContent = logPaused ? "Resume" : "Pause";
    button.setAttribute("aria-pressed", String(logPaused));
  }
  function initLog() {
    localTimes();
    initCharts();
    initUse();
    var button = document.getElementById("log-pause");
    if (!button) return;
    button.addEventListener("click", function () { logPaused = !logPaused; logState(); });
    ["scroll", "toggle"].forEach(function (name) { document.addEventListener(name, logState, true); });
    document.addEventListener("selectionchange", logState);
    logState();
  }

  function applyAll() {
    each(document.querySelectorAll("table[data-table]"), function (table) {
      addSortButtons(table);
      sortTable(table);
    });
    applyStatusFilter();
    applyFilter();
  }

  var phone = window.matchMedia("(max-width: 767.98px)");

  // Phone menu: the nav and the account panel (Settings, Theme, Hide empty sections, Log out).
  function initMenu() {
    var header = document.getElementById("ds-header");
    var button = document.getElementById("ds-menu-btn");
    if (!header || !button) return;
    function set(open, refocus) {
      header.classList.toggle("ds-menu-open", open);
      button.setAttribute("aria-expanded", open ? "true" : "false");
      if (!open && refocus) button.focus();
    }
    button.addEventListener("click", function () {
      set(button.getAttribute("aria-expanded") !== "true");
    });
    header.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && button.getAttribute("aria-expanded") === "true") {
        set(false, header.contains(document.activeElement) && document.activeElement !== button);
      }
    });
    header.addEventListener("click", function (e) {
      if (e.target.closest("nav a")) set(false);
    });
    phone.addEventListener("change", function () { set(false); });
  }

  // Account menu: put the panel under its button, and move focus into it, so the keyboard can reach the
  // items. Escape and a click outside close a popover natively, and focus goes back to the button:
  // https://developer.mozilla.org/en-US/docs/Web/API/HTMLElement/toggle_event
  // The chat in the corner. It stays open on the next page on a wide screen; on a phone it covers the page, so there it doesn't.
  function initChat() {
    var panel = document.getElementById("ds-chat"), inside = document.getElementById("ds-chat-in"), button = document.querySelector("[data-ds-chat=open]");
    if (!panel || !inside || !button || !window.htmx) return;
    function remember(on) { try { window.sessionStorage.setItem("daemonsight:chat", on ? "1" : ""); } catch (e) { /* private mode */ } }
    function set(on, quiet) {
      panel.hidden = !on;
      button.setAttribute("aria-expanded", on ? "true" : "false");
      document.documentElement.classList.toggle("ds-chat-on", on);
      remember(on);
      if (on) { panel.setAttribute("data-focus", quiet ? "" : "1"); window.htmx.trigger(inside, "ds-chat-open"); } else if (!quiet) button.focus();
    }
    button.addEventListener("click", function () { set(panel.hidden); });
    panel.addEventListener("click", function (e) { if (e.target.closest("[data-ds-chat=close]")) set(false); });
    panel.addEventListener("keydown", function (e) { if (e.key === "Escape") { e.stopPropagation(); set(false); } });
    document.body.addEventListener("htmx:afterSwap", function (e) {
      if (e.detail.target !== inside) return;
      var log = document.getElementById("ds-chat-log"), said = log && log.querySelectorAll(".ds-chat-me");
      // The newest question at the top, so that a long answer is read from its beginning.
      if (said && said.length) log.scrollTop = said[said.length - 1].offsetTop - log.offsetTop - 12;
      if (panel.getAttribute("data-focus") === "1") {
        var to = document.getElementById("ds-chat-ask") || document.getElementById("ds-chat-title");
        if (to) to.focus({ preventScroll: true });
      }
    });
    panel.addEventListener("submit", function () { panel.setAttribute("data-focus", "1"); });
    var was = "";
    try { was = window.sessionStorage.getItem("daemonsight:chat"); } catch (e) { /* private mode */ }
    if (was && !phone.matches) set(true, true); else remember(false);
  }

  function initAccount() {
    var pop = document.getElementById("ds-acct-pop");
    var button = document.getElementById("ds-acct-btn");
    if (!pop || !button || !pop.showPopover) return;
    pop.addEventListener("toggle", function (e) {
      if (e.newState !== "open") return;
      var r = button.getBoundingClientRect();
      pop.style.top = Math.round(r.bottom + 6) + "px";
      pop.style.right = Math.max(8, Math.round(document.documentElement.clientWidth - r.right)) + "px";
      var first = pop.querySelector("a[href], button, input");
      if (first) first.focus();
    });
  }

  // Section menus beside the nav tabs: put the panel under its tab and focus the first item. Escape and a
  // click outside close a popover natively. A link to a section of the page you are on scrolls there
  // itself, so it works when the address already has that hash too.
  // The active tab's menu (data-ds-sections="live") lists the cards on this page, in page order, so cards that
  // only some systems have are in it. Fewer than two cards: no chevron and no phone list. The registry items the
  // server rendered stay as they are without JavaScript.
  function cardLabel(title) {
    var t = "";
    each(title.childNodes, function (n) { if (n.nodeType === 3) t += n.nodeValue; });
    if (!t.trim()) { var c = title.cloneNode(true); each(c.querySelectorAll("button"), function (b) { b.remove(); }); t = c.textContent; }
    return t.replace(/\s+/g, " ").trim();
  }
  function liveSections() {
    var out = [];
    each(document.querySelectorAll("main section[id]"), function (sec) {
      var title = sec.querySelector(".card-title");
      if (!sec.classList.contains("card") || !title) return;
      var label = cardLabel(title);
      if (label) out.push({ id: sec.id, label: label });
    });
    return out;
  }
  function esc(s) { var d = document.createElement("div"); d.textContent = s; return d.innerHTML.replace(/"/g, "&quot;"); }
  function updateLiveMenus() {
    var live = document.querySelectorAll('[data-ds-sections="live"]');
    if (!live.length) return;
    var secs = liveSections();
    var tab = document.querySelector(".ds-tab > .nav-link.active");
    var path = tab ? new URL(tab.href, window.location.href).pathname : window.location.pathname;
    var few = secs.length < 2;
    var key = JSON.stringify(secs);
    each(live, function (el) {
      var inline = el.classList.contains("ds-sec-inline");
      var tgl = inline ? document.querySelector('[aria-controls="' + el.id + '"]') : null;
      // A phone list is also closed while its toggle says so; the toggle and the chevron go with "few".
      el.hidden = few || (inline && !!tgl && tgl.getAttribute("aria-expanded") !== "true");
      if (few) { if (el.matches("[popover]") && el.hidePopover) { try { el.hidePopover(); } catch (err) { /* closed */ } } return; }
      if (el.getAttribute("data-ds-built") === key) return;
      el.setAttribute("data-ds-built", key);
      if (el.classList.contains("ds-sec-btn") || el.classList.contains("ds-sec-tgl")) return;
      var html = secs.map(function (s) {
        var a = '<a class="' + (inline ? "" : "ds-acct-item ") + 'ds-sec-item" href="' + esc(path) + "#" + esc(s.id) + '">' + esc(s.label) + "</a>";
        return inline ? "<li>" + a + "</li>" : a;
      }).join("");
      el.innerHTML = html;
    });
    var li = document.querySelector(".ds-tab > .nav-link.active");
    if (li) li.parentNode.classList.toggle("ds-has-sec", !few);
  }

  // Phone menu: a toggle beside each page opens and closes that page's section list (the disclosure pattern:
  // aria-expanded on the button, the list hidden while closed).
  function initSectionToggles() {
    document.addEventListener("click", function (e) {
      var tgl = e.target.closest(".ds-sec-tgl");
      if (!tgl) return;
      var list = document.getElementById(tgl.getAttribute("aria-controls"));
      if (!list) return;
      var open = tgl.getAttribute("aria-expanded") !== "true";
      tgl.setAttribute("aria-expanded", open ? "true" : "false");
      list.hidden = !open;
    });
  }

  function initSectionMenus() {
    initSectionToggles();
    updateLiveMenus();
    document.body.addEventListener("htmx:afterSwap", updateLiveMenus);
    each(document.querySelectorAll(".ds-sec-pop"), function (pop) {
      pop.addEventListener("toggle", function (e) {
        if (e.newState !== "open") return;
        var tab = pop.closest(".ds-tab");
        var r = (tab || pop).getBoundingClientRect();
        var w = pop.offsetWidth;
        pop.style.top = Math.round(r.bottom + 4) + "px";
        pop.style.maxHeight = Math.max(160, window.innerHeight - Math.round(r.bottom + 4) - 12) + "px"; // long lists scroll
        pop.style.left = Math.max(8, Math.min(Math.round(r.left), document.documentElement.clientWidth - w - 8)) + "px";
        var first = pop.querySelector("a[href]");
        if (first) first.focus();
      });
    });
    document.addEventListener("click", function (e) {
      var link = e.target.closest("a.ds-sec-item");
      if (!link) return;
      var pop = link.closest("[popover]");
      if (pop && pop.hidePopover) { try { pop.hidePopover(); } catch (err) { /* already closed */ } }
      var url = new URL(link.href, window.location.href);
      if (url.pathname !== window.location.pathname || !url.hash || e.ctrlKey || e.metaKey || e.shiftKey) return;
      e.preventDefault();
      if (window.location.hash !== url.hash) window.history.pushState(null, "", url.hash);
      showTarget();
    });
  }

  document.documentElement.classList.add("ds-js");
  if (!Object.prototype.hasOwnProperty.call(HTMLElement.prototype, "popover")) {
    document.documentElement.classList.add("ds-no-popover");
  }
  setHideEmpty(store.get("hideEmpty") === true);

  // A finding links to its row, e.g. /exposure#port-2083-tcp. Saved sort
  // orders are applied after the browser has scrolled to the row, so scroll
  // again, clear a filter that hides it, and flash it once.
  function showTarget() {
    var id = decodeURIComponent(window.location.hash.slice(1));
    var el = id && document.getElementById(id);
    if (!el) return;
    if (el.classList.contains("ds-filtered") && filterInput) { filterInput.value = ""; applyFilter(); }
    // A card that "Hide empty sections" or the filter has hidden: show it for this visit (the saved switch is unchanged).
    if (!el.getClientRects().length) {
      if (filterInput && filterInput.value) { filterInput.value = ""; applyFilter(); }
      if (document.documentElement.classList.contains("ds-hide-empty")) setHideEmpty(false);
    }
    el.scrollIntoView({ block: el.tagName === "TR" ? "center" : "start" });
    el.classList.remove("ds-flash");
    void el.offsetWidth; // restart the animation
    el.classList.add("ds-flash");
  }

  // Dependent options: an element with data-ds-when="<control id>=<value>" shows only while that control has that
  // value (the Shodan key under Source). A checkbox has the value "on" while it is ticked (the Docker reader under
  // "Read images and volumes"). Several values may be listed with | (data-ds-when="mode=digest|both"). Without JavaScript it
  // always shows.
  function bindDependents() {
    document.querySelectorAll("[data-ds-when]").forEach(function (el) {
      var rule = el.getAttribute("data-ds-when").split("=");
      var select = document.getElementById(rule[0]);
      if (!select) return;
      var value = function () { return select.type === "checkbox" ? (select.checked ? "on" : "") : select.value; };
      var wanted = (rule[1] || "").split("|");
      var sync = function () { el.hidden = wanted.indexOf(value()) === -1; };
      select.addEventListener("change", sync);
      sync();
    });
  }

  // "What to do" steps are folded (details.ds-howto). Printing (the Report is made to be printed) opens the
  // folded ones and closes them again afterwards, so the paper has every step.
  var printOpened = [];
  window.addEventListener("beforeprint", function () {
    printOpened = [];
    document.querySelectorAll("details.ds-howto:not([open])").forEach(function (d) { d.open = true; printOpened.push(d); });
  });
  window.addEventListener("afterprint", function () {
    printOpened.forEach(function (d) { d.open = false; });
    printOpened = [];
  });

  document.addEventListener("DOMContentLoaded", function () {
    bindDependents();
    filterInput = document.getElementById("ds-filter");
    hideEmptySwitch = document.getElementById("ds-hide-empty");
    if (filterInput) {
      filterInput.addEventListener("input", applyFilter);
      filterInput.addEventListener("keydown", function (e) {
        if (e.key === "Escape") { filterInput.value = ""; applyFilter(); }
      });
    }
    if (hideEmptySwitch) {
      hideEmptySwitch.checked = document.documentElement.classList.contains("ds-hide-empty");
      hideEmptySwitch.addEventListener("change", function () {
        setHideEmpty(hideEmptySwitch.checked);
        store.set("hideEmpty", hideEmptySwitch.checked);
      });
    }
    // "/" jumps to the filter, as on GitHub.
    document.addEventListener("keydown", function (e) {
      if (e.key !== "/" || !filterInput || e.ctrlKey || e.metaKey || e.altKey) return;
      var t = e.target;
      if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
      e.preventDefault();
      filterInput.focus();
    });
    document.addEventListener("click", onSortClick);
    document.addEventListener("click", function (e) {
      var b = e.target.closest("[data-status-mode]");
      if (!b) return;
      store.set("findingsFilter", b.getAttribute("data-status-mode") === "attention" ? "attention" : "all");
      applyStatusFilter();
      applyFilter();
    });
    document.addEventListener("click", function (e) {
      var copy = e.target.closest(".ds-copy");
      if (copy) { copyText(copy); return; }
      // Following a link to another place closes the panel it was in.
      var link = e.target.closest(".ds-pop-link");
      var pop = link && link.closest("[popover]");
      if (pop && pop.hidePopover) { try { pop.hidePopover(); } catch (err) { /* already closed */ } }
    });
    // Hold the 30-second refresh while a panel, an accept form or a list being read (details.ds-hold) is open, or the
    // swap would close it.
    document.body.addEventListener("htmx:beforeRequest", function (e) {
      var elt = e.detail && e.detail.elt;
      if (elt && /every/.test(elt.getAttribute("hx-trigger") || "") &&
          (popoverOpen() || document.querySelector("details.ds-accept[open], details.ds-hold[open]") || (elt.id === "log-live" && logHeld()) ||
            (elt.id === "log-charts" && chartsHeld()))) e.preventDefault();
    });
    document.body.addEventListener("htmx:afterSettle", function () { applyAll(); localTimes(); initCharts(); initUse(); logState(); });
    initLog();
    initMenu();
    initAccount();
    initChat();
    initSectionMenus();
    window.addEventListener("hashchange", showTarget);
    applyAll();
    showTarget();
  });
}());
