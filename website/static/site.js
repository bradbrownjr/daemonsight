// The theme, set before the page is drawn, and the search on the "Fix common problems" page. Nothing is sent anywhere.
(function () {
  var root = document.documentElement, dark = matchMedia("(prefers-color-scheme: dark)"), saved = null;
  try { saved = localStorage.getItem("theme"); } catch (e) { /* no storage: the system's choice */ }
  function set(t) { root.setAttribute("data-theme", t); }
  set(saved || (dark.matches ? "dark" : "light"));
  document.addEventListener("DOMContentLoaded", function () {
    document.getElementById("theme").addEventListener("click", function () {
      var t = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      set(t);
      try { localStorage.setItem("theme", t); } catch (e) { /* it holds for this page */ }
    });
    var form = document.getElementById("find");
    if (!form) return;
    form.hidden = false;
    var list = document.getElementById("fixes"), all = Array.prototype.slice.call(list.children), told = document.getElementById("found"), often = {};
    all.forEach(function (li) { li.about = li.textContent.toLowerCase(); li.words = li.getAttribute("data-words").split(" "); li.words.forEach(function (w) { often[w] = (often[w] || 0) + 1; }); });
    function look() {
      var asked = (form.q.value.toLowerCase().match(/[a-z][a-z_]{2,}|\b[45]\d\d\b/g) || []).filter(function (w, i, a) { return a.indexOf(w) === i; });
      var hits = all.map(function (li, i) {
        // A word that is on few pages says more than one that is on many, and one in the title or summary counts twice. The last word may still be being typed.
        var score = 0;
        asked.forEach(function (w) { li.words.forEach(function (x) { if (x === w || (asked.length < 4 && w.length > 2 && x.indexOf(w) === 0)) score += (li.about.indexOf(x) < 0 ? 1 : 2) / often[x]; }); });
        return { li: li, i: i, score: score };
      });
      hits.sort(function (a, b) { return b.score - a.score || a.i - b.i; });
      var best = hits[0].score, some = asked.length && best > 0;
      hits.forEach(function (h) { h.li.hidden = some && h.score < best / 3; list.appendChild(h.li); });
      told.textContent = !asked.length ? "" : some ? "" : "No page has these words. DaemonSight itself offers a web search for such a message.";
    }
    form.q.addEventListener("input", look);
    form.addEventListener("submit", function (e) { e.preventDefault(); });
    look();
  });
})();
