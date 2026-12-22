// KVANT web console. Every page works without this file. It adds the theme switch, filtering as you
// type, rows that open on a click, the search box, live scan progress and link tracing on the
// exposure map. Requests go to this console only; nothing leaves the machine.
(function () {
  "use strict";
  var root = document.documentElement;
  var KEY = "kvant-theme";
  var each = function (list, fn) { Array.prototype.forEach.call(list, fn); };

  function current() {
    return root.getAttribute("data-theme") ||
      (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  }
  try {
    var saved = window.localStorage.getItem(KEY);
    if (saved === "light" || saved === "dark") { root.setAttribute("data-theme", saved); }
  } catch (e) { /* storage may be off; the system setting still applies */ }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = text; }
    return n;
  }

  function theme() {
    var toggle = document.querySelector("[data-theme-toggle]");
    if (!toggle) { return; }
    var lab = toggle.querySelector("[data-theme-label]");
    var label = function () { lab.textContent = current() === "dark" ? "Light theme" : "Dark theme"; };
    label();
    toggle.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { window.localStorage.setItem(KEY, next); } catch (e) { /* not stored */ }
      label();
    });
  }

  function forms() {
    each(document.querySelectorAll("[data-autosubmit]"), function (c) {
      c.addEventListener("change", function () { c.form.submit(); });
    });
    each(document.querySelectorAll("[data-filter]"), function (input) {
      var table = document.querySelector(input.getAttribute("data-filter"));
      if (!table) { return; }
      var apply = function () {
        var q = input.value.toLowerCase();
        each(table.tBodies[0].rows, function (row) {
          row.classList.toggle("hidden", q !== "" && row.textContent.toLowerCase().indexOf(q) === -1);
        });
      };
      input.addEventListener("input", apply);
      apply();
    });
    each(document.querySelectorAll("tr[data-href]"), function (row) {
      row.addEventListener("click", function (ev) {
        if (ev.target.closest("a, button, input, select, summary")) { return; }
        if (window.getSelection && String(window.getSelection())) { return; }
        window.location.href = row.getAttribute("data-href");
      });
    });
    // one menu open at a time; a click elsewhere closes it
    document.addEventListener("click", function (ev) {
      each(document.querySelectorAll("details.menu[open]"), function (m) {
        if (!m.contains(ev.target)) { m.removeAttribute("open"); }
      });
    });
  }

  function palette() {
    var dlg = document.querySelector("[data-palette]");
    if (!dlg || typeof dlg.showModal !== "function") { return; }
    var input = dlg.querySelector("input");
    var list = dlg.querySelector("ul");
    var items = null;
    var shown = [];
    var sel = 0;

    function draw() {
      var q = input.value.trim().toLowerCase();
      var words = q.split(/\s+/).filter(Boolean);
      shown = (items || []).filter(function (it) {
        var hay = (it.label + " " + (it.note || "") + " " + it.kind).toLowerCase();
        return words.every(function (w) { return hay.indexOf(w) !== -1; });
      }).slice(0, 40);
      sel = Math.min(sel, Math.max(0, shown.length - 1));
      list.textContent = "";
      if (!shown.length) {
        list.appendChild(el("li", "hint", items ? "Nothing matches." : "Loading."));
        return;
      }
      shown.forEach(function (it, i) {
        var li = el("li");
        var a = el("a", i === sel ? "sel" : "");
        a.href = it.href;
        a.appendChild(el("span", "kind", it.kind));
        a.appendChild(el("span", "lab", it.label));
        if (it.note) { a.appendChild(el("span", "nt" + (it.tone ? " tc t-" + it.tone : ""), it.note)); }
        li.appendChild(a);
        list.appendChild(li);
      });
      var cur = list.querySelector("a.sel");
      if (cur && cur.scrollIntoView) { cur.scrollIntoView({ block: "nearest" }); }
    }

    function open() {
      if (dlg.open) { return; }
      dlg.showModal();
      input.value = "";
      sel = 0;
      draw();
      input.focus();
      if (items === null) {
        fetch(dlg.getAttribute("data-index"), { credentials: "same-origin" })
          .then(function (r) { return r.json(); })
          .then(function (d) { items = d.items || []; draw(); })
          .catch(function () { items = []; draw(); });
      }
    }

    each(document.querySelectorAll("[data-palette-open]"), function (b) { b.addEventListener("click", open); });
    document.addEventListener("keydown", function (ev) {
      var typing = /^(INPUT|TEXTAREA|SELECT)$/.test((ev.target.tagName || ""));
      if ((ev.key === "k" && (ev.ctrlKey || ev.metaKey)) || (ev.key === "/" && !typing)) {
        ev.preventDefault();
        open();
      }
    });
    input.addEventListener("input", function () { sel = 0; draw(); });
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowDown") { sel = Math.min(sel + 1, shown.length - 1); draw(); ev.preventDefault(); }
      else if (ev.key === "ArrowUp") { sel = Math.max(sel - 1, 0); draw(); ev.preventDefault(); }
      else if (ev.key === "Enter" && shown[sel]) { window.location.href = shown[sel].href; ev.preventDefault(); }
    });
    dlg.addEventListener("click", function (ev) { if (ev.target === dlg) { dlg.close(); } });
  }

  function run() {
    var card = document.querySelector("[data-job]");
    if (!card) { return; }
    var id = card.getAttribute("data-job");
    var names = {};
    var tpl = document.querySelector("template[data-chips]");
    if (tpl && tpl.content) {
      each(tpl.content.querySelectorAll("[data-v]"), function (s) { names[s.getAttribute("data-v")] = s.textContent; });
    }
    var q = function (k) { return document.querySelector("[data-" + k + "]"); };
    var WORD = { running: "Scanning", done: "Finished", failed: "Failed" };

    function paint(j) {
      q("status").textContent = WORD[j.state] || j.state;
      q("done").textContent = j.done;
      q("total").textContent = j.total;
      q("elapsed").textContent = j.elapsed;
      q("sweep").className = "sweep " + j.state;
      q("progress").className = "progress " + j.state;
      q("log").textContent = (j.log || []).join("\n");
      q("nosteps").classList.toggle("hidden", j.steps.length > 0);
      var ul = q("steps");
      ul.textContent = "";
      j.steps.forEach(function (s) {
        var li = el("li", "v-" + (s.verdict || "unknown"));
        li.appendChild(el("span", s.state === "done" ? "okdot" : "spin"));
        var mid = el("span");
        mid.appendChild(el("span", "mono strong", s.key));
        mid.appendChild(document.createTextNode(" "));
        mid.appendChild(el("span", "muted", s.what));
        li.appendChild(mid);
        var v = el("span");
        if (s.verdict) { v.appendChild(el("span", "chip v-" + s.verdict, names[s.verdict] || s.verdict)); }
        li.appendChild(v);
        li.appendChild(el("span", "mono faint", s.ms === null || s.ms === undefined ? "" : s.ms + " ms"));
        ul.appendChild(li);
      });
      if (j.error) {
        var e = q("error");
        e.textContent = j.error;
        e.classList.remove("hidden");
      }
      if (j.state === "done" && j.scan_id) {
        var box = q("result");
        box.textContent = "";
        var a = el("a", "btn primary", "Open the result");
        a.href = "/?scan=" + j.scan_id;
        box.appendChild(a);
      }
    }

    function poll() {
      fetch("/api/job?id=" + encodeURIComponent(id), { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          if (j.error && !j.state) { return; }
          paint(j);
          if (j.state === "running") { window.setTimeout(poll, 600); }
          else if (j.state === "done" && j.scan_id) {
            window.setTimeout(function () { window.location.href = "/?scan=" + j.scan_id; }, 1400);
          }
        })
        .catch(function () { window.setTimeout(poll, 2000); });
    }
    if (card.getAttribute("data-state") === "running") { poll(); }
  }

  function map() {
    var svg = document.querySelector("svg.xmap");
    if (!svg) { return; }
    var trace = function (id, on) {
      svg.classList.toggle("dim", on);
      each(svg.querySelectorAll('[data-a="' + id + '"]'), function (n) { n.classList.toggle("hot", on); });
    };
    each(svg.querySelectorAll(".xmap-asset"), function (g) {
      var id = g.getAttribute("data-a");
      g.addEventListener("mouseenter", function () { trace(id, true); });
      g.addEventListener("mouseleave", function () { trace(id, false); });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    theme(); forms(); palette(); run(); map();
  });
})();
