// Real-world results page: sortable columns, text + category filter.
// The table comes from build_docs.py (rw_table) as a separate file.

// "Last scanned" notices (rw_updated): add local time, how long ago, and when
// the next hourly scan should land. Older than 2 hours means a run was missed.
(function () {
  document.querySelectorAll(".rw-updated").forEach(function (box) {
    var t = box.querySelector("time");
    var when = t && Date.parse(t.getAttribute("datetime"));
    if (!when) return;
    var mins = Math.floor((Date.now() - when) / 6e4);
    if (!(mins >= 0)) return;
    var ago = mins < 1 ? "just now"
      : mins < 60 ? mins + (mins === 1 ? " minute ago" : " minutes ago")
      : mins < 2880 ? Math.floor(mins / 60) + (mins < 120 ? " hour ago" : " hours ago")
      : Math.floor(mins / 1440) + " days ago";
    var local = new Date(when).toLocaleString(undefined, {
      dateStyle: "medium", timeStyle: "short",
    });
    box.querySelector(".rw-ago").textContent = " (" + local + " your time, " + ago + ")";
    var next = new Date(when + 36e5);
    if (next > Date.now()) {
      box.querySelector(".rw-next").textContent =
        " · next scan around " + next.toLocaleTimeString(undefined, { timeStyle: "short" });
    }
    if (mins > 120) box.classList.add("rw-stale");
  });
})();

(function () {
  var slot = document.getElementById("rw-table-slot");
  var q = document.getElementById("rw-q");
  var cat = document.getElementById("rw-cat");
  var count = document.getElementById("rw-count");
  if (!slot || !q || !cat) return;
  var table = null;
  var tbody = null;
  var rows = [];
  var co = "";
  var chip = document.getElementById("rw-co-chip");

  function key(tr, i) {
    var td = tr.cells[i];
    return td.hasAttribute("data-sort") ? td.getAttribute("data-sort") : td.textContent.trim();
  }

  function sortBy(th, i, type) {
    var dir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
    table.querySelectorAll("th").forEach(function (h) { h.setAttribute("aria-sort", "none"); });
    th.setAttribute("aria-sort", dir);
    var sign = dir === "ascending" ? 1 : -1;
    // Decorate with the original index so equal keys keep their order (stable).
    rows
      .map(function (tr, n) { return [tr, key(tr, i), n]; })
      .sort(function (a, b) {
        var c = type === "num" ? Number(a[1]) - Number(b[1]) : a[1].localeCompare(b[1]);
        return c * sign || a[2] - b[2];
      })
      .forEach(function (t) { tbody.appendChild(t[0]); });
    rows = Array.prototype.slice.call(tbody.rows);
  }

  function filter() {
    if (!table) return;
    var text = q.value.toLowerCase();
    var c = cat.value;
    var shown = 0;
    rows.forEach(function (tr) {
      var ok = (!c || tr.getAttribute("data-cat") === c) &&
        (!co || tr.getAttribute("data-co") === co) &&
        (!text || tr.textContent.toLowerCase().indexOf(text) !== -1);
      tr.hidden = !ok;
      shown += ok ? 1 : 0;
    });
    count.textContent = shown + " of " + rows.length;
  }

  function showCompany(name) {
    co = name;
    chip.hidden = !co;
    chip.textContent = co ? co + " \u00d7" : "";
    filter();
  }
  chip.addEventListener("click", function () { showCompany(""); });

  q.addEventListener("input", filter);
  cat.addEventListener("change", filter);
  // Clear button, also bound to Escape.
  var clear = document.getElementById("rw-q-clear");
  function syncClear() { clear.hidden = !q.value; }
  clear.addEventListener("click", function () {
    q.value = "";
    syncClear();
    filter();
    q.focus();
  });
  q.addEventListener("input", syncClear);
  q.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && q.value) clear.click();
  });
  // Category links filter the table and scroll to it. The theme scrolls
  // #R-body-inner, so the anchor alone doesn't move the page.
  var heading = document.getElementById("all-targets");
  document.querySelectorAll("[data-rw-cat]").forEach(function (a) {
    a.addEventListener("click", function (e) {
      e.preventDefault();
      cat.value = a.getAttribute("data-rw-cat");
      q.value = "";
      co = "";
      chip.hidden = true;
      syncClear();
      filter();
      (heading || slot).scrollIntoView({ behavior: "smooth", block: "start" });
      history.replaceState(null, "", "#all-targets");
    });
  });
  syncClear();

  // Same-origin file, escaped by build_docs.py. Pages caches every file for
  // 10 minutes, including this page and the versioned URL in data-src, so
  // revalidate the unversioned file to show a new scan as soon as it deploys.
  var src = slot.getAttribute("data-src");
  fetch(src.split("?")[0], { cache: "no-cache" })
    .then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.text();
    })
    .then(function (html) {
      slot.innerHTML = html;
      table = document.getElementById("rw-table");
      tbody = table.tBodies[0];
      rows = Array.prototype.slice.call(tbody.rows);
      table.querySelectorAll("th button").forEach(function (btn, i) {
        btn.addEventListener("click", function () {
          sortBy(btn.parentElement, i, btn.getAttribute("data-type"));
        });
      });
      tbody.addEventListener("click", function (e) {
        var b = e.target.closest("[data-rw-co]");
        if (b) showCompany(b.getAttribute("data-rw-co"));
      });
      filter();
    })
    .catch(function () {
      var link = document.createElement("a");
      link.href = src;
      link.textContent = "Open the targets table";
      slot.replaceChildren(document.createTextNode("Couldn't load the table. "), link);
    });
})();
