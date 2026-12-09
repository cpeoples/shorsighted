// Real-world results page: sortable columns, text + category filter.
// The table comes from build_docs.py (rw_table) as a separate file.

// "Last scanned" notices (rw_updated): add local time and how long ago.
// Older than 2 hours means a run was missed or is still queued.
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
    if (mins > 120) box.classList.add("rw-stale");
  });
})();

(function () {
  var slot = document.getElementById("rw-table-slot");
  var q = document.getElementById("rw-q");
  var cat = document.getElementById("rw-cat");
  var count = document.getElementById("rw-count");
  if (!slot || !q || !cat) return;
  // Only PAGE matching rows are in the page at a time, and more are added on
  // scroll. Drawing all 7,000 rows at once took seconds on load and on every
  // sort or filter.
  var PAGE = 200;
  var table = null;
  var tbody = null;
  var all = [];      // every row, in the current sort order
  var shown = [];    // rows passing the filters, in sort order
  var drawn = 0;     // how many of shown are in tbody
  var more = null;   // sentinel below the table
  var co = "";
  var chip = document.getElementById("rw-co-chip");

  // Sort keys and search text, read once per row and cached.
  function key(r, i) {
    if (!(i in r.keys)) {
      var td = r.tr.cells[i];
      r.keys[i] = td.hasAttribute("data-sort") ? td.getAttribute("data-sort") : td.textContent.trim();
    }
    return r.keys[i];
  }

  function draw(reset) {
    if (reset) {
      tbody.replaceChildren();
      drawn = 0;
    }
    var frag = document.createDocumentFragment();
    var end = Math.min(drawn + PAGE, shown.length);
    for (var n = drawn; n < end; n++) frag.appendChild(shown[n].tr);
    tbody.appendChild(frag);
    drawn = end;
    more.hidden = drawn >= shown.length;
  }

  function sortBy(th, i, type) {
    var dir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
    table.querySelectorAll("th").forEach(function (h) { h.setAttribute("aria-sort", "none"); });
    th.setAttribute("aria-sort", dir);
    var sign = dir === "ascending" ? 1 : -1;
    // Tie-break on the previous position so equal keys keep their order.
    all.forEach(function (r, n) { r.pos = n; });
    all.sort(function (a, b) {
      var x = key(a, i), y = key(b, i);
      var c = type === "num" ? Number(x) - Number(y) : x.localeCompare(y);
      return c * sign || a.pos - b.pos;
    });
    filter();
  }

  function filter() {
    if (!table) return;
    var text = q.value.toLowerCase();
    var c = cat.value;
    shown = all.filter(function (r) {
      return (!c || r.cat === c) && (!co || r.co === co) &&
        (!text || r.text.indexOf(text) !== -1);
    });
    count.textContent = shown.length + " of " + all.length;
    draw(true);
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
      // A template parses the file without laying anything out.
      var tpl = document.createElement("template");
      tpl.innerHTML = html;
      table = tpl.content.getElementById("rw-table");
      tbody = table.tBodies[0];
      all = Array.prototype.map.call(tbody.rows, function (tr) {
        return {
          tr: tr,
          cat: tr.getAttribute("data-cat"),
          co: tr.getAttribute("data-co"),
          text: tr.textContent.toLowerCase(),
          keys: {},
          pos: 0,
        };
      });
      tbody.replaceChildren();
      more = document.createElement("p");
      more.className = "rw-more";
      more.textContent = "Loading more rows...";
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
      slot.replaceChildren(tpl.content);
      slot.appendChild(more);
      slot.removeAttribute("aria-busy");
      // The theme scrolls #R-body-inner, not the window. A null root still
      // sees intersections inside it.
      if ("IntersectionObserver" in window) {
        new IntersectionObserver(function (entries) {
          if (entries[0].isIntersecting && drawn < shown.length) draw(false);
        }, { rootMargin: "800px 0px" }).observe(more);
      } else {
        PAGE = Infinity;
        draw(true);
      }
    })
    .catch(function () {
      var link = document.createElement("a");
      link.href = src;
      link.textContent = "Open the targets table";
      slot.removeAttribute("aria-busy");
      slot.replaceChildren(document.createTextNode("Couldn't load the table. "), link);
    });
})();
