// Documentation search: loads Zola's elasticlunr index on first focus, nothing before.
(() => {
  const script = document.currentScript;
  const input = document.getElementById("search-input");
  const list = document.getElementById("search-results");
  if (!input || !list) return;
  let index = null;
  let loading = null;
  const load = (src) => new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = src; s.onload = resolve; s.onerror = reject;
    document.head.appendChild(s);
  });
  const ready = () => loading ??= load(script.dataset.lunr)
    .then(() => load(script.dataset.index))
    .then(() => { index = elasticlunr.Index.load(window.searchIndex); });
  const escape = (text) => text.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  const render = () => {
    const term = input.value.trim();
    if (!index || term.length < 2) { list.hidden = true; list.innerHTML = ""; return; }
    const hits = index.search(term, { bool: "AND", expand: true, fields: { title: { boost: 3 }, description: { boost: 2 }, body: { boost: 1 } } }).slice(0, 8);
    list.innerHTML = hits.length
      ? hits.map((h) => {
          const doc = index.documentStore.getDoc(h.ref);
          return `<li><a href="${h.ref}">${escape(doc.title || h.ref)}<small>${escape((doc.description || doc.body || "").slice(0, 110))}…</small></a></li>`;
        }).join("")
      : `<li><small>No results for “${escape(term)}”</small></li>`;
    list.hidden = false;
  };
  input.addEventListener("focus", () => ready().then(render), { once: true });
  input.addEventListener("input", () => ready().then(render));
  input.addEventListener("keydown", (e) => { if (e.key === "Escape") { input.value = ""; render(); } });
  document.addEventListener("click", (e) => { if (!e.target.closest(".search")) list.hidden = true; });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== input && !e.target.closest("input, textarea")) { e.preventDefault(); input.focus(); }
  });
})();
