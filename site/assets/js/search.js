// The search dialog. Loaded only when params.search is on (make docs-build
// DOCS_SEARCH=1). Pagefind's own script, its index and its WebAssembly are
// fetched from this site when the dialog is opened for the first time.
(() => {
  "use strict";

  const PAGES = 8;
  const SECTIONS = 3;
  const dialog = document.getElementById("search");
  const opener = document.querySelector(".search-button");
  const input = dialog.querySelector("input");
  const status = dialog.querySelector("[role=status]");
  const list = dialog.querySelector("ol");
  let pagefind;
  let latest = 0;

  const load = () => {
    pagefind ??= import(dialog.dataset.bundle + "pagefind.js").then(async (module) => {
      await module.options({
        excerptLength: 24,
        // Prefer the exact word to a longer one that starts with it (the "5"
        // of "exit code 5", not "5,000"), and long reference pages less.
        ranking: { termSimilarity: 5, pageLength: 0.4 },
      });
      await module.init();
      return module;
    });
    pagefind.catch(() => (pagefind = undefined));
    return pagefind;
  };

  const element = (name, className, text) => {
    const el = document.createElement(name);
    if (className) el.className = className;
    if (text) el.textContent = text;
    return el;
  };

  const link = (url, text) => {
    const a = element("a", "", text);
    a.href = url;
    return a;
  };

  // An excerpt is HTML with <mark>. Only its text and the marks are used.
  const excerpt = (html) => {
    const p = element("p");
    for (const node of new DOMParser().parseFromString(html, "text/html").body.childNodes) {
      p.append(node.nodeName === "MARK" ? element("mark", "", node.textContent) : node.textContent);
    }
    return p;
  };

  // For an unknown word Pagefind shortens it until something matches, down to
  // one letter. Such results are noise: each word typed must share its first
  // three characters with a word that was found.
  const matches = (query, page) => {
    const words = (page.raw_content ?? page.content).split(/\s+/);
    const found = page.locations.map((i) => (words[i] ?? "").toLowerCase()).join(" ") + " " + page.meta.title.toLowerCase();
    const typed = query.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    return typed.every((word) => found.includes(word.slice(0, 3)));
  };

  const show = (page) => {
    const score = (section) => section.weighted_locations.reduce((sum, l) => sum + l.balanced_score, 0);
    // "Next" at the end of a guide only lists links to other pages.
    const sections = page.sub_results.filter((s) => s.title.trim() !== "Next").sort((a, b) => score(b) - score(a));
    const item = element("li");
    const path = page.url.split("/").filter(Boolean);
    item.append(link(page.url, page.meta.title));
    if (path.length > 1) item.append(" ", element("span", "result-section", path[0][0].toUpperCase() + path[0].slice(1)));
    item.append(excerpt((sections[0] ?? page).excerpt));
    const anchored = sections.filter((s) => s.url.includes("#") && s.title !== page.meta.title).slice(0, SECTIONS);
    if (anchored.length) {
      const ul = element("ul");
      for (const s of anchored) {
        const li = element("li");
        li.append(link(s.url, s.title.trim()));
        ul.append(li);
      }
      item.append(ul);
    }
    return item;
  };

  const search = async () => {
    const turn = ++latest;
    const query = input.value.trim();
    if (!query) {
      list.replaceChildren();
      status.textContent = "";
      return;
    }
    try {
      const engine = await load();
      const { results } = await engine.search(query);
      if (turn !== latest) return;
      const pages = await Promise.all(results.slice(0, PAGES).map((r) => r.data()));
      if (turn !== latest) return;
      const count = pages.length && matches(query, pages[0]) ? results.length : 0;
      list.replaceChildren(...(count ? pages.map(show) : []));
      dialog.scrollTop = 0;
      status.textContent = !count
        ? `No results for “${query}”`
        : count > PAGES
          ? `${PAGES} best of ${count} pages for “${query}”`
          : `${count} ${count === 1 ? "page" : "pages"} for “${query}”`;
    } catch {
      if (turn !== latest) return;
      list.replaceChildren();
      status.textContent = "Search could not be loaded. Use the menu instead.";
    }
  };

  const open = () => {
    if (dialog.open) return;
    document.querySelector(".menu:popover-open")?.hidePopover();
    // Closing returns the focus to where it was, or else to the button.
    if (document.activeElement === document.body) opener.focus();
    dialog.showModal();
    input.select();
    load().catch(() => {});
  };

  let timer;
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(search, 150);
  });
  dialog.querySelector("form").addEventListener("submit", (event) => {
    event.preventDefault();
    list.querySelector("a")?.focus();
  });
  dialog.querySelector(".search-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const stops = [input, ...list.querySelectorAll("a")];
    const at = stops.indexOf(document.activeElement);
    const next = stops[at + (event.key === "ArrowDown" ? 1 : -1)];
    if (at < 0 || !next) return;
    event.preventDefault();
    next.focus();
  });
  list.addEventListener("click", (event) => {
    if (event.target.closest("a") && !event.ctrlKey && !event.metaKey && !event.shiftKey) dialog.close();
  });
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "k") {
      event.preventDefault();
      open();
    }
  });
  opener.addEventListener("click", open);
  opener.hidden = false;
})();
