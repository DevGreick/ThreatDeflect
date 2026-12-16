(() => {
  const root = document.documentElement;
  const body = document.body;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  const currentTheme = () => root.dataset.theme || "dark";

  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      const next = currentTheme() === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try {
        window.localStorage.setItem("td-theme", next);
      } catch {
        return;
      }
    });
  });

  const writeClipboard = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  };

  const confirmCopy = (button, withLabel) => {
    button.dataset.state = "done";
    if (withLabel) button.textContent = body.dataset.copied || "";
    window.setTimeout(() => {
      delete button.dataset.state;
      if (withLabel) button.textContent = body.dataset.copy || "";
    }, 1600);
  };

  document.querySelectorAll("[data-copy-text]").forEach((button) => {
    button.addEventListener("click", async () => {
      if (await writeClipboard(button.dataset.copyText || "")) confirmCopy(button, false);
    });
  });

  document.querySelectorAll(".prose .highlight, .slip--code .highlight").forEach((block) => {
    const code = block.querySelector("code");
    if (!code) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    button.textContent = body.dataset.copy || "Copy";
    button.addEventListener("click", async () => {
      if (await writeClipboard(code.innerText.replace(/\n+$/, ""))) confirmCopy(button, true);
    });
    block.append(button);
  });

  const navToggle = document.querySelector("[data-nav-toggle]");
  const sidebar = document.querySelector("[data-sidebar]");

  const setNav = (open) => {
    root.toggleAttribute("data-nav-open", open);
    if (navToggle) navToggle.setAttribute("aria-expanded", String(open));
    if (open && sidebar) {
      const target = sidebar.querySelector('[aria-current="page"]') || sidebar.querySelector("a");
      if (target) target.focus({ preventScroll: true });
    }
  };

  if (navToggle && sidebar) {
    navToggle.addEventListener("click", () => setNav(!root.hasAttribute("data-nav-open")));
    document.querySelectorAll("[data-nav-close], [data-nav-backdrop]").forEach((element) => {
      element.addEventListener("click", () => {
        setNav(false);
        navToggle.focus();
      });
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && root.hasAttribute("data-nav-open")) {
        setNav(false);
        navToggle.focus();
      }
    });
    window.matchMedia("(min-width: 64rem)").addEventListener("change", (event) => {
      if (event.matches) setNav(false);
    });
  }

  const tocLinks = [...document.querySelectorAll(".toc-list a")];
  if (tocLinks.length) {
    const ids = [...new Set(tocLinks.map((link) => decodeURIComponent(link.hash.slice(1))))];
    const headings = ids.map((id) => document.getElementById(id)).filter(Boolean);
    let frame = 0;
    const highlight = () => {
      frame = 0;
      const offset = (parseFloat(window.getComputedStyle(root).scrollPaddingTop) || 100) + 8;
      let active = "";
      for (const heading of headings) {
        if (heading.getBoundingClientRect().top - offset > 0) break;
        active = heading.id;
      }
      tocLinks.forEach((link) => {
        if (decodeURIComponent(link.hash.slice(1)) === active) link.setAttribute("aria-current", "true");
        else link.removeAttribute("aria-current");
      });
    };
    window.addEventListener("scroll", () => {
      if (!frame) frame = window.requestAnimationFrame(highlight);
    }, { passive: true });
    highlight();
  }

  const dialog = document.querySelector("[data-search]");
  if (dialog) {
    const input = dialog.querySelector("[data-search-input]");
    const list = dialog.querySelector("[data-search-results]");
    const status = dialog.querySelector("[data-search-status]");
    let engine = null;
    let ticket = 0;
    let timer = 0;
    let index = -1;

    const load = async () => {
      if (!engine) {
        status.textContent = dialog.dataset.loading || "";
        const module = await import(dialog.dataset.pagefind);
        await module.options({ baseUrl: dialog.dataset.base || "/", excerptLength: 24 });
        engine = module;
      }
      return engine;
    };

    const hits = () => [...list.querySelectorAll(".finder__hit")];

    const select = (position) => {
      const items = hits();
      if (!items.length) {
        index = -1;
        return;
      }
      index = (position + items.length) % items.length;
      items.forEach((item, current) => item.toggleAttribute("data-active", current === index));
      items[index].scrollIntoView({ block: "nearest" });
    };

    const render = (results, query) => {
      list.replaceChildren();
      index = -1;
      if (!results.length) {
        status.textContent = `${dialog.dataset.empty || ""} "${query}".`;
        return;
      }
      status.textContent = "";
      results.forEach((result) => {
        const section = (result.sub_results || [])[0];
        const deep = section && section.url !== result.url && section.title && section.title !== result.meta.title;
        const target = deep ? section : result;
        const item = document.createElement("li");
        const link = document.createElement("a");
        link.className = "finder__hit";
        link.href = target.url;
        if (deep) {
          const path = document.createElement("span");
          path.className = "finder__path";
          path.textContent = result.meta.title || "";
          link.append(path);
        }
        const title = document.createElement("span");
        title.className = "finder__title";
        title.textContent = deep ? section.title : result.meta.title || result.url;
        const excerpt = document.createElement("span");
        excerpt.className = "finder__excerpt";
        excerpt.innerHTML = target.excerpt || result.excerpt || "";
        link.append(title, excerpt);
        item.append(link);
        list.append(item);
      });
      select(0);
    };

    const run = async () => {
      const query = input.value.trim();
      const current = ++ticket;
      if (!query) {
        list.replaceChildren();
        status.textContent = dialog.dataset.hint || "";
        return;
      }
      try {
        const pagefind = await load();
        const search = await pagefind.search(query);
        const data = await Promise.all(search.results.slice(0, 8).map((result) => result.data()));
        if (current === ticket) render(data, query);
      } catch {
        if (current === ticket) {
          engine = null;
          status.textContent = dialog.dataset.error || "";
        }
      }
    };

    const open = () => {
      if (dialog.open) return;
      dialog.showModal();
      input.focus();
      input.select();
      load()
        .then(() => {
          if (!input.value.trim()) status.textContent = dialog.dataset.hint || "";
        })
        .catch(() => {
          engine = null;
          status.textContent = dialog.dataset.error || "";
        });
    };

    document.querySelectorAll("[data-search-open]").forEach((button) => button.addEventListener("click", open));
    dialog.querySelector("[data-search-close]")?.addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
    list.addEventListener("click", (event) => {
      if (event.target instanceof Element && event.target.closest(".finder__hit")) dialog.close();
    });
    input.addEventListener("input", () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(run, 140);
    });
    input.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        select(index + 1);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        select(index - 1);
      } else if (event.key === "Enter") {
        const active = hits()[index];
        if (active) {
          event.preventDefault();
          dialog.close();
          window.location.href = active.href;
        }
      }
    });
    document.addEventListener("keydown", (event) => {
      const target = event.target;
      const typing = target instanceof HTMLElement && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));
      const shortcut = event.key.toLowerCase() === "k" && (event.ctrlKey || event.metaKey);
      if (shortcut || (event.key === "/" && !typing)) {
        event.preventDefault();
        open();
      }
    });
  }

  const scan = document.querySelector("[data-scan]");
  if (scan) {
    const code = scan.querySelector(".slip__code");
    const lines = [...code.children];
    const start = Number(scan.dataset.start || 0.5);
    const duration = Number(scan.dataset.duration || 3);

    const plan = () => {
      const first = lines[0];
      const last = lines[lines.length - 1];
      const distance = Math.max(1, last.offsetTop - first.offsetTop);
      code.style.setProperty("--scan-distance", `${distance}px`);
      code.style.setProperty("--scan-time", `${duration}s`);
      lines.forEach((line) => {
        const progress = Math.min(1, (line.offsetTop - first.offsetTop) / distance);
        line.style.setProperty("--at", `${(start + progress * duration).toFixed(2)}s`);
      });
      scan.querySelectorAll(".gauge__pin[data-line], .radar__blip[data-line]").forEach((pin) => {
        const line = lines[Number(pin.dataset.line) - 1];
        if (line) pin.style.setProperty("--at", line.style.getPropertyValue("--at"));
      });
    };

    const run = () => {
      plan();
      scan.classList.remove("is-running", "is-done");
      void scan.offsetWidth;
      scan.classList.add("is-running");
    };

    if (reducedMotion.matches || !("IntersectionObserver" in window)) {
      scan.classList.add("is-done");
    } else {
      const observer = new IntersectionObserver((entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          observer.disconnect();
          window.setTimeout(run, 700);
        }
      }, { threshold: 0.4 });
      observer.observe(scan);
    }

    scan.querySelector("[data-scan-replay]")?.addEventListener("click", () => {
      if (!reducedMotion.matches) run();
    });

    const toggle = scan.querySelector("[data-paranoid-toggle]");
    const reported = scan.querySelector("[data-count-report]");
    const reviewed = scan.querySelector("[data-count-review]");
    toggle?.addEventListener("change", () => {
      const paranoid = toggle.checked;
      scan.dataset.paranoid = String(paranoid);
      if (reported) reported.textContent = paranoid ? "2" : "1";
      if (reviewed) reviewed.textContent = paranoid ? "0" : "1";
    });
  }

  const reveals = document.querySelectorAll("[data-reveal]");
  if (reveals.length && !reducedMotion.matches && "IntersectionObserver" in window) {
    root.classList.add("can-reveal");
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    reveals.forEach((element) => observer.observe(element));
  }
})();
