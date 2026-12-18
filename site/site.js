/* Ravnir website: the only script on the site. First-party, no network requests, no cookies, no storage.
   Everything here is progressive enhancement: without it, every page still reads correctly. */
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.documentElement.classList.add("js");

  // Story screens tilt in from 3D as they reach the viewport (once each).
  const tilts = document.querySelectorAll(".tilt");
  if (tilts.length) {
    if (reduce || !("IntersectionObserver" in window)) tilts.forEach((t) => t.classList.add("in"));
    else {
      const io = new IntersectionObserver((es) => es.forEach((en) => {
        if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
      }), { threshold: 0.2 });
      tilts.forEach((t) => io.observe(t));
    }
  }

  // Entry intro (whenever the site is opened from outside; intro.js sets the class). Skippable; ends by itself.
  const intro = $("div.intro");
  if (intro) {
    const root = document.documentElement;
    const end = () => { root.classList.remove("has-intro"); intro.remove(); };
    if (!root.classList.contains("has-intro")) intro.remove();
    else {
      const skip = () => intro.classList.add("leave");
      $(".intro-skip", intro).addEventListener("click", skip);
      intro.addEventListener("click", skip);
      addEventListener("keydown", (ev) => ev.key === "Escape" && skip(), { once: true });
      intro.addEventListener("animationend", (ev) => ev.target === intro && end());
      setTimeout(end, 6000);                                  // never leaves the page covered
    }
  }

  // Header: solid background once the page scrolls
  const hdr = $("header.site");
  const onScroll = () => hdr && hdr.classList.toggle("scrolled", scrollY > 8);
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // Hero background video: honour reduced motion, and offer a pause button
  const hv = $(".hero-video");
  const vt = $(".vid-toggle");
  if (hv) {
    if (reduce) hv.pause();
    const sync = () => vt && (vt.setAttribute("aria-pressed", String(hv.paused)), vt.setAttribute("aria-label", hv.paused ? "Play background video" : "Pause background video"), vt.classList.toggle("paused", hv.paused));
    vt && vt.addEventListener("click", () => (hv.paused ? hv.play() : hv.pause(), setTimeout(sync, 50)));
    hv.addEventListener("play", sync);
    hv.addEventListener("pause", sync);
    sync();
  }

  // Demo film: plays on its own while on screen, loops, pauses off screen; a button pauses it for good
  $$(".reel").forEach((pl) => {
    const v = $("video", pl), b = $(".reel-toggle", pl), stage = pl.closest(".stage");
    if (!v) return;
    let held = reduce;
    if (reduce) { v.removeAttribute("autoplay"); v.pause(); v.controls = true; }
    const sync = () => b && (b.setAttribute("aria-pressed", String(v.paused)), b.setAttribute("aria-label", v.paused ? "Play the demo film" : "Pause the demo film"), b.classList.toggle("paused", v.paused));
    b && b.addEventListener("click", () => { held = !v.paused; v.paused ? v.play() : v.pause(); });
    v.addEventListener("play", sync);
    v.addEventListener("pause", sync);
    if ("IntersectionObserver" in window) {
      new IntersectionObserver((es) => es.forEach((en) => {
        if (stage) stage.classList.toggle("in", en.isIntersecting);
        if (held) return;
        en.isIntersecting ? v.play().catch(() => {}) : v.pause();
      }), { threshold: 0.35 }).observe(pl);
    } else if (stage) stage.classList.add("in");
    sync();
  });

  // Capability tabs (WAI-ARIA tabs pattern)
  $$('[role="tablist"]').forEach((list) => {
    const tabs = $$('[role="tab"]', list);
    const select = (t, focus) => {
      tabs.forEach((x) => {
        const on = x === t;
        x.setAttribute("aria-selected", String(on));
        x.tabIndex = on ? 0 : -1;
        const panel = document.getElementById(x.getAttribute("aria-controls"));
        if (panel) panel.hidden = !on;
      });
      if (focus) t.focus();
    };
    tabs.forEach((t, i) => {
      t.addEventListener("click", () => select(t));
      t.addEventListener("keydown", (ev) => {
        const k = ev.key;
        const vertical = getComputedStyle(list).flexDirection === "column";
        const next = vertical ? "ArrowDown" : "ArrowRight", prev = vertical ? "ArrowUp" : "ArrowLeft";
        let j = null;
        if (k === next) j = (i + 1) % tabs.length;
        else if (k === prev) j = (i - 1 + tabs.length) % tabs.length;
        else if (k === "Home") j = 0;
        else if (k === "End") j = tabs.length - 1;
        if (j !== null) { ev.preventDefault(); select(tabs[j], true); }
      });
    });
  });

  // Interactive tour: step list drives the screenshot; optional auto-play with a progress bar
  $$("[data-tour]").forEach((tour) => {
    const btns = $$("[data-step]", tour);
    const frames = $$("[data-frame]", tour);
    const play = $(".tour-play", tour);
    const DUR = 5200;
    let cur = 0, timer = null, t0 = 0, raf = 0;
    const show = (i) => {
      cur = (i + frames.length) % frames.length;
      btns.forEach((b, k) => { b.setAttribute("aria-pressed", String(k === cur)); b.style.setProperty("--p", "0"); });
      frames.forEach((f, k) => {
        if (k === cur) { f.hidden = false; requestAnimationFrame(() => f.classList.add("on")); }
        else { f.classList.remove("on"); f.hidden = true; }
      });
    };
    const tick = () => {
      const p = Math.min(1, (performance.now() - t0) / DUR);
      btns[cur].style.setProperty("--p", String(p));
      if (p >= 1) { show(cur + 1); t0 = performance.now(); }
      raf = requestAnimationFrame(tick);
    };
    const stop = () => { cancelAnimationFrame(raf); timer = null; play && (play.setAttribute("aria-pressed", "false"), $("span", play).textContent = "Auto-play"); };
    const start = () => { t0 = performance.now(); timer = true; raf = requestAnimationFrame(tick); play && (play.setAttribute("aria-pressed", "true"), $("span", play).textContent = "Pause"); };
    btns.forEach((b) => b.addEventListener("click", () => { show(Number(b.dataset.step)); if (timer) t0 = performance.now(); }));
    play && play.addEventListener("click", () => (timer ? stop() : start()));
    show(0);
    if (!reduce && "IntersectionObserver" in window) {
      let started = false;
      new IntersectionObserver((es) => es.forEach((en) => {
        if (en.isIntersecting && !started) { started = true; start(); }
        else if (!en.isIntersecting && timer) stop();
      }), { threshold: 0.45 }).observe(tour);
    }
  });

  // Monthly / annual price switch
  $$("[data-billing]").forEach((sw) => {
    const btn = $("button", sw);
    const apply = (annual) => {
      btn.setAttribute("aria-checked", String(annual));
      $$("[data-m][data-a]").forEach((el) => (el.textContent = annual ? el.dataset.a : el.dataset.m));
      $$("[data-billing] button").forEach((b) => b.setAttribute("aria-checked", String(annual)));
    };
    btn.addEventListener("click", () => apply(btn.getAttribute("aria-checked") !== "true"));
  });

  // Reveal: the platform rings draw once when they come into view; the stats count up once
  if (!reduce && "IntersectionObserver" in window) {
    const io = new IntersectionObserver((es) => es.forEach((en) => {
      if (!en.isIntersecting) return;
      en.target.classList.add("in");
      io.unobserve(en.target);
      $$("[data-count]", en.target).forEach((el) => {
        const end = Number(el.dataset.count), t0 = performance.now(), fmt = new Intl.NumberFormat("en-US");
        const step = (t) => { const p = Math.min(1, (t - t0) / 1400), v = Math.round(end * (1 - Math.pow(1 - p, 3))); el.textContent = fmt.format(v); if (p < 1) requestAnimationFrame(step); };
        requestAnimationFrame(step);
      });
    }), { threshold: 0.3 });
    $$(".rings-wrap, .stats").forEach((el) => { el.classList.add("pre"); io.observe(el); });
  }

  // Contact page: carry the chosen plan into the email subject
  const plan = new URLSearchParams(location.search).get("plan");
  if (plan && /^[a-z]{3,20}$/.test(plan)) {
    $$('a[href^="mailto:"][data-plan]').forEach((a) => {
      const name = plan.charAt(0).toUpperCase() + plan.slice(1);
      a.href = a.href.split("?")[0] + "?subject=" + encodeURIComponent("Buy Ravnir " + name);
      const note = $("[data-plan-note]");
      if (note) { note.hidden = false; note.textContent = "You chose the " + name + " plan. Email us and we send an invoice and a signed licence."; }
    });
  }
})();
