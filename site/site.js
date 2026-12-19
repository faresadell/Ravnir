/* Ravnir website: the only script on the site. First-party, no network requests, no cookies, no storage.
   Everything here is progressive enhancement: without it, every page still reads correctly. */
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.documentElement.classList.add("js");

  const IO = "IntersectionObserver" in window;
  const once = (els, fn, opts) => {
    if (!els.length) return;
    if (!IO) { els.forEach(fn); return; }
    const io = new IntersectionObserver((es) => es.forEach((en) => {
      if (en.isIntersecting) { fn(en.target); io.unobserve(en.target); }
    }), opts || { threshold: 0.15 });
    els.forEach((el) => io.observe(el));
  };

  // Story screens tilt in from 3D as they reach the viewport (once each).
  once($$(".tilt"), (t) => t.classList.add("in"), { threshold: 0.2 });

  // Every section rises into view as you scroll: cards in a grid one after another, screens and cards with a 3D tilt.
  if (IO) {
    const groups = ".points>div, .plans>.plan, .newsgrid>*, .reviews>*, .caps-list>details, .steps>li, .dl>div, .stats .wrap>div, footer .fgrid>div";
    const grids = ".points, .plans, .newsgrid, .reviews, .caps-list, .steps, .dl, .stage, .rings-wrap";
    const items = $$(groups);
    items.forEach((el) => {
      el.classList.add("rv");
      if (el.matches(".plans>.plan, .newsgrid>*, .reviews>*")) el.classList.add("rv-3d");
      const i = Array.prototype.indexOf.call(el.parentElement.children, el);
      el.style.transitionDelay = Math.min(i, 5) * 0.09 + "s";
    });
    const blocks = $$(".band .wrap>*, .band.stories .story, .pagehead .wrap>*, .cta .wrap>*, .tools, .trial-incl>div, .sec-head")
      .filter((el) => !el.matches(grids) && !el.closest(".rv") && !el.querySelector(".rv") && !el.matches(".stories>.wrap"));
    blocks.forEach((el) => {
      el.classList.add("rv");
      if (el.matches(".story:nth-child(odd)")) el.classList.add("rv-l");
      else if (el.matches(".story")) el.classList.add("rv-r");
      const prev = el.previousElementSibling;
      if (prev && prev.classList.contains("rv")) el.style.transitionDelay = ".12s";
    });
    once(items.concat(blocks), (el) => el.classList.add("in"), { threshold: 0, rootMargin: "0px 0px -8% 0px" });
  }

  // Numbers count up when they come into view (every page)
  const fmt = new Intl.NumberFormat("en-US");
  const counters = $$("[data-count]");
  counters.forEach((el) => { if (IO) el.textContent = "0"; });
  once(counters, (el) => {
    const end = Number(el.dataset.count), t0 = performance.now(), dur = end > 100 ? 1800 : 900;
    const step = (t) => { const p = Math.min(1, (t - t0) / dur), v = Math.round(end * (1 - Math.pow(1 - p, 3))); el.textContent = fmt.format(v); if (p < 1) requestAnimationFrame(step); };
    requestAnimationFrame(step);
  }, { threshold: 0.6 });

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

  // Hero background video: muted and decorative, it starts on arrival and keeps playing (browsers that block autoplay get a retry)
  const hv = $(".hero-video");
  if (hv) {
    const go = () => { const r = hv.play(); r && r.catch(() => {}); };
    go();
    hv.addEventListener("pause", () => !document.hidden && go());
    document.addEventListener("visibilitychange", () => !document.hidden && go());
    addEventListener("touchstart", go, { once: true, passive: true });
  }

  // Demo film: plays on its own while on screen, loops, pauses off screen; a button pauses it for good
  $$(".reel").forEach((pl) => {
    const v = $("video", pl), b = $(".reel-toggle", pl), stage = pl.closest(".stage");
    if (!v) return;
    let held = false;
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

  // Subscribe links follow the billing switch (they open the portal's buy page for the chosen cycle)
  $$("[data-billing] button").forEach((b) => b.addEventListener("click", () => {
    const annual = b.getAttribute("aria-checked") === "true";
    $$("a[data-buy]").forEach((a) => {
      const u = new URL(a.href);
      u.searchParams.set("cycle", annual ? "annual" : "monthly");
      a.href = u.toString();
    });
  }));

  // Launch offer: count down to the fixed end date from site.json. Once the day has passed, hide the offer and show the list prices.
  $$("[data-offer][data-ends]").forEach((box) => {
    const end = new Date(box.dataset.ends + "T23:59:59Z").getTime();
    const left = $("[data-left]", box);
    const tick = () => {
      const ms = end - Date.now();
      if (ms <= 0) {
        box.hidden = true;
        $$(".price b[data-lm][data-la]").forEach((b) => { b.dataset.m = b.dataset.lm; b.dataset.a = b.dataset.la; });
        const sw = $("[data-billing] button");
        const annual = !!sw && sw.getAttribute("aria-checked") === "true";
        $$("[data-m][data-a]").forEach((el) => (el.textContent = annual ? el.dataset.a : el.dataset.m));
        $$(".price s, .price .save").forEach((el) => (el.hidden = true));
        return true;
      }
      const days = Math.ceil(ms / 864e5);
      if (left) left.textContent = " (" + days + " day" + (days === 1 ? "" : "s") + " left)";
      return false;
    };
    if (!tick()) { const t = setInterval(() => { if (tick()) clearInterval(t); }, 3600e3); }
  });

  // Films open in one lightbox; a scene thumbnail starts its film at that scene
  const lb = $("#ad-box");
  if (lb && typeof lb.showModal === "function") {
    const v = $("video", lb);
    const ext = v.canPlayType("video/webm") ? ".webm" : ".mp4";
    const shut = () => lb.close();
    $$("[data-film]").forEach((b) => b.addEventListener("click", () => {
      const name = b.dataset.film, t = parseFloat(b.dataset.t) || 0;
      const src = lb.dataset.base + name + ext;
      lb.showModal();
      const go = () => {
        try { v.currentTime = t; } catch (err) { void err; }
        v.play().catch(() => {});
      };
      if (v.dataset.film !== name) {
        v.dataset.film = name;
        v.poster = lb.dataset.base + name + "-poster.jpg";
        v.src = src;
        v.addEventListener("loadedmetadata", go, { once: true });
        v.load();
      } else if (v.readyState >= 1) go();
      else v.addEventListener("loadedmetadata", go, { once: true });
    }));
    $(".lb-x", lb).addEventListener("click", shut);
    lb.addEventListener("click", (ev) => ev.target === lb && shut());
    lb.addEventListener("close", () => v.pause());
  }

  // The platform rings draw once when they come into view
  $$(".rings-wrap").forEach((el) => IO && el.classList.add("pre"));
  once($$(".rings-wrap"), (el) => el.classList.add("in"), { threshold: 0.3 });

  // Ask Ravnir: answers from this site's verified text (ask-kb.js, generated at build time). Nothing is sent anywhere by this script.
  const K = window.RAVNIR_ASK, askBtn = $(".ask-btn"), box = $("#ask");
  if (K && askBtn && box) {
    askBtn.hidden = false;
    const log = $(".ask-log", box), form = $(".ask-in", box), inp = $("input", form), mic = $(".mic", box), spk = $(".spk", box),
      lng = $(".lng", box), sugg = $(".ask-sugg", box);
    const css = $('link[rel="stylesheet"]'), up = css ? css.getAttribute("href").replace(/style\.css$/, "") : "";
    const AR = /[\u0600-\u06FF]/, OTHER = /[\u0400-\u04FF\u0590-\u05FF\u0900-\u0DFF\u0E00-\u0E7F\u3040-\u30FF\u3400-\u9FFF\uAC00-\uD7AF]/;
    const norm = (t) => t.toLowerCase().replace(/[\u064B-\u0652\u0640]/g, "").replace(/[\u0625\u0623\u0622]/g, "\u0627").replace(/\u0649/g, "\u064A").replace(/\u0629/g, "\u0647");
    const esc = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    let lang = "en", speak = false, opened = false;
    const talk = (text, l) => {
      if (!("speechSynthesis" in window)) return;
      speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(text);
      u.lang = l === "ar" ? "ar-EG" : "en-US";
      speechSynthesis.speak(u);
    };
    const say = (text, who, link, l, voice) => {
      const p = document.createElement("p");
      p.className = who;
      if (l === "ar" || AR.test(text)) { p.dir = "rtl"; p.lang = "ar"; }
      p.textContent = text;
      if (link) {
        p.append(document.createElement("br"));
        const a = document.createElement("a");
        a.href = link.charAt(0) === "#" ? link : up + link;
        a.textContent = l === "ar" ? "اعرف أكثر" : "Learn more";
        p.append(a);
      }
      log.append(p);
      log.scrollTop = log.scrollHeight;
      if (who === "bot" && (speak || voice)) talk(text, l);
    };
    const answer = (q) => {
      const isAr = AR.test(q);
      if (!isAr && OTHER.test(q)) return [K.other, "", "en"];
      const l = isAr ? "ar" : "en", t = " " + norm(q) + " ";
      let best = null, score = 0;
      K.entries.forEach((en) => {
        let sc = 0;
        en.k.forEach((k) => {
          const kk = norm(k);
          const hit = AR.test(kk) ? t.includes(kk) : new RegExp("(^|[^a-z0-9])" + esc(kk) + "([^a-z0-9]|$)").test(t);
          if (hit) sc += kk.split(" ").length * 2 + kk.length / 10;
        });
        if (sc > score) { score = sc; best = en; }
      });
      return best ? [best[l], best.link, l] : [K.fallback[l], K.fallback.link, l];
    };
    const chips = () => {
      sugg.textContent = "";
      K.suggest[lang].forEach((q) => {
        const b = document.createElement("button");
        b.type = "button"; b.textContent = q;
        if (lang === "ar") b.dir = "rtl";
        b.addEventListener("click", () => ask(q));
        sugg.append(b);
      });
      lng.textContent = lang === "ar" ? "EN" : "ع";
      lng.setAttribute("aria-label", lang === "ar" ? "English" : "العربية");
      inp.placeholder = lang === "ar" ? "اكتب سؤالك بالعربي أو بالإنجليزي" : "Ask in English or Arabic";
      inp.dir = lang === "ar" ? "rtl" : "ltr";
    };
    const greet = () => {
      const h = K.entries.find((x) => x.k.indexOf("hello") >= 0);
      if (h) say(h[lang], "bot", "", lang);
    };
    // With the server assistant on (site.json ask_remote), questions go to /api/ask (any language, site facts only); if it is
    // not configured or not reachable, the built-in answers above are used instead.
    let remote = !!K.remote;
    const history = [];
    const local = (q, voice) => {
      const [text, link, l] = answer(q);
      if (l !== lang) { lang = l; chips(); }
      setTimeout(() => say(text, "bot", link, l, voice), 280);
    };
    const ask = (q, voice) => {
      q = (q || "").trim().slice(0, 300);
      if (!q) return;
      say(q, "me", "", AR.test(q) ? "ar" : "en");
      if (!remote) return local(q, voice);
      const wait = document.createElement("p");
      wait.className = "bot wait";
      wait.textContent = "…";
      log.append(wait);
      log.scrollTop = log.scrollHeight;
      fetch(up + "api/ask", { method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin",
        body: JSON.stringify({ q: q, history: history.slice(-6) }) })
        .then((r) => {
          if (!r.ok && r.status !== 429 && r.status !== 502) remote = false;   // not configured or not deployed: answer locally from now on
          return r.ok ? r.json() : Promise.reject(r.status);
        })
        .then((d) => {
          wait.remove();
          const text = String(d.answer || "").slice(0, 2500), l = AR.test(text) ? "ar" : "en";
          if (!text) return local(q, voice);
          history.push({ role: "user", text: q }, { role: "assistant", text: text });
          if (l !== lang) { lang = l; chips(); }
          say(text, "bot", "", l, voice);
        })
        .catch(() => { wait.remove(); local(q, voice); });
    };
    const open = () => {
      box.hidden = false; askBtn.setAttribute("aria-expanded", "true");
      if (!opened) { opened = true; chips(); greet(); }
      inp.focus();
    };
    const close = () => {
      box.hidden = true; askBtn.setAttribute("aria-expanded", "false");
      if ("speechSynthesis" in window) speechSynthesis.cancel();
      askBtn.focus();
    };
    askBtn.addEventListener("click", open);
    $$("[data-ask-open]").forEach((b) => { b.hidden = false; b.addEventListener("click", open); });
    $(".x", box).addEventListener("click", close);
    box.addEventListener("keydown", (ev) => ev.key === "Escape" && close());
    form.addEventListener("submit", (ev) => { ev.preventDefault(); ask(inp.value); inp.value = ""; });
    lng.addEventListener("click", () => { lang = lang === "ar" ? "en" : "ar"; chips(); greet(); });
    spk.addEventListener("click", () => {
      speak = !speak; spk.setAttribute("aria-pressed", String(speak));
      if (!speak && "speechSynthesis" in window) speechSynthesis.cancel();
    });
    if (!("speechSynthesis" in window)) spk.hidden = true;
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (SR) {
      mic.hidden = false;
      let rec = null;
      const done = () => { rec = null; mic.setAttribute("aria-pressed", "false"); };
      mic.addEventListener("click", () => {
        if (rec) { rec.stop(); return; }
        rec = new SR();
        rec.lang = lang === "ar" ? "ar-EG" : "en-US";
        rec.interimResults = false;
        rec.maxAlternatives = 1;
        rec.onresult = (ev) => ask(ev.results[0][0].transcript, true);
        rec.onend = done;
        rec.onerror = done;
        mic.setAttribute("aria-pressed", "true");
        try { rec.start(); } catch (_) { done(); }
      });
    }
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
