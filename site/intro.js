/* Ravnir website: decides, before the first paint, whether the home page plays its entry intro.
   It plays for visitors arriving from outside the site (a shared link, a search, a typed address),
   not when moving between our own pages, reloading, going back, or when reduced motion is requested.
   No storage, no cookies, no network. */
(() => {
  try {
    const r = document.referrer;
    const internal = r && new URL(r).origin === location.origin;
    const nav = performance.getEntriesByType && performance.getEntriesByType("navigation")[0];
    const repeat = nav && (nav.type === "reload" || nav.type === "back_forward");
    const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!internal && !repeat && !calm && !location.hash) document.documentElement.classList.add("has-intro");
  } catch (e) {
    /* no intro */
  }
})();
