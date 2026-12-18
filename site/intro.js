/* Ravnir website: decides, before the first paint, whether to play the entry intro.
   It plays every time someone opens the site (a shared link, a search, a typed address, a reload),
   and not when moving between our own pages. Under reduced motion it shows as a short still title card.
   No storage, no cookies, no network. */
(() => {
  try {
    const r = document.referrer;
    const nav = performance.getEntriesByType && performance.getEntriesByType("navigation")[0];
    const internal = r && new URL(r).origin === location.origin && !(nav && nav.type === "reload");
    if (!internal) document.documentElement.classList.add("has-intro");
  } catch (e) {
    /* no intro */
  }
})();
