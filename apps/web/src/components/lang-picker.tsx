"use client";

import { Globe } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { LANGS, isLang } from "@/lib/locales";

/** Interface language: English by default; the choice is kept in a display-preference cookie. */
export function LangPicker() {
  const { lang, setLang } = useI18n();
  return (
    <label className="lang-picker" title="Language">
      <Globe size={15} aria-hidden="true" />
      <select aria-label="Language" value={lang} onChange={(e) => isLang(e.target.value) && setLang(e.target.value)}>
        {LANGS.map((l) => (
          <option key={l.code} value={l.code} lang={l.code}>
            {l.name}
          </option>
        ))}
      </select>
    </label>
  );
}
