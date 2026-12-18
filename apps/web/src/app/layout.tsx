import type { Metadata, Viewport } from "next";
import { cookies } from "next/headers";
import type { ReactNode } from "react";
import { ToastProvider } from "@/components/ui";
import { I18nProvider, type Lang, type Theme } from "@/lib/i18n";
import "./globals.css";
import { dirOf, isLang } from "@/lib/locales";

export const metadata: Metadata = {
  title: { default: "Ravnir", template: "%s · Ravnir" },
  description: "Ravnir — evidence-first digital forensics and incident response platform",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = { width: "device-width", initialScale: 1, themeColor: "#070b1f" };

export default async function RootLayout({ children }: { children: ReactNode }) {
  const jar = await cookies();
  const pref = jar.get("argus_lang")?.value;
  const lang: Lang = isLang(pref) ? pref : "en";
  const theme: Theme = jar.get("argus_theme")?.value === "light" ? "light" : "dark";
  return (
    <html lang={lang} dir={dirOf(lang)} data-theme={theme}>
      <body>
        <I18nProvider lang={lang} theme={theme}>
          <ToastProvider>{children}</ToastProvider>
        </I18nProvider>
      </body>
    </html>
  );
}
