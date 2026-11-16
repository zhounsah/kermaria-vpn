import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
export type Language = "fr" | "en";
const storageKey = "kermaria.console.language.v1";
function storedLanguage(): Language {
  try { return localStorage.getItem(storageKey) === "en" ? "en" : "fr"; } catch { return "fr"; }
}
let currentLanguage = storedLanguage();
export function translate(fr: string, en: string): string { return currentLanguage === "fr" ? fr : en; }
type LanguageContext = { language: Language; setLanguage: (language: Language) => void; t: (fr: string, en: string) => string };
const context = createContext<LanguageContext | null>(null);
export function LanguageProvider({ children }: { children: ReactNode }) {
  const [language, updateLanguage] = useState<Language>(storedLanguage);
  currentLanguage = language;
  useEffect(() => { document.documentElement.lang = language; }, [language]);
  const value = useMemo(() => ({ language, setLanguage(next: Language) {
    if (next !== "fr" && next !== "en") return;
    currentLanguage = next;
    updateLanguage(next);
    try { localStorage.setItem(storageKey, next); } catch { /* The preference still applies for this session. */ }
  }, t: (fr: string, en: string) => language === "fr" ? fr : en }), [language]);
  return <context.Provider value={value}>{children}</context.Provider>;
}
export function useLanguage(): LanguageContext {
  const value = useContext(context);
  if (!value) throw new Error("LanguageProvider is required");
  return value;
}
