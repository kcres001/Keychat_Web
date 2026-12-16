
import { t } from './i18n';// Minimal theme manager (zero purple): default is clean light, with dark graphite & system auto.

export type ThemeMode = 'light' | 'dark' | 'system';

const THEME_KEY = 'keychat-web-theme-v1';

export function loadThemeMode(): ThemeMode {
  try {
    const raw = localStorage.getItem(THEME_KEY);
    if (raw === 'light' || raw === 'dark' || raw === 'system') return raw;
  } catch {
    /* ignore */
  }
  return 'light';
}

export function resolveTheme(mode: ThemeMode): 'light' | 'dark' {
  if (mode === 'light' || mode === 'dark') return mode;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function applyThemeMode(mode: ThemeMode): 'light' | 'dark' {
  try {
    localStorage.setItem(THEME_KEY, mode);
  } catch {
    /* ignore */
  }
  const effective = resolveTheme(mode);
  document.documentElement.dataset.theme = effective;
  document.documentElement.dataset.themeMode = mode;
  document.documentElement.style.colorScheme = effective;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', effective === 'dark' ? '#111214' : '#ffffff');
  return effective;
}

export function initTheme(): ThemeMode {
  const mode = loadThemeMode();
  applyThemeMode(mode);
  window.matchMedia?.('(prefers-color-scheme: dark)').addEventListener('change', () => {
    if (loadThemeMode() === 'system') applyThemeMode('system');
  });
  return mode;
}

export const THEME_LABELS: Record<ThemeMode, string> = {
  light: t("☀️ Light"),
  dark: t("🌙 Dark"),
  system: t("🖥 Auto"),
};

export function nextThemeMode(cur: ThemeMode): ThemeMode {
  if (cur === 'light') return 'dark';
  if (cur === 'dark') return 'system';
  return 'light';
}
