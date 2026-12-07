// UI texts. The source language is English: `t('English text {0}', arg)` returns the text of the
// current language, falling back to the English text itself. Other languages live in `src/i18n/`
// as `Record<English, translation>` and are loaded on demand, so the default build carries no
// dictionary. Nothing here touches the wasm module.
//
// Placeholders: `{0}`, `{1}`... are the arguments; `{{` and `}}` are literal braces.

export type Lang = 'en' | 'es' | 'fr' | 'ja' | 'zh-Hans' | 'zh-Hant';

/** Same languages and order as the Keychat state tables; each label is the language's own name. */
export const LANGS: readonly { code: Lang; label: string }[] = [
  { code: 'en', label: 'English' },
  { code: 'es', label: 'Espa\u00f1ol' },
  { code: 'fr', label: 'Fran\u00e7ais' },
  { code: 'ja', label: '\u65e5\u672c\u8a9e' },
  { code: 'zh-Hans', label: '\u7b80\u4f53\u4e2d\u6587' },
  { code: 'zh-Hant', label: '\u7e41\u9ad4\u4e2d\u6587' },
];

/** Codes stored by earlier versions. */
const OLD_CODES: Record<string, Lang> = { zh: 'zh-Hans' };

const LANG_KEY = 'keychat-web-lang';
/** A Dedicated Worker has no localStorage: the page passes the language in the worker's name. */
const WORKER_NAME_RE = /(?:^|\s)lang=([A-Za-z-]+)/;

const loaders: Record<Exclude<Lang, 'en'>, () => Promise<{ default: Record<string, string> }>> = {
  es: () => import('./i18n/es'),
  fr: () => import('./i18n/fr'),
  ja: () => import('./i18n/ja'),
  'zh-Hans': () => import('./i18n/zh-Hans'),
  'zh-Hant': () => import('./i18n/zh-Hant'),
};

let lang: Lang = 'en';
let dict: Record<string, string> | null = null;

function isLang(value: unknown): value is Lang {
  return LANGS.some((l) => l.code === value);
}

function storedLang(): Lang {
  try {
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem(LANG_KEY);
      if (isLang(raw)) return raw;
      if (raw !== null && raw in OLD_CODES) return OLD_CODES[raw];
    } else {
      const m = WORKER_NAME_RE.exec((self as unknown as { name?: string }).name ?? '');
      if (m && isLang(m[1])) return m[1];
    }
  } catch {
    /* storage unavailable: English */
  }
  return 'en';
}

/** Load the dictionary of the chosen language. Call (and await) before any UI text is built. */
export async function initI18n(): Promise<void> {
  lang = storedLang();
  if (lang !== 'en') {
    try {
      dict = (await loaders[lang]()).default;
    } catch (err) {
      console.warn('[i18n] could not load the dictionary, using English:', err);
      lang = 'en';
    }
  }
  if (typeof document !== 'undefined') document.documentElement.lang = lang;
}

export function currentLang(): Lang {
  return lang;
}

/** Suffix for a worker's `name` so that the worker starts in the page's language. */
export function workerLangTag(): string {
  return `lang=${lang}`;
}

/** Remember the language and reload: every text is built once, at start-up. */
export function setLang(next: Lang): void {
  try {
    localStorage.setItem(LANG_KEY, next);
  } catch {
    /* ignore: the choice then lasts for nothing, the page still reloads in the old language */
  }
  location.reload();
}

export function t(text: string, ...args: unknown[]): string {
  const pattern = dict?.[text] ?? text;
  if (!pattern.includes('{') && !pattern.includes('}')) return pattern;
  return pattern.replace(/\{\{|\}\}|\{(\d+)\}/g, (m, i: string | undefined) =>
    m === '{{' ? '{' : m === '}}' ? '}' : String(args[Number(i)] ?? ''),
  );
}
