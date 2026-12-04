import { useCallback, useEffect, useState } from 'react';

export type ThemeChoice = 'system' | 'light' | 'dark';
export type VisualTheme = 'modern' | 'classic';

const COLOR_MODE_KEY = 'ua-theme';
const VISUAL_THEME_KEY = 'ua-visual-theme';
const COLOR_MODE_EVENT = 'ua:theme-change';
const VISUAL_THEME_EVENT = 'ua:visual-theme-change';

export function readColorMode(): ThemeChoice {
  try {
    const v = localStorage.getItem(COLOR_MODE_KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

export function readVisualTheme(): VisualTheme {
  try {
    const v = localStorage.getItem(VISUAL_THEME_KEY);
    return v === 'classic' ? 'classic' : 'modern';
  } catch {
    return 'modern';
  }
}

export function applyColorMode(choice: ThemeChoice) {
  const dark =
    choice === 'dark' || (choice === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.classList.toggle('dark', dark);
}

export function applyVisualTheme(visual: VisualTheme) {
  if (visual === 'classic') {
    document.documentElement.setAttribute('data-theme', 'classic');
  } else {
    document.documentElement.removeAttribute('data-theme');
  }
}

/** Light / dark / follow-the-OS color mode, persisted per browser and synced across components. */
export function useTheme() {
  const [choice, setChoiceState] = useState<ThemeChoice>(readColorMode);

  useEffect(() => {
    applyColorMode(choice);
    if (choice !== 'system') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => applyColorMode('system');
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [choice]);

  useEffect(() => {
    const sync = () => setChoiceState(readColorMode());
    window.addEventListener(COLOR_MODE_EVENT, sync);
    window.addEventListener('storage', sync);
    return () => {
      window.removeEventListener(COLOR_MODE_EVENT, sync);
      window.removeEventListener('storage', sync);
    };
  }, []);

  const set = useCallback((next: ThemeChoice) => {
    try {
      if (next === 'system') localStorage.removeItem(COLOR_MODE_KEY);
      else localStorage.setItem(COLOR_MODE_KEY, next);
    } catch {
      /* storage unavailable: theme still applies for this session */
    }
    applyColorMode(next);
    setChoiceState(next);
    window.dispatchEvent(new Event(COLOR_MODE_EVENT));
  }, []);

  return { choice, setChoice: set };
}

/** Visual design theme ('modern' redesigned look vs 'classic' previous Slate/Blue look), persisted per browser. */
export function useVisualTheme() {
  const [visualTheme, setVisualThemeState] = useState<VisualTheme>(readVisualTheme);

  useEffect(() => {
    applyVisualTheme(visualTheme);
  }, [visualTheme]);

  useEffect(() => {
    const sync = () => setVisualThemeState(readVisualTheme());
    window.addEventListener(VISUAL_THEME_EVENT, sync);
    window.addEventListener('storage', sync);
    return () => {
      window.removeEventListener(VISUAL_THEME_EVENT, sync);
      window.removeEventListener('storage', sync);
    };
  }, []);

  const set = useCallback((next: VisualTheme) => {
    try {
      if (next === 'modern') localStorage.removeItem(VISUAL_THEME_KEY);
      else localStorage.setItem(VISUAL_THEME_KEY, next);
    } catch {
      /* storage unavailable: visual theme still applies for this session */
    }
    applyVisualTheme(next);
    setVisualThemeState(next);
    window.dispatchEvent(new Event(VISUAL_THEME_EVENT));
  }, []);

  return { visualTheme, setVisualTheme: set };
}

/** True while the dark class is on <html>; re-renders when it flips (for charts). */
export function useIsDark() {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'));
  useEffect(() => {
    const obs = new MutationObserver(() => setDark(document.documentElement.classList.contains('dark')));
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => obs.disconnect();
  }, []);
  return dark;
}

/** True while data-theme="classic" is active on <html>; re-renders immediately when switched. */
export function useIsClassic() {
  const [classic, setClassic] = useState(() => document.documentElement.getAttribute('data-theme') === 'classic');
  useEffect(() => {
    const obs = new MutationObserver(() =>
      setClassic(document.documentElement.getAttribute('data-theme') === 'classic')
    );
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => obs.disconnect();
  }, []);
  return classic;
}
