export const WATCH_KEY = 'brechas-sur-watchlist';
export const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export function sanitizeWatchlist(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  const clean: string[] = [];
  const seen = new Set<string>();
  for (const item of val) {
    if (typeof item === 'string' && item.length <= 120 && SLUG_RE.test(item) && !seen.has(item)) {
      seen.add(item);
      clean.push(item);
      if (clean.length >= 200) break;
    }
  }
  return clean;
}

export function getWatchlist(): string[] {
  try {
    const raw = localStorage.getItem(WATCH_KEY);
    return raw ? sanitizeWatchlist(JSON.parse(raw)) : [];
  } catch {
    return [];
  }
}

export function saveWatchlist(items: string[]): string[] {
  const clean = sanitizeWatchlist(items);
  try {
    localStorage.setItem(WATCH_KEY, JSON.stringify(clean));
  } catch {}
  window.dispatchEvent(new CustomEvent('watchlist-change', { detail: clean }));
  return clean;
}

export function onWatchlistChange(callback: (items: string[]) => void): void {
  window.addEventListener('watchlist-change', () => {
    callback(getWatchlist());
  });
  window.addEventListener('storage', (e) => {
    if (e.key === WATCH_KEY || e.key === null) {
      callback(getWatchlist());
    }
  });
}
