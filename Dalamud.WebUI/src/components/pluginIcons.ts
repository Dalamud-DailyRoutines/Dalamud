// Prefetch independently of row mounting. Visible <img> requests never wait
// for this queue and share Chromium's in-flight requests and HTTP cache.
const maxConcurrent = 4;
const pending = new Map<string, { users: number }>();
const active = new Map<string, HTMLImageElement>();
const failed = new Set<string>();

export function clearFailedAvatarCache() {
  failed.clear();
}

export function markIconFailed(url: string) {
  failed.add(url);
}

export function pluginIconUrl(value?: string | null) {
  const url = value?.trim();
  return url && /^https?:\/\//i.test(url) && !failed.has(url) ? url : undefined;
}

function pump() {
  for (const url of pending.keys()) {
    if (active.size >= maxConcurrent) break;
    pending.delete(url);
    if (failed.has(url)) continue;

    const image = new Image();
    active.set(url, image);
    image.referrerPolicy = 'no-referrer';
    image.fetchPriority = 'low';
    // A speculative failure must not suppress the real request.
    image.onload = image.onerror = () => {
      active.delete(url);
      pump();
    };
    image.src = url;
  }
}

export function prefetchIcon(value?: string | null) {
  const url = pluginIconUrl(value);
  if (!url || active.has(url)) return;
  const request = pending.get(url) ?? { users: 0 };
  request.users++;
  pending.set(url, request);
  pump();

  // A recycled row must not cancel another row's newer request for the same URL.
  return () => {
    if (--request.users === 0 && pending.get(url) === request) pending.delete(url);
  };
}
