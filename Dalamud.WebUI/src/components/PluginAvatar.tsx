import { cn } from '@dalamud-dr/ui';
import { useEffect, useState } from 'react';

interface PluginAvatarProps {
  readonly name: string;
  readonly iconUrl?: string | null;
  readonly size?: number;
  readonly className?: string;
}

const AVATAR_PALETTES = [
  'from-sky-500/28 to-blue-600/32 text-[color:var(--ui-text)] border-sky-500/35',
  'from-indigo-500/28 to-violet-600/32 text-[color:var(--ui-text)] border-indigo-500/35',
  'from-emerald-500/28 to-teal-600/32 text-[color:var(--ui-text)] border-emerald-500/35',
  'from-rose-500/28 to-pink-600/32 text-[color:var(--ui-text)] border-rose-500/35',
  'from-amber-500/28 to-orange-600/32 text-[color:var(--ui-text)] border-amber-500/35',
  'from-cyan-500/28 to-sky-600/32 text-[color:var(--ui-text)] border-cyan-500/35',
  'from-fuchsia-500/28 to-purple-600/32 text-[color:var(--ui-text)] border-fuchsia-500/35',
  'from-lime-500/28 to-emerald-600/32 text-[color:var(--ui-text)] border-lime-500/35',
] as const;

const FAILED_ICON_URLS = new Set<string>();

export function clearFailedAvatarCache(): void {
  FAILED_ICON_URLS.clear();
}

function isSafeIconUrl(url: string | undefined): url is string {
  return Boolean(url && /^https?:\/\//i.test(url));
}

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function extractMonogram(name: string): string {
  const cleaned = name.trim();
  if (!cleaned) return '?';

  const words = cleaned.split(/[\s._-]+/).filter(Boolean);
  if (words.length >= 2) {
    const first = [...words[0]][0] ?? '';
    const second = [...words[1]][0] ?? '';
    return `${first}${second}`.toUpperCase();
  }

  const caps = cleaned.match(/[A-Z0-9]/g);
  if (caps && caps.length >= 2) {
    return `${caps[0]}${caps[1]}`.toUpperCase();
  }

  return [...cleaned].slice(0, 2).join('').toUpperCase();
}

export function PluginAvatar({ name, iconUrl, size = 34, className }: PluginAvatarProps) {
  const rawUrl = iconUrl?.trim();
  const validUrl = isSafeIconUrl(rawUrl) && !FAILED_ICON_URLS.has(rawUrl) ? rawUrl : undefined;
  const [loadedUrl, setLoadedUrl] = useState<string | null>(null);
  const [failedUrl, setFailedUrl] = useState<string | null>(null);

  useEffect(() => {
    setLoadedUrl(null);
    setFailedUrl(null);
  }, [validUrl]);

  const showImg = Boolean(validUrl && failedUrl !== validUrl);
  const imgReady = showImg && loadedUrl === validUrl;
  const palette = AVATAR_PALETTES[hashString(name) % AVATAR_PALETTES.length];
  const monogram = extractMonogram(name);

  return (
    <div
      style={{ width: size, height: size }}
      className={cn(
        'relative flex shrink-0 items-center justify-center overflow-hidden rounded-[6px] border bg-gradient-to-br',
        'shadow-[inset_0_1px_0_rgba(255,255,255,0.22)] select-none',
        imgReady ? 'border-[color:var(--ui-border)] bg-[color:var(--ui-surface-control)]' : palette,
        className,
      )}
    >
      <span
        className={cn(
          'font-mono text-[11px] font-bold tracking-tight transition-opacity duration-150',
          imgReady ? 'opacity-0' : 'opacity-100',
        )}
      >
        {monogram}
      </span>
      {showImg && (
        <img
          src={validUrl}
          alt={name}
          loading="lazy"
          decoding="async"
          referrerPolicy="no-referrer"
          onLoad={() => setLoadedUrl(validUrl ?? null)}
          onError={() => {
            if (validUrl) {
              FAILED_ICON_URLS.add(validUrl);
              setFailedUrl(validUrl);
            }
          }}
          className={cn(
            'absolute inset-[3px] h-[calc(100%-6px)] w-[calc(100%-6px)] rounded-[3px]',
            'object-contain transition-opacity duration-150',
            imgReady ? 'opacity-100' : 'opacity-0',
          )}
        />
      )}
    </div>
  );
}
