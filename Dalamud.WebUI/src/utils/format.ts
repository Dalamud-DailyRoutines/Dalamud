export function formatDownloadCount(count: number): string {
  if (!Number.isFinite(count) || count <= 0) return '0';
  if (count >= 100_000_000) {
    const val = (count / 100_000_000).toFixed(1).replace(/\.0$/, '');
    return `${val}亿`;
  }
  if (count >= 10_000) {
    const val = (count / 10_000).toFixed(1).replace(/\.0$/, '');
    return `${val}万`;
  }
  return String(Math.round(count));
}
