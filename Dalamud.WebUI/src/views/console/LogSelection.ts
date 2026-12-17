// Sorted, disjoint half-open ranges of logical row IDs. Large Shift selections
// don't require allocating an item for every line in the virtualized viewport.
export type LogRange = readonly [number, number];

export function selectRows(base: readonly LogRange[], anchor: number, row: number, toggle: boolean): LogRange[] {
  let start = Math.min(anchor, row);
  let end = Math.max(anchor, row) + 1;
  const result: LogRange[] = [];
  for (const [i, [a, b]] of base.entries()) {
    if (toggle && anchor === row && a <= row && row < b) {
      if (a < row) result.push([a, row]);
      if (row + 1 < b) result.push([row + 1, b]);
      return result.concat(base.slice(i + 1));
    }
    if (a > end) return [...result, [start, end], ...base.slice(i)];
    if (b < start) result.push([a, b]);
    else {
      start = Math.min(start, a);
      end = Math.max(end, b);
    }
  }
  result.push([start, end]);
  return result;
}
