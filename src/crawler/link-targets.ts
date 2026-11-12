/** Select unique uncached targets; already observed pages use no additional-check budget. */
export function selectAdditionalLinkTargets(
  targets: Iterable<string>,
  observedTargets: { has(url: string): boolean },
  maximum: number,
): string[] {
  if (maximum <= 0) return [];
  const selected = new Set<string>();
  for (const target of targets) {
    if (observedTargets.has(target)) continue;
    selected.add(target);
    if (selected.size >= maximum) break;
  }
  return [...selected];
}
