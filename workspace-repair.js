/**
 * Return encrypted sessions that no Workspace accounts for to the Workspace
 * registered at their canonical cwd, placing each by creation time among the
 * members that stayed. A session whose directory has no Workspace (a removed
 * project) stays Ungrouped, matching the registry's own removal semantics.
 *
 * @param options.registry - The `workspaceRegistry` service instance.
 * @param options.vault - The readable encrypted session store.
 * @param options.stat - Header lookup for sessions that are already members.
 * @param options.log - Optional logger for placements that failed.
 * @returns the session ids moved back and the ones left alone.
 */
export async function reattachUngrouped({ registry, vault, stat, log }) {
  const accounted = new Set(), createdAt = new Map();
  for (const workspace of registry.list()) for (const id of workspace.sessionIds) accounted.add(id);
  // Oldest first, so each placement sees only members at or above its own age.
  const rows = (await vault.list())
    .filter(({ header }) => !accounted.has(header.id))
    .sort((left, right) => left.header.createdAt - right.header.createdAt);
  const attached = [], skipped = [];
  for (const { header } of rows) {
    let workspace;
    try { workspace = await registry.resolveByPath(header.cwd); }
    catch (error) { log?.warn(`encrypted-workspace: cannot place session '${header.id}': ${String(error)}`); }
    if (!workspace) { skipped.push(header.id); continue; }
    const seen = createdAt.get(workspace.id) ?? new Map();
    createdAt.set(workspace.id, seen);
    try {
      await workspace.attachSession(header.id);
      // Attach prepends. Move the session just before the first current member
      // older than it, or to the end when every member is newer.
      await workspace.insertSessionBefore(header.id, await firstOlder(workspace, header, seen, stat));
      attached.push(header.id);
    } catch (error) {
      log?.warn(`encrypted-workspace: session '${header.id}' was not returned to '${workspace.path}': ${String(error)}`);
      skipped.push(header.id);
    }
  }
  return { attached, skipped };
}

async function firstOlder(workspace, header, seen, stat) {
  for (const id of workspace.sessionIds) {
    if (id === header.id) continue;
    let time = seen.get(id);
    if (time === undefined) {
      try { time = (await stat(id))?.header.createdAt ?? Number.MAX_SAFE_INTEGER; }
      catch { time = Number.MAX_SAFE_INTEGER; }
      seen.set(id, time);
    }
    if (time < header.createdAt) return id;
  }
  return undefined;
}
