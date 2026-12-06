/**
 * Keep encrypted sessions attached to their Workspace while the gated volume
 * denies lookups.
 *
 * `dsh-workspace` validates an accounted session by resolving its immutable
 * header cwd with realpath, and preserves membership only when that fails with
 * ENOENT. The gate answers an unauthorized Host with EACCES, so the registry
 * filters every encrypted session on read and prunes it from the durable record
 * at the next Workspace write (for example when a new session is created there).
 * The index holds the cwd fact verified while the volume was readable, so vouch
 * for it here: a session whose verified canonical cwd equals the Workspace path
 * remains a member.
 *
 * Every `WorkspaceEntity` reaches the registry through this one `host` object,
 * so the wrap applies to the entities built before it as well. The shape is
 * internal to dsh-workspace: when it is not found, nothing is patched and the
 * caller is expected to report it.
 *
 * @param registry - The `workspaceRegistry` service instance.
 * @param index - The vault index holding verified canonical cwds.
 * @returns the restore function, or `undefined` when the registry has no such hook.
 */
export function retainVaultMembers(registry, index) {
  const host = registry?.host;
  if (typeof host?.candidateMatches !== 'function') return undefined;
  const original = host.candidateMatches;
  if (original.vaultRetained) return original.restore;
  const retained = function (id, path) { return original.call(this, id, path) || index.matches(id, path); };
  const restore = () => { if (host.candidateMatches === retained) host.candidateMatches = original; };
  Object.defineProperties(retained, { vaultRetained: { value: true }, restore: { value: restore } });
  host.candidateMatches = retained;
  return restore;
}
