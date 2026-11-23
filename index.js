import { workspaceStatus } from './mount-status.js';

export const inject = ['tools', 'workingDirectory'];
export function apply(ctx) {
  ctx.effect(() => ctx.tools.register({
    name: 'encrypted_workspace_status',
    description: 'Identify the mount containing the current session directory on the Linux host. Reports gocryptfs, not-detected (other encryption is possible), or unavailable. Read-only.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: {
      schema: {
        type: 'object', additionalProperties: false, required: ['status', 'mountPoint', 'fsType'],
        properties: {
          status: { type: 'string', enum: ['gocryptfs', 'not-detected', 'unavailable'] },
          mountPoint: { oneOf: [{ type: 'string' }, { type: 'null' }] },
          fsType: { oneOf: [{ type: 'string' }, { type: 'null' }] },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).length) throw new Error('No arguments accepted.');
      const session = exec.agent?.session;
      return workspaceStatus(session && ctx.workingDirectory.get(session), exec.signal);
    },
  }));
}
