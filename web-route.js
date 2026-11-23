import { createVaultHandler } from './web-host.js?handler=v2';

export const inject = ['webServer', 'connection'];
export function apply(ctx) {
  const handle = createVaultHandler(ctx);
  for (const action of ['status', 'init', 'mount', 'unmount']) {
    ctx.webServer.register({ kind: 'exact', path: `/encrypted-workspace/${action}`, async handler(req, res) {
      res.setHeader('cache-control', 'no-store');
      const end = status => { res.writeHead(status); res.end(); };
      const admission = ctx.connection.admit(req);
      if ('rejection' in admission) return end(admission.rejection);
      if (admission.peer.id !== ctx.connection.browserPeer.id) return end(403);
      if (req.method !== 'POST') { res.setHeader('allow', 'POST'); return end(405); }
      if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') return end(415);
      let size = 0;
      try {
        const chunks = [];
        for await (const chunk of req) {
          if ((size += chunk.length) > 4096) return end(413);
          chunks.push(chunk);
        }
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (msg?.type !== 'client-request' || msg.method !== action || typeof msg.rpcId !== 'string' || msg.rpcId.length > 128) return end(400);
        const result = await handle(action, msg.payload, admission.peer.signal, admission.peer);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ type: 'server-response', rpcId: msg.rpcId, result }));
      } catch { if (!res.headersSent) end(400); else res.end(); }
    } });
  }
}
