import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { apply } from '../web-api-v3.js';

import { createRequire } from 'node:module';
const load = createRequire(process.env.DSH_INSTALL_DIR + '/package.json');
const { apply: callback } = load('@deepseek-ai/dsh-host-authentication-token');
const owner = { id: 'login', principal: { kind: 'owner' }, interactions: 'answer', signal: new AbortController().signal,
  ctx: { fiber: { parent: { fiber: { runtime: { callback } } } } } };

// Exercise the shipped route without submitting a password or touching a vault.
test('convert is owner-only and requires an encrypted one-time challenge', async () => {
  let peer = owner;
  const routes = new Map();
  apply({ get: () => ({ lookup: p => p === owner && {} }), effect: cb => cb(),
    webServer: { register: spec => { assert.equal(spec.auth, 'required'); routes.set(spec.path, spec.handler); } } });
  const handler = routes.get('/encrypted-workspace-v3/convert');
  async function send(payload) {
    const req = Object.assign(Readable.from([Buffer.from(JSON.stringify({ type: 'client-request', rpcId: '1', method: 'convert', payload }))]), { method: 'POST', headers: { 'content-type': 'application/json' } });
    const res = { setHeader() {}, writeHead(status) { this.status = status; }, end(body) { this.body = body; } };
    await handler(req, res, peer); return res;
  }
  for (const payload of [{}, { password: 'example' }, { source: '/tmp/source', destination: '/tmp/dest' }]) {
    assert.equal(JSON.parse((await send(payload)).body).result.error.code, 'INVALID_REQUEST');
  }
  const sealed = { challenge: 'a'.repeat(32), ciphertext: 'a'.repeat(342) + '==' };
  assert.equal(JSON.parse((await send(sealed)).body).result.error.code, 'EXPIRED');
  for (peer of [undefined, { ...owner }, { ...owner, ctx: null }, { ...owner, principal: { kind: 'guest' } }]) {
    assert.equal((await send(sealed)).status, 403);
  }
});
