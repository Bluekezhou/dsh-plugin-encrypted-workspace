import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { apply } from '../web-api-v3.js';

// Exercise the shipped route without submitting a password or touching a vault.
test('convert is owner-only and requires an encrypted one-time challenge', async () => {
  let peer = { id: 'browser', principal: { kind: 'owner' }, signal: new AbortController().signal };
  const routes = new Map();
  apply({ connection: { browserPeer: peer, admit: () => ({ peer }) }, effect: cb => cb(),
    webServer: { register: spec => routes.set(spec.path, spec.handler) } });
  const handler = routes.get('/encrypted-workspace-v3/convert');
  async function send(payload) {
    const req = Object.assign(Readable.from([Buffer.from(JSON.stringify({ type: 'client-request', rpcId: '1', method: 'convert', payload }))]), { method: 'POST', headers: { 'content-type': 'application/json' } });
    const res = { setHeader() {}, writeHead(status) { this.status = status; }, end(body) { this.body = body; } };
    await handler(req, res); return res;
  }
  for (const payload of [{}, { password: 'example' }, { source: '/tmp/source', destination: '/tmp/dest' }]) {
    assert.equal(JSON.parse((await send(payload)).body).result.error.code, 'INVALID_REQUEST');
  }
  const sealed = { challenge: 'a'.repeat(32), ciphertext: 'a'.repeat(342) + '==' };
  assert.equal(JSON.parse((await send(sealed)).body).result.error.code, 'EXPIRED');
  peer = { ...peer, principal: { kind: 'guest' } };
  assert.equal(JSON.parse((await send(sealed)).body).result.error.code, 'FORBIDDEN');
});
