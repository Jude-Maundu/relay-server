'use strict';

const assert = require('node:assert/strict');
const { after, before, test } = require('node:test');
const { createRelay } = require('../server');
const { WebSocket } = require('ws');

const token = 'test-secret-token-with-at-least-thirty-two-characters';
let relay;
let server;
let baseUrl;

before(async () => {
  relay = createRelay({ authToken: token, maxPending: 1, maxBlobSize: 64 });
  server = relay.app.listen(0, '127.0.0.1');
  relay.attachServer(server);
  await new Promise((resolve) => server.once('listening', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  relay.dispose();
  await new Promise((resolve) => server.close(resolve));
});

function auth(headers = {}) {
  return { 'X-Auth': token, ...headers };
}

test('exposes unauthenticated health check for hosting providers', async () => {
  const response = await fetch(`${baseUrl}/health`);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.ok, true);
});

test('requires shared-secret authentication', async () => {
  const response = await fetch(`${baseUrl}/boxes/pending`, {
    headers: { 'X-User': 'receiver' },
  });
  assert.equal(response.status, 401);
});

test('stores binary ciphertext for its recipient and deletes on request', async () => {
  const ciphertext = Buffer.from([0, 255, 17, 0, 32]);
  const upload = await fetch(`${baseUrl}/boxes`, {
    method: 'POST',
    headers: auth({
      'Content-Type': 'application/octet-stream',
      'X-To-User': 'receiver',
    }),
    body: ciphertext,
  });
  assert.equal(upload.status, 201);
  const id = upload.headers.get('X-Box-Id');
  assert.ok(id);

  const pending = await fetch(`${baseUrl}/boxes/pending`, {
    headers: auth({ 'X-User': 'receiver' }),
  });
  assert.equal(pending.status, 204);
  assert.equal(pending.headers.get('X-Box-Ids'), id);

  const wrongUser = await fetch(`${baseUrl}/boxes/${id}`, {
    headers: auth({ 'X-User': 'another-user' }),
  });
  assert.equal(wrongUser.status, 404);

  const download = await fetch(`${baseUrl}/boxes/${id}`, {
    headers: auth({ 'X-User': 'receiver' }),
  });
  assert.deepEqual(Buffer.from(await download.arrayBuffer()), ciphertext);

  const deletion = await fetch(`${baseUrl}/boxes/${id}`, {
    method: 'DELETE',
    headers: auth({ 'X-User': 'receiver' }),
  });
  assert.equal(deletion.status, 204);
  const missing = await fetch(`${baseUrl}/boxes/${id}`, {
    headers: auth({ 'X-User': 'receiver' }),
  });
  assert.equal(missing.status, 404);
});

test('enforces global pending quota and size limit', async () => {
  const headers = auth({
    'Content-Type': 'application/octet-stream',
    'X-To-User': 'quota-user',
  });
  const first = await fetch(`${baseUrl}/boxes`, {
    method: 'POST',
    headers,
    body: Buffer.from([1]),
  });
  assert.equal(first.status, 201);
  const second = await fetch(`${baseUrl}/boxes`, {
    method: 'POST',
    headers: auth({
      'Content-Type': 'application/octet-stream',
      'X-To-User': 'different-recipient',
    }),
    body: Buffer.from([2]),
  });
  assert.equal(second.status, 429);

  const oversized = await fetch(`${baseUrl}/boxes`, {
    method: 'POST',
    headers: auth({
      'Content-Type': 'application/octet-stream',
      'X-To-User': 'other',
    }),
    body: Buffer.alloc(65),
  });
  assert.equal(oversized.status, 413);
});

test('relays WebSocket signaling messages between paired users', async () => {
  const wsUrl = baseUrl.replace('http://', 'ws://') + '/ws';
  const alice = new WebSocket(`${wsUrl}?userId=alice`, { headers: auth() });
  const bob = new WebSocket(`${wsUrl}?userId=bob`, { headers: auth() });

  await Promise.all([
    new Promise((resolve) => alice.once('open', resolve)),
    new Promise((resolve) => bob.once('open', resolve)),
  ]);

  const received = new Promise((resolve) => {
    bob.once('message', (data) => resolve(JSON.parse(String(data))));
  });

  alice.send(JSON.stringify({
    to: 'bob',
    type: 'call_offer',
    payload: { sdp: 'encrypted-sdp' },
  }));

  const msg = await received;
  assert.equal(msg.from, 'alice');
  assert.equal(msg.type, 'call_offer');
  assert.deepEqual(msg.payload, { sdp: 'encrypted-sdp' });

  alice.close();
  bob.close();
});
