'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
require('dotenv').config();
const express = require('express');
const { WebSocket, WebSocketServer } = require('ws');

const DEFAULT_MAX_BLOB_SIZE = 100 * 1024 * 1024;
const DEFAULT_MAX_PENDING = 100;
const DEFAULT_TTL_HOURS = 24;
const SWEEP_INTERVAL_MS = 60 * 1000;

function positiveInteger(value, fallback, name) {
  const parsed = Number(value ?? fallback);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive integer`);
  }
  return parsed;
}

function safeEqual(left, right) {
  const leftBytes = Buffer.from(left, 'utf8');
  const rightBytes = Buffer.from(right, 'utf8');
  return leftBytes.length === rightBytes.length &&
    crypto.timingSafeEqual(leftBytes, rightBytes);
}

function validUserId(value) {
  return typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 128 &&
    !/[\u0000-\u001f\u007f]/.test(value);
}

function createRelay(options = {}) {
  const authToken = options.authToken ?? process.env.AUTH_TOKEN;
  if (typeof authToken !== 'string' || authToken.length < 32) {
    throw new Error('AUTH_TOKEN must contain at least 32 characters');
  }
  const maxBlobSize = positiveInteger(
    options.maxBlobSize ?? process.env.MAX_BLOB_SIZE,
    DEFAULT_MAX_BLOB_SIZE,
    'MAX_BLOB_SIZE',
  );
  const maxPending = positiveInteger(
    options.maxPending ?? process.env.MAX_PENDING,
    DEFAULT_MAX_PENDING,
    'MAX_PENDING',
  );
  const ttlMs = positiveInteger(
    options.ttlHours ?? process.env.TTL_HOURS,
    DEFAULT_TTL_HOURS,
    'TTL_HOURS',
  ) * 60 * 60 * 1000;
  const boxes = new Map();
  const presence = new Map();
  const sockets = new Map();
  const app = express();
  let wss = null;

  app.disable('x-powered-by');
  app.get('/', (_req, res) => {
    res.status(200).json({ ok: true, service: 'two-relay' });
  });
  app.get('/health', (_req, res) => {
    res.status(200).json({ ok: true });
  });
  app.use((req, res, next) => {
    const supplied = req.get('X-Auth') ?? '';
    if (!safeEqual(supplied, authToken)) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    return next();
  });

  app.post(
    '/boxes',
    express.raw({
      type: 'application/octet-stream',
      limit: maxBlobSize,
    }),
    (req, res) => {
      if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
        return res.status(400).json({ error: 'Ciphertext body is required' });
      }
      const recipient = req.get('X-To-User');
      if (!validUserId(recipient)) {
        return res.status(400).json({ error: 'Valid X-To-User header is required' });
      }
      if (boxes.size >= maxPending) {
        return res.status(429).json({ error: 'Pending quota reached' });
      }
      const id = crypto.randomUUID();
      boxes.set(id, {
        recipient,
        ciphertext: Buffer.from(req.body),
        createdAt: Date.now(),
      });
      res.set('X-Box-Id', id);
      const recipientSocket = sockets.get(recipient);
      if (recipientSocket && recipientSocket.readyState === WebSocket.OPEN) {
        recipientSocket.send(JSON.stringify({ type: 'box_available', boxId: id }));
      }
      return res.status(201).end();
    },
  );

  app.get('/boxes/pending', (req, res) => {
    const userId = req.get('X-User');
    if (!validUserId(userId)) {
      return res.status(400).json({ error: 'Valid X-User header is required' });
    }
    presence.set(userId, Date.now());
    const partnerId = req.get('X-Partner');
    if (validUserId(partnerId)) {
      const lastSeen = presence.get(partnerId);
      if (lastSeen !== undefined) {
        res.set('X-Partner-Last-Seen', String(lastSeen));
      }
    }
    const ids = [];
    for (const [id, box] of boxes) {
      if (box.recipient === userId) ids.push(id);
    }
    res.set('X-Box-Ids', ids.join(','));
    return res.status(204).end();
  });

  app.get('/boxes/:id', (req, res) => {
    const userId = req.get('X-User');
    if (!validUserId(userId)) {
      return res.status(400).json({ error: 'Valid X-User header is required' });
    }
    const box = boxes.get(req.params.id);
    if (!box || box.recipient !== userId) {
      return res.status(404).json({ error: 'Box not found' });
    }
    res.set('Content-Type', 'application/octet-stream');
    res.set('Cache-Control', 'no-store');
    return res.status(200).send(box.ciphertext);
  });

  app.delete('/boxes/:id', (req, res) => {
    const userId = req.get('X-User');
    if (!validUserId(userId)) {
      return res.status(400).json({ error: 'Valid X-User header is required' });
    }
    const box = boxes.get(req.params.id);
    if (!box || box.recipient !== userId) {
      return res.status(404).json({ error: 'Box not found' });
    }
    box.ciphertext.fill(0);
    boxes.delete(req.params.id);
    return res.status(204).end();
  });

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error?.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Ciphertext exceeds configured size limit' });
    }
    if (error instanceof SyntaxError) {
      return res.status(400).json({ error: 'Malformed request' });
    }
    return res.status(500).json({ error: 'Internal server error' });
  });

  const sweep = setInterval(() => {
    const cutoff = Date.now() - ttlMs;
    for (const [id, box] of boxes) {
      if (box.createdAt < cutoff) {
        box.ciphertext.fill(0);
        boxes.delete(id);
      }
    }
    const presenceCutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
    for (const [userId, lastSeen] of presence) {
      if (lastSeen < presenceCutoff) presence.delete(userId);
    }
  }, SWEEP_INTERVAL_MS);
  sweep.unref();

  function attachServer(httpServer) {
    wss = new WebSocketServer({ server: httpServer, path: '/ws' });
    wss.on('connection', (ws, req) => {
      const supplied = req.headers['x-auth'] ?? '';
      if (typeof supplied !== 'string' || !safeEqual(supplied, authToken)) {
        ws.close(4401, 'Unauthorized');
        return;
      }
      const url = new URL(req.url ?? '/ws', 'http://localhost');
      const userId = req.headers['x-user'] ?? url.searchParams.get('userId') ?? '';
      if (!validUserId(userId)) {
        ws.close(4400, 'Valid userId is required');
        return;
      }
      sockets.set(userId, ws);
      presence.set(userId, Date.now());

      ws.on('message', (raw) => {
        presence.set(userId, Date.now());
        let msg;
        try {
          msg = JSON.parse(String(raw));
        } catch {
          return;
        }
        if (!msg || typeof msg !== 'object') return;
        const recipient = msg.to;
        if (!validUserId(recipient) || typeof msg.type !== 'string') return;
        const target = sockets.get(recipient);
        if (target && target.readyState === WebSocket.OPEN) {
          target.send(JSON.stringify({
            from: userId,
            type: msg.type,
            payload: msg.payload ?? null,
          }));
        }
      });

      ws.on('close', () => {
        if (sockets.get(userId) === ws) {
          sockets.delete(userId);
        }
      });
    });
    return wss;
  }

  return {
    app,
    boxes,
    presence,
    sockets,
    attachServer,
    dispose() {
      clearInterval(sweep);
      for (const ws of sockets.values()) {
        try {
          ws.close();
        } catch {}
      }
      sockets.clear();
      if (wss) {
        try {
          wss.close();
        } catch {}
      }
      for (const box of boxes.values()) box.ciphertext.fill(0);
      boxes.clear();
      presence.clear();
    },
  };
}

if (require.main === module) {
  const relay = createRelay();
  const port = positiveInteger(process.env.PORT, 8080, 'PORT');
  const host = process.env.HOST ?? '0.0.0.0';
  const server = http.createServer(relay.app);
  relay.attachServer(server);
  server.listen(port, host, () => {
    console.log(`Two relay listening on ${host}:${port}`);
  });
  let stopping = false;
  const shutdown = (signal) => {
    if (stopping) return;
    stopping = true;
    relay.dispose();
    server.close(() => {
      console.log(`Two relay stopped (${signal})`);
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

module.exports = { createRelay };
