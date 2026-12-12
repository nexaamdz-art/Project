import type { IncomingMessage, ServerResponse } from 'node:http';
import { processRegister, readJsonBody, sendJson } from '../lib/registration.js';

export default async function handler(
  req: IncomingMessage & { body?: unknown; ip?: string },
  res: ServerResponse,
): Promise<void> {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { ok: false, code: 'method_not_allowed', message: 'Method not allowed.' });
    return;
  }

  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (!ct.includes('application/json')) {
    sendJson(res, 415, { ok: false, code: 'unsupported_media_type', message: 'JSON content-type required.' });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    sendJson(res, 400, { ok: false, code: 'invalid_json', message: 'Invalid request payload.' });
    return;
  }

  const result = await processRegister({
    body,
    headers: req.headers,
    remoteIp: req.ip || req.socket?.remoteAddress,
  });

  sendJson(res, result.status, result.body);
}
