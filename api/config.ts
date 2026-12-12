import type { IncomingMessage, ServerResponse } from 'node:http';
import { getPublicSecurityConfig, sendJson } from '../lib/registration.js';

export default function handler(req: IncomingMessage, res: ServerResponse): void {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    sendJson(res, 405, { ok: false, code: 'method_not_allowed' });
    return;
  }
  sendJson(res, 200, getPublicSecurityConfig());
}
