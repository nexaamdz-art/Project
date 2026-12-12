import type { IncomingMessage, ServerResponse } from 'node:http';
import { processVerifyEmail, sendHtml } from '../lib/registration.js';

export default async function handler(
  req: IncomingMessage & { query?: Record<string, string | string[]>; ip?: string },
  res: ServerResponse,
): Promise<void> {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    sendHtml(res, 405, '<p>Method not allowed.</p>');
    return;
  }

  let token: unknown = req.query?.token;
  if (!token && req.url) {
    try {
      token = new URL(req.url, 'http://localhost').searchParams.get('token') || '';
    } catch {
      token = '';
    }
  }
  if (Array.isArray(token)) token = token[0] || '';

  const result = await processVerifyEmail({
    token,
    headers: req.headers,
    remoteIp: req.ip || req.socket?.remoteAddress,
  });

  sendHtml(res, result.status, result.html);
}
