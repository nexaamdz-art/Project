import { createHash, randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';

export type Lang = 'ar' | 'fr' | 'en';

export interface RegisterPayload {
  name?: unknown;
  email?: unknown;
  dept?: unknown;
  area?: unknown;
  msg?: unknown;
  consent?: unknown;
  lang?: unknown;
  turnstileToken?: unknown;
  botField?: unknown;
  companyWebsite?: unknown;
  formStartedAt?: unknown;
}

export interface RegEnv {
  SUPABASE_URL?: string;
  SUPABASE_SERVICE_ROLE_KEY?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  TURNSTILE_ALLOWED_HOSTNAMES?: string;
  GMAIL_WEBHOOK_URL?: string;
  GMAIL_SECRET?: string;
  RESEND_API_KEY?: string;
  FROM_EMAIL?: string;
  REPLY_TO?: string;
  SITE_URL?: string;
  SECURITY_HASH_SALT?: string;
  RATE_SURGE_THRESHOLD?: string;
  ADMIN_EMAIL?: string;
}

export interface SupabaseStore {
  select: <T = Record<string, unknown>>(table: string, query: string) => Promise<T[]>;
  insert: <T = Record<string, unknown>>(table: string, row: Record<string, unknown>) => Promise<T[]>;
  update: <T = Record<string, unknown>>(table: string, filterQuery: string, patch: Record<string, unknown>) => Promise<T[]>;
  remove: (table: string, filterQuery: string) => Promise<void>;
}

export interface RegistrationDeps {
  env?: RegEnv;
  now?: () => number;
  store?: SupabaseStore;
  verifyTurnstile?: (opts: { secret: string; token: string; remoteIp: string }) => Promise<{ success: boolean; hostname?: string; errorCodes?: string[] }>;
  sendEmail?: (opts: { to: string; subject: string; html: string; replyTo?: string }) => Promise<void>;
}

const VALID_AREAS = new Set([
  'Scientific',
  'Arts & Creativity',
  'Sports',
  'Tech & AI',
  'Languages & Culture',
  'Social & Humanitarian',
  'Events & Trips',
]);

const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const HOST_RE = /^[a-z0-9.-]+(:\d+)?$/i;

const memRateEvents: Array<{ ts: number; ipHash: string; ipUaHash: string; emailHash: string; accepted?: boolean }> = [];
const memUsedTurnstileTokens = new Map<string, number>();
let lastSurgeAlertTs = 0;

export function resetMemoryGuardsForTest(): void {
  memRateEvents.length = 0;
  memUsedTurnstileTokens.clear();
  lastSurgeAlertTs = 0;
}

function getEnv(deps?: RegistrationDeps): RegEnv {
  return deps?.env ?? (process.env as RegEnv);
}

function getNow(deps?: RegistrationDeps): number {
  return deps?.now ? deps.now() : Date.now();
}

function hashValue(salt: string, scope: string, value: string): string {
  return createHash('sha256').update(`${salt}:${scope}:${value}`).digest('hex');
}

function maskIp(ip: string): string {
  if (!ip) return 'unknown';
  if (ip.includes('.')) {
    const parts = ip.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
  }
  if (ip.includes(':')) {
    const parts = ip.split(':').filter(Boolean);
    return `${parts.slice(0, 2).join(':')}::*`;
  }
  return 'masked';
}

function normalizeText(input: string): string {
  return input
    .toLowerCase()
    .normalize('NFKC')
    .replace(/[\u064B-\u065F\u0670]/g, '')
    .replace(/[^\p{L}\p{N}\s]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function trigrams(text: string): Set<string> {
  const clean = normalizeText(text);
  const out = new Set<string>();
  if (clean.length < 3) {
    if (clean) out.add(clean);
    return out;
  }
  for (let i = 0; i <= clean.length - 3; i++) {
    out.add(clean.slice(i, i + 3));
  }
  return out;
}

export function textSimilarity(a: string, b: string): number {
  const sa = trigrams(a);
  const sb = trigrams(b);
  if (!sa.size || !sb.size) return 0;
  let inter = 0;
  for (const g of sa) {
    if (sb.has(g)) inter++;
  }
  return inter / (sa.size + sb.size - inter);
}

function sanitizeMeta(meta: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!meta) return {};
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(meta)) {
    if (/secret|token|password|key|auth|cookie|authorization/i.test(k)) continue;
    if (typeof v === 'string') clean[k] = v.slice(0, 160);
    else if (typeof v === 'number' || typeof v === 'boolean') clean[k] = v;
  }
  return clean;
}

function pickLang(raw: unknown): Lang {
  return raw === 'fr' || raw === 'en' || raw === 'ar' ? raw : 'ar';
}

function msgByLang(lang: Lang, ar: string, fr: string, en: string): string {
  return lang === 'ar' ? ar : lang === 'fr' ? fr : en;
}

export function escapeHtml(s: string): string {
  return String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]!));
}

export function extractClientIp(headers: Record<string, string | string[] | undefined>, fallbackIp?: string): string {
  const readHeader = (name: string): string => {
    const val = headers[name] ?? headers[name.toLowerCase()];
    if (Array.isArray(val)) return val[0] || '';
    return typeof val === 'string' ? val : '';
  };
  const candidates = [
    readHeader('x-vercel-forwarded-for'),
    readHeader('cf-connecting-ip'),
    readHeader('x-real-ip'),
    readHeader('x-forwarded-for'),
    fallbackIp || '',
  ];
  for (const raw of candidates) {
    if (!raw) continue;
    const first = raw.split(',')[0].trim();
    if (first && first.length <= 64) return first;
  }
  return '0.0.0.0';
}

export function createSupabaseStore(env: RegEnv): SupabaseStore {
  const baseUrl = (env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
  const serviceKey = (env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  if (!baseUrl || !serviceKey) {
    throw new Error('supabase_server_not_configured');
  }
  const isJwt = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\./.test(serviceKey);
  const baseHeaders: Record<string, string> = {
    apikey: serviceKey,
    'Content-Type': 'application/json',
    ...(isJwt ? { Authorization: `Bearer ${serviceKey}` } : {}),
  };

  async function request<T>(method: string, path: string, body?: unknown, prefer = 'return=representation'): Promise<T[]> {
    const res = await fetch(`${baseUrl}/rest/v1/${path}`, {
      method,
      headers: prefer ? { ...baseHeaders, Prefer: prefer } : baseHeaders,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`supabase_${res.status}:${text.slice(0, 200)}`);
    }
    if (!text) return [];
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? (parsed as T[]) : [parsed as T];
  }

  return {
    select: <T>(table: string, query: string) => request<T>('GET', `${table}?${query}`, undefined, ''),
    insert: <T>(table: string, row: Record<string, unknown>) => request<T>('POST', table, row),
    update: <T>(table: string, filterQuery: string, patch: Record<string, unknown>) =>
      request<T>('PATCH', `${table}?${filterQuery}`, patch),
    remove: async (table: string, filterQuery: string) => {
      await request('DELETE', `${table}?${filterQuery}`, undefined, '');
    },
  };
}

async function defaultVerifyTurnstile({
  secret,
  token,
  remoteIp,
}: {
  secret: string;
  token: string;
  remoteIp: string;
}): Promise<{ success: boolean; hostname?: string; errorCodes?: string[] }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const body = new URLSearchParams({
      secret,
      response: token,
      remoteip: remoteIp,
    });
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: controller.signal,
    });
    if (!res.ok) return { success: false, errorCodes: [`http_${res.status}`] };
    const data = (await res.json()) as { success?: boolean; hostname?: string; 'error-codes'?: string[] };
    return {
      success: data.success === true,
      hostname: data.hostname,
      errorCodes: data['error-codes'],
    };
  } finally {
    clearTimeout(timer);
  }
}

async function defaultSendEmail(
  env: RegEnv,
  opts: { to: string; subject: string; html: string; replyTo?: string },
): Promise<void> {
  const gmailUrl = (env.GMAIL_WEBHOOK_URL || '').trim();
  const gmailSecret = (env.GMAIL_SECRET || '').trim();
  const resendKey = (env.RESEND_API_KEY || '').trim();
  const fromEmail = (env.FROM_EMAIL || '').trim();
  const replyTo = (opts.replyTo || env.REPLY_TO || env.ADMIN_EMAIL || 'nexa.am.dz@gmail.com').trim();

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 18000);
  try {
    if (gmailUrl) {
      if (!/^https:\/\//i.test(gmailUrl)) {
        throw new Error('gmail_invalid_url_not_https');
      }
      if (/\/dev(\?|$)/i.test(gmailUrl)) {
        throw new Error('gmail_dev_url_must_be_exec');
      }
      const res = await fetch(gmailUrl, {
        method: 'POST',
        redirect: 'follow',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          secret: gmailSecret,
          to: opts.to,
          subject: opts.subject,
          html: opts.html,
          replyTo,
        }),
        signal: controller.signal,
      });
      const txt = await res.text();
      let parsed: { ok?: boolean; error?: string } | null = null;
      try {
        parsed = JSON.parse(txt);
      } catch {
        /* ignore */
      }
      if (!parsed && /^\s*</.test(txt)) {
        throw new Error(`gmail_access_not_anyone_http_${res.status}`);
      }
      if (!res.ok || !parsed?.ok) {
        throw new Error(`gmail_send_failed:http_${res.status}:${(parsed?.error || txt).slice(0, 100)}`);
      }
      return;
    }

    if (resendKey && fromEmail) {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: fromEmail,
          to: [opts.to],
          subject: opts.subject,
          html: opts.html,
          ...(replyTo ? { reply_to: [replyTo] } : {}),
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`resend_send_failed:${res.status}`);
      }
      return;
    }

    throw new Error('email_provider_not_configured');
  } finally {
    clearTimeout(timer);
  }
}

async function logSecurityEvent(
  store: SupabaseStore | null,
  params: {
    eventType: string;
    reason: string;
    ipHash: string;
    ipMasked: string;
    emailHash?: string;
    uaSummary: string;
    meta?: Record<string, unknown>;
  },
): Promise<void> {
  if (!store) return;
  try {
    await store.insert('security_logs', {
      event_type: params.eventType,
      reason: params.reason,
      ip_hash: params.ipHash,
      ip_masked: params.ipMasked,
      email_hash: params.emailHash || '',
      ua_summary: params.uaSummary.slice(0, 120),
      meta: sanitizeMeta(params.meta),
    });
  } catch {
    // Logging must never leak internals or break safe error responses
  }
}

function buildVerificationEmail(opts: {
  name: string;
  lang: Lang;
  verifyUrl: string;
}): { subject: string; html: string } {
  const n = escapeHtml(opts.name);
  const u = escapeHtml(opts.verifyUrl);
  const ar = opts.lang === 'ar';
  const fr = opts.lang === 'fr';
  const subject = ar
    ? 'تأكيد بريدك الإلكتروني — طلب الانضمام إلى Nexoria Club'
    : fr
      ? 'Confirmez votre e-mail — Demande d’adhésion Nexoria Club'
      : 'Verify your email — Nexoria Club membership request';
  const title = ar ? `مرحباً ${n}،` : fr ? `Bonjour ${n}،` : `Hi ${n},`;
  const body = ar
    ? 'شكراً لتقديم طلبك إلى نادي Nexoria Club. لإتمام تسجيلك واعتماد طلبك لدى إدارة النادي، يرجى تأكيد بريدك الإلكتروني عبر الضغط على الزر أدناه (الرابط صالح لمدة 30 دقيقة):'
    : fr
      ? 'Merci pour votre demande d’adhésion à Nexoria Club. Pour finaliser et valider votre inscription auprès de l’équipe du club, veuillez confirmer votre adresse e-mail en cliquant ci-dessous (lien valable 30 minutes) :'
      : 'Thank you for applying to Nexoria Club. To complete and confirm your membership request, please verify your email address by clicking the button below (valid for 30 minutes):';
  const btn = ar ? 'تأكيد البريد الإلكتروني ✓' : fr ? 'Confirmer mon e-mail ✓' : 'Verify my email ✓';
  const foot = ar
    ? 'إذا لم تقم بتقديم هذا الطلب، يمكنك تجاهل هذه الرسالة بأمان.'
    : fr
      ? 'Si vous n’êtes pas à l’origine de cette demande, vous pouvez ignorer cet e-mail.'
      : 'If you did not submit this request, you can safely ignore this message.';

  const html = `<div dir="${ar ? 'rtl' : 'ltr'}" style="font-family:Segoe UI,Tahoma,Arial,sans-serif;background:#f5f4f0;padding:28px"><div style="max-width:520px;margin:auto;background:#fff;border-radius:18px;padding:32px;color:#101D3A;line-height:1.8"><div style="font-size:22px;font-weight:800;margin-bottom:14px">Nexoria Club ✳</div><p style="font-size:18px;margin:0 0 10px"><b>${title}</b></p><p style="margin:0 0 22px">${body}</p><p style="margin:24px 0"><a href="${u}" style="display:inline-block;background:#7955C8;color:#fff;padding:13px 26px;border-radius:99px;text-decoration:none;font-weight:700">${btn}</a></p><p style="color:#5b6785;font-size:13px;margin:20px 0 0">${foot}</p></div></div>`;
  return { subject, html };
}

function buildVerificationPage(opts: { ok: boolean; lang: Lang; title: string; message: string; homeUrl: string }): string {
  const dir = opts.lang === 'ar' ? 'rtl' : 'ltr';
  const back = opts.lang === 'ar' ? 'العودة إلى الموقع' : opts.lang === 'fr' ? 'Retour au site' : 'Back to website';
  const icon = opts.ok ? '✓' : '!';
  const accent = opts.ok ? '#6ee7b7' : '#ff8a9c';
  return `<!doctype html><html lang="${escapeHtml(opts.lang)}" dir="${dir}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(opts.title)} — Nexoria Club</title><style>*{box-sizing:border-box;margin:0}body{min-height:100vh;display:grid;place-items:center;padding:24px;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0a1530;color:#fff}.card{width:min(480px,100%);background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.2);border-radius:22px;padding:32px;text-align:center;box-shadow:0 24px 60px rgba(0,0,0,.45)}.badge{width:56px;height:56px;margin:0 auto 16px;border-radius:50%;display:grid;place-items:center;font-size:1.7rem;font-weight:800;background:rgba(255,255,255,.1);color:${accent};border:2px solid ${accent}}.btn{display:inline-block;margin-top:22px;padding:12px 26px;border-radius:99px;background:linear-gradient(145deg,#a58bf0,#7955C8 60%,#5a36a8);color:#fff;font-weight:800;text-decoration:none}h1{font-size:1.4rem;margin-bottom:10px}p{color:#cfe3ff;line-height:1.7}</style></head><body><div class="card"><div class="badge">${icon}</div><h1>${escapeHtml(opts.title)}</h1><p>${escapeHtml(opts.message)}</p><a class="btn" href="${escapeHtml(opts.homeUrl)}">${escapeHtml(back)}</a></div></body></html>`;
}

function resolveBaseUrl(env: RegEnv, headers: Record<string, string | string[] | undefined>): string {
  const siteUrl = (env.SITE_URL || '').trim();
  if (siteUrl && /^https?:\/\//i.test(siteUrl)) {
    return siteUrl.replace(/\/+$/, '');
  }
  const read = (k: string) => {
    const v = headers[k];
    return Array.isArray(v) ? v[0] || '' : v || '';
  };
  const host = (read('x-forwarded-host') || read('host')).split(',')[0].trim();
  if (host && HOST_RE.test(host)) {
    const isLocal = /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(host);
    const proto = isLocal ? 'http' : 'https';
    return `${proto}://${host}`;
  }
  return 'http://127.0.0.1:3000';
}

export async function processRegister(
  input: {
    body: RegisterPayload;
    headers: Record<string, string | string[] | undefined>;
    remoteIp?: string;
  },
  deps?: RegistrationDeps,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const env = getEnv(deps);
  const now = getNow(deps);
  const lang = pickLang(input.body?.lang);
  const clientIp = extractClientIp(input.headers, input.remoteIp);
  const rawUa = input.headers['user-agent'];
  const ua = (Array.isArray(rawUa) ? rawUa[0] : rawUa) || 'unknown';
  const salt = env.SECURITY_HASH_SALT || env.SUPABASE_SERVICE_ROLE_KEY || 'nexoria-default-salt';
  const ipHash = hashValue(salt, 'ip', clientIp);
  const ipUaHash = hashValue(salt, 'ipua', `${clientIp}|${ua.slice(0, 120)}`);
  const ipMasked = maskIp(clientIp);

  let store: SupabaseStore | null = null;
  try {
    store = deps?.store ?? createSupabaseStore(env);
  } catch {
    return {
      status: 503,
      body: {
        ok: false,
        code: 'service_unavailable',
        message: msgByLang(
          lang,
          'الخدمة قيد التهيئة حالياً، يرجى المحاولة لاحقاً.',
          'Le service est temporairement indisponible, veuillez réessayer.',
          'Service temporarily unavailable, please try again shortly.',
        ),
      },
    };
  }

  const p = input.body || {};

  // 1) Honeypot + timing traps (Layer 1)
  const bot1 = typeof p.botField === 'string' ? p.botField.trim() : '';
  const bot2 = typeof p.companyWebsite === 'string' ? p.companyWebsite.trim() : '';
  if (bot1 || bot2) {
    await logSecurityEvent(store, {
      eventType: 'rejected_bot',
      reason: 'honeypot_filled',
      ipHash,
      ipMasked,
      uaSummary: ua,
      meta: { lang },
    });
    return {
      status: 400,
      body: {
        ok: false,
        code: 'submission_rejected',
        message: msgByLang(
          lang,
          'تعذّر إرسال الطلب، يرجى تحديث الصفحة والمحاولة مجدداً.',
          'Impossible d’envoyer la demande, veuillez actualiser la page.',
          'Could not submit your request, please refresh and try again.',
        ),
      },
    };
  }

  const startedAt = typeof p.formStartedAt === 'number' ? p.formStartedAt : Number(p.formStartedAt);
  if (!Number.isFinite(startedAt) || startedAt > now + 30_000 || now - startedAt < 1200) {
    await logSecurityEvent(store, {
      eventType: 'rejected_bot',
      reason: Number.isFinite(startedAt) ? 'submitted_too_fast' : 'missing_timing_signal',
      ipHash,
      ipMasked,
      uaSummary: ua,
      meta: { lang },
    });
    return {
      status: 400,
      body: {
        ok: false,
        code: 'submission_rejected',
        message: msgByLang(
          lang,
          'يرجى أخذ لحظة لمراجعة بياناتك ثم إعادة الإرسال.',
          'Veuillez prendre un moment pour vérifier vos informations puis réessayer.',
          'Please take a moment to review your information and try again.',
        ),
      },
    };
  }

  // 2) Input validation
  if (
    typeof p.name !== 'string' ||
    typeof p.email !== 'string' ||
    (p.dept !== undefined && typeof p.dept !== 'string') ||
    (p.area !== undefined && typeof p.area !== 'string') ||
    (p.msg !== undefined && typeof p.msg !== 'string') ||
    p.consent !== true
  ) {
    await logSecurityEvent(store, {
      eventType: 'rejected_validation',
      reason: 'invalid_payload_types',
      ipHash,
      ipMasked,
      uaSummary: ua,
      meta: { lang },
    });
    return {
      status: 400,
      body: {
        ok: false,
        code: 'invalid_input',
        message: msgByLang(
          lang,
          'يرجى التحقق من جميع الحقول المطلوبة.',
          'Veuillez vérifier tous les champs requis.',
          'Please check all required fields.',
        ),
      },
    };
  }

  const name = p.name.trim();
  const email = p.email.trim().toLowerCase();
  const dept = (p.dept || '').trim().slice(0, 80);
  const area = (p.area || '').trim().slice(0, 40);
  const msg = (p.msg || '').trim().slice(0, 1000);
  const emailHash = hashValue(salt, 'em', email);

  if (/estin/i.test(email)) {
    await logSecurityEvent(store, {
      eventType: 'rejected_validation',
      reason: 'restricted_email_keyword',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang },
    });
    return {
      status: 400,
      body: {
        ok: false,
        code: 'invalid_email',
        message: msgByLang(lang, 'الايميل غير صالح', 'Adresse e-mail invalide.', 'Invalid email address.'),
      },
    };
  }

  if (name.length < 2 || name.length > 80 || email.length > 120 || !EMAIL_RE.test(email) || (area && !VALID_AREAS.has(area))) {
    await logSecurityEvent(store, {
      eventType: 'rejected_validation',
      reason: 'invalid_fields',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang },
    });
    return {
      status: 400,
      body: {
        ok: false,
        code: 'invalid_input',
        message: msgByLang(
          lang,
          'يرجى التحقق من الاسم والبريد الإلكتروني.',
          'Veuillez vérifier votre nom et votre adresse e-mail.',
          'Please enter a valid name and email address.',
        ),
      },
    };
  }

  // 3) Server-side Rate Limiting + Surge Monitoring (Wi-Fi-friendly layered keys)
  const tenMinsAgo = now - 10 * 60_000;
  const fifteenMinsAgo = now - 15 * 60_000;
  const fiveMinsAgo = now - 5 * 60_000;
  const oneDayAgo = now - 24 * 60 * 60_000;

  while (memRateEvents.length && memRateEvents[0].ts < oneDayAgo) {
    memRateEvents.shift();
  }

  let dbRecentIp = 0;
  let dbRecentIpUa = 0;
  let dbRecentEmail15m = 0;
  let dbRecentEmail24h = 0;
  let dbGlobal5m = 0;

  try {
    const sinceIso = new Date(fifteenMinsAgo).toISOString();
    const recentLogs = await store.select<{
      ip_hash: string;
      email_hash: string;
      ua_summary: string;
      created_at: string;
      event_type: string;
      meta?: { ipUaHash?: string };
    }>(
      'security_logs',
      `select=ip_hash,email_hash,ua_summary,created_at,event_type,meta&created_at=gte.${encodeURIComponent(sinceIso)}&order=created_at.desc&limit=250`,
    );
    for (const row of recentLogs) {
      if (row.event_type === 'surge_alert' || row.event_type === 'service_error' || row.event_type === 'rejected_rate_limit') continue;
      const rTs = Date.parse(row.created_at || '') || 0;
      if (rTs >= fiveMinsAgo) dbGlobal5m++;
      if (row.ip_hash === ipHash && rTs >= tenMinsAgo) {
        dbRecentIp++;
        if (row.meta?.ipUaHash === ipUaHash || row.ua_summary === ua.slice(0, 120)) dbRecentIpUa++;
      }
      if (row.email_hash && row.email_hash === emailHash && row.event_type === 'accepted_pending' && rTs >= fifteenMinsAgo) {
        dbRecentEmail15m++;
      }
    }
    const dayIso = new Date(oneDayAgo).toISOString();
    const emailDayLogs = await store.select<{ id: string }>(
      'security_logs',
      `select=id&email_hash=eq.${encodeURIComponent(emailHash)}&event_type=eq.accepted_pending&created_at=gte.${encodeURIComponent(dayIso)}&limit=10`,
    );
    dbRecentEmail24h = emailDayLogs.length;
  } catch {
    // If log query fails temporarily, fall back to strict in-memory counters rather than crashing
  }

  const memGlobal5m = memRateEvents.filter((e) => e.ts >= fiveMinsAgo).length;
  const memIp10m = memRateEvents.filter((e) => e.ts >= tenMinsAgo && e.ipHash === ipHash).length;
  const memIpUa10m = memRateEvents.filter((e) => e.ts >= tenMinsAgo && e.ipUaHash === ipUaHash).length;
  const memEmail15m = memRateEvents.filter((e) => e.ts >= fifteenMinsAgo && e.emailHash === emailHash && e.accepted).length;
  const memEmail24h = memRateEvents.filter((e) => e.ts >= oneDayAgo && e.emailHash === emailHash && e.accepted).length;

  const global5m = Math.max(dbGlobal5m, memGlobal5m);
  const ip10m = Math.max(dbRecentIp, memIp10m);
  const ipUa10m = Math.max(dbRecentIpUa, memIpUa10m);
  const email15m = Math.max(dbRecentEmail15m, memEmail15m);
  const email24h = Math.max(dbRecentEmail24h, memEmail24h);

  const surgeThreshold = Math.max(10, Number(env.RATE_SURGE_THRESHOLD || 25) || 25);
  const inSurge = global5m >= surgeThreshold;
  if (inSurge && now - lastSurgeAlertTs > 10 * 60_000) {
    lastSurgeAlertTs = now;
    await logSecurityEvent(store, {
      eventType: 'surge_alert',
      reason: 'traffic_spike_detected',
      ipHash,
      ipMasked,
      uaSummary: ua,
      meta: { global5m, surgeThreshold },
    });
  }

  const ipUaCap = inSurge ? 4 : 8;
  const ipCap = 35; // Generous shared university Wi-Fi threshold

  if (email15m >= 3 || email24h >= 5 || ipUa10m >= ipUaCap || ip10m >= ipCap) {
    const rateReason =
      email15m >= 3 || email24h >= 5
        ? 'rate_limit_email'
        : ipUa10m >= ipUaCap
          ? 'rate_limit_device'
          : 'rate_limit_ip_burst';
    await logSecurityEvent(store, {
      eventType: 'rejected_rate_limit',
      reason: rateReason,
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, inSurge, ipUaHash },
    });
    return {
      status: 429,
      body: {
        ok: false,
        code: 'rate_limited',
        message: msgByLang(
          lang,
          'تم استلام عدة محاولات متقاربة. يرجى الانتظار قليلاً ثم المحاولة مجدداً.',
          'Trop de tentatives rapprochées. Veuillez patienter quelques minutes avant de réessayer.',
          'Too many attempts in a short time. Please wait a few minutes and try again.',
        ),
      },
    };
  }

  const memEntry = { ts: now, ipHash, ipUaHash, emailHash, accepted: false };
  memRateEvents.push(memEntry);

  // 4) Cloudflare Turnstile Server-Side Verification (Fail-Closed!)
  const turnstileSecret = (env.TURNSTILE_SECRET_KEY || '').trim();
  if (!turnstileSecret) {
    await logSecurityEvent(store, {
      eventType: 'service_error',
      reason: 'missing_turnstile_secret',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash },
    });
    return {
      status: 503,
      body: {
        ok: false,
        code: 'verification_unavailable',
        message: msgByLang(
          lang,
          'تعذّر التحقق الأمني مؤقتاً، يرجى المحاولة بعد قليل.',
          'La vérification de sécurité est temporairement indisponible, veuillez réessayer.',
          'Security verification is temporarily unavailable. Please try again shortly.',
        ),
      },
    };
  }

  const turnstileToken = typeof p.turnstileToken === 'string' ? p.turnstileToken.trim() : '';
  if (!turnstileToken || turnstileToken.length < 10 || turnstileToken.length > 2048) {
    await logSecurityEvent(store, {
      eventType: 'rejected_turnstile',
      reason: 'missing_turnstile_token',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash },
    });
    return {
      status: 403,
      body: {
        ok: false,
        code: 'turnstile_failed',
        message: msgByLang(
          lang,
          'تعذّر إتمام التحقق الأمني، يرجى إعادة المحاولة.',
          'La vérification de sécurité a échoué, veuillez réessayer.',
          'Security verification could not be completed. Please try again.',
        ),
      },
    };
  }

  for (const [th, exp] of memUsedTurnstileTokens.entries()) {
    if (exp <= now) memUsedTurnstileTokens.delete(th);
  }
  const tsTokenHash = hashValue(salt, 'ts', turnstileToken);
  if (memUsedTurnstileTokens.has(tsTokenHash)) {
    await logSecurityEvent(store, {
      eventType: 'rejected_turnstile',
      reason: 'turnstile_token_replayed',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash },
    });
    return {
      status: 403,
      body: {
        ok: false,
        code: 'turnstile_failed',
        message: msgByLang(
          lang,
          'انتهت صلاحية رمز التحقق، يرجى المحاولة مجدداً.',
          'Le jeton de vérification a expiré, veuillez réessayer.',
          'Security verification expired. Please try again.',
        ),
      },
    };
  }

  let tsResult: { success: boolean; hostname?: string; errorCodes?: string[] };
  try {
    const verifyFn = deps?.verifyTurnstile ?? defaultVerifyTurnstile;
    tsResult = await verifyFn({ secret: turnstileSecret, token: turnstileToken, remoteIp: clientIp });
  } catch {
    await logSecurityEvent(store, {
      eventType: 'service_error',
      reason: 'turnstile_network_error',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash },
    });
    return {
      status: 503,
      body: {
        ok: false,
        code: 'verification_unavailable',
        message: msgByLang(
          lang,
          'تعذّر الاتصال بخدمة التحقق الأمني، يرجى المحاولة لاحقاً.',
          'Impossible de joindre le service de vérification, veuillez réessayer.',
          'Could not reach security verification. Please try again shortly.',
        ),
      },
    };
  }

  const allowedHosts = (env.TURNSTILE_ALLOWED_HOSTNAMES || '')
    .split(',')
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean);
  const hostValid =
    !allowedHosts.length || (tsResult.hostname && allowedHosts.includes(tsResult.hostname.toLowerCase()));

  if (!tsResult.success || !hostValid) {
    await logSecurityEvent(store, {
      eventType: 'rejected_turnstile',
      reason: !tsResult.success ? 'turnstile_rejected' : 'turnstile_hostname_mismatch',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash, errorCount: tsResult.errorCodes?.length || 0 },
    });
    return {
      status: 403,
      body: {
        ok: false,
        code: 'turnstile_failed',
        message: msgByLang(
          lang,
          'تعذّر التحقق الأمني التلقائي، يرجى المحاولة مجدداً.',
          'La vérification automatique a échoué, veuillez réessayer.',
          'Automated security check failed. Please try again.',
        ),
      },
    };
  }
  memUsedTurnstileTokens.set(tsTokenHash, now + 10 * 60_000);

  // 5) Duplicate & Near-Duplicate Submission Detection
  const normMsg = normalizeText(msg);
  const contentHash = hashValue(
    salt,
    'content',
    `${normalizeText(name)}|${normalizeText(dept)}|${normalizeText(area)}|${normMsg}`,
  );

  try {
    const existingByEmail = await store.select<{ id: string }>(
      'requests',
      `select=id&email=ilike.${encodeURIComponent(email)}&limit=1`,
    );
    if (existingByEmail.length > 0) {
      await logSecurityEvent(store, {
        eventType: 'rejected_duplicate',
        reason: 'email_already_registered',
        ipHash,
        ipMasked,
        emailHash,
        uaSummary: ua,
        meta: { lang, ipUaHash },
      });
      return {
        status: 409,
        body: {
          ok: false,
          code: 'already_registered',
          message: msgByLang(
            lang,
            'تم التقديم بهذا البريد الإلكتروني مسبقاً. شكراً لاهتمامك!',
            'Une demande a déjà été envoyée avec cet e-mail. Merci !',
            'This email has already been used to apply. Thank you!',
          ),
        },
      };
    }

    const recentPendingSameEmail = await store.select<{ id: string; created_at: string; expires_at: string }>(
      'pending_registrations',
      `select=id,created_at,expires_at&email=ilike.${encodeURIComponent(email)}&verified_at=is.null&order=created_at.desc&limit=1`,
    );
    if (recentPendingSameEmail.length > 0) {
      const createdTs = Date.parse(recentPendingSameEmail[0].created_at || '') || 0;
      if (now - createdTs < 2 * 60_000) {
        await logSecurityEvent(store, {
          eventType: 'rejected_duplicate',
          reason: 'pending_verification_recent',
          ipHash,
          ipMasked,
          emailHash,
          uaSummary: ua,
          meta: { lang, ipUaHash },
        });
        return {
          status: 429,
          body: {
            ok: false,
            code: 'verification_already_sent',
            message: msgByLang(
              lang,
              'تم إرسال رابط تأكيد إلى بريدك الإلكتروني قبل قليل، يرجى تفحص صندوق الوارد.',
              'Un lien de confirmation vient d’être envoyé à votre adresse e-mail.',
              'A verification link was just sent to your email. Please check your inbox.',
            ),
          },
        };
      }
    }

    if (normMsg.length >= 20) {
      const exactContentReq = await store.select<{ id: string }>(
        'requests',
        `select=id&content_hash=eq.${encodeURIComponent(contentHash)}&limit=1`,
      );
      const exactContentPending = await store.select<{ id: string }>(
        'pending_registrations',
        `select=id&content_hash=eq.${encodeURIComponent(contentHash)}&expires_at=gt.${encodeURIComponent(new Date(now).toISOString())}&limit=1`,
      );
      if (exactContentReq.length > 0 || exactContentPending.length > 0) {
        await logSecurityEvent(store, {
          eventType: 'rejected_duplicate',
          reason: 'duplicate_content_exact',
          ipHash,
          ipMasked,
          emailHash,
          uaSummary: ua,
          meta: { lang, ipUaHash },
        });
        return {
          status: 409,
          body: {
            ok: false,
            code: 'duplicate_submission',
            message: msgByLang(
              lang,
              'تم استلام طلب مطابق مسبقاً، يرجى عدم تكرار الإرسال.',
              'Une demande identique a déjà été reçue.',
              'An identical application has already been received.',
            ),
          },
        };
      }

      if (normMsg.length >= 45) {
        const recentSameArea = await store.select<{ msg: string }>(
          'requests',
          `select=msg&area=eq.${encodeURIComponent(area)}&order=created_at.desc&limit=35`,
        );
        const recentPendingSameArea = await store.select<{ msg: string }>(
          'pending_registrations',
          `select=msg&area=eq.${encodeURIComponent(area)}&expires_at=gt.${encodeURIComponent(new Date(now).toISOString())}&limit=35`,
        );
        for (const row of [...recentSameArea, ...recentPendingSameArea]) {
          if (row.msg && normalizeText(row.msg).length >= 45 && textSimilarity(msg, row.msg) >= 0.88) {
            await logSecurityEvent(store, {
              eventType: 'rejected_duplicate',
              reason: 'duplicate_content_similar',
              ipHash,
              ipMasked,
              emailHash,
              uaSummary: ua,
              meta: { lang, ipUaHash },
            });
            return {
              status: 409,
              body: {
                ok: false,
                code: 'duplicate_submission',
                message: msgByLang(
                  lang,
                  'تم استلام طلب مشابه جداً مسبقاً.',
                  'Une demande très similaire a déjà été reçue.',
                  'A very similar application was already received.',
                ),
              },
            };
          }
        }
      }
    }
  } catch (err) {
    console.error('[register] database_check_failed:', err instanceof Error ? err.message.slice(0, 120) : 'unknown');
    await logSecurityEvent(store, {
      eventType: 'service_error',
      reason: 'database_check_failed',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash },
    });
    return {
      status: 503,
      body: {
        ok: false,
        code: 'service_unavailable',
        message: msgByLang(
          lang,
          'تعذّر التحقق من الطلب حالياً، يرجى المحاولة لاحقاً.',
          'Service temporairement indisponible, veuillez réessayer.',
          'Service temporarily unavailable. Please try again later.',
        ),
      },
    };
  }

  // 6) Store Pending Verification + Send Verification Email
  const rawToken = randomBytes(32).toString('base64url');
  const tokenHash = hashValue(salt, 'verify', rawToken);
  const expiresAt = new Date(now + 30 * 60_000).toISOString();

  try {
    await store.remove('pending_registrations', `email=ilike.${encodeURIComponent(email)}&verified_at=is.null`);
    await store.insert('pending_registrations', {
      token_hash: tokenHash,
      name,
      email,
      dept,
      area,
      msg,
      lang,
      content_hash: contentHash,
      ip_hash: ipHash,
      expires_at: expiresAt,
    });
  } catch (err) {
    console.error('[register] pending_insert_failed:', err instanceof Error ? err.message.slice(0, 120) : 'unknown');
    await logSecurityEvent(store, {
      eventType: 'service_error',
      reason: 'pending_insert_failed',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash },
    });
    return {
      status: 503,
      body: {
        ok: false,
        code: 'service_unavailable',
        message: msgByLang(
          lang,
          'تعذّر حفظ الطلب مؤقتاً، يرجى المحاولة لاحقاً.',
          'Enregistrement temporairement impossible, veuillez réessayer.',
          'Could not process your request right now. Please try again shortly.',
        ),
      },
    };
  }

  const baseUrl = resolveBaseUrl(env, input.headers);
  const verifyUrl = `${baseUrl}/api/verify-email?token=${encodeURIComponent(rawToken)}`;
  const emailMsg = buildVerificationEmail({ name, lang, verifyUrl });

  try {
    const sendFn = deps?.sendEmail ?? ((o) => defaultSendEmail(env, o));
    await sendFn({
      to: email,
      subject: emailMsg.subject,
      html: emailMsg.html,
      replyTo: env.REPLY_TO || env.ADMIN_EMAIL,
    });
  } catch (err) {
    console.error('[register] verification_email_failed:', err instanceof Error ? err.message.slice(0, 120) : 'unknown');
    try {
      await store.remove('pending_registrations', `token_hash=eq.${encodeURIComponent(tokenHash)}`);
    } catch {
      /* ignore cleanup error */
    }
    await logSecurityEvent(store, {
      eventType: 'service_error',
      reason: 'verification_email_failed',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
      meta: { lang, ipUaHash },
    });
    return {
      status: 502,
      body: {
        ok: false,
        code: 'email_send_failed',
        message: msgByLang(
          lang,
          'تعذّر إرسال رسالة التحقق إلى بريدك الآن، يرجى المحاولة بعد قليل.',
          'Impossible d’envoyer l’e-mail de confirmation pour le moment, veuillez réessayer.',
          'Could not send your verification email right now. Please try again shortly.',
        ),
      },
    };
  }

  memEntry.accepted = true;
  await logSecurityEvent(store, {
    eventType: 'accepted_pending',
    reason: 'verification_email_sent',
    ipHash,
    ipMasked,
    emailHash,
    uaSummary: ua,
    meta: { lang, ipUaHash },
  });

  return {
    status: 202,
    body: {
      ok: true,
      code: 'verification_sent',
      message: msgByLang(
        lang,
        'تم إرسال رابط تأكيد إلى بريدك الإلكتروني — افتح الرسالة واضغط على الرابط لإتمام تسجيلك.',
        'Un lien de confirmation a été envoyé à votre adresse e-mail — cliquez dessus pour valider votre inscription.',
        'A verification link has been sent to your email — open it to confirm your application.',
      ),
    },
  };
}

export async function processVerifyEmail(
  input: {
    token: unknown;
    headers: Record<string, string | string[] | undefined>;
    remoteIp?: string;
  },
  deps?: RegistrationDeps,
): Promise<{ status: number; html: string }> {
  const env = getEnv(deps);
  const now = getNow(deps);
  const baseUrl = resolveBaseUrl(env, input.headers);
  const homeUrl = `${baseUrl}/`;
  const clientIp = extractClientIp(input.headers, input.remoteIp);
  const rawUa = input.headers['user-agent'];
  const ua = (Array.isArray(rawUa) ? rawUa[0] : rawUa) || 'unknown';
  const salt = env.SECURITY_HASH_SALT || env.SUPABASE_SERVICE_ROLE_KEY || 'nexoria-default-salt';
  const ipHash = hashValue(salt, 'ip', clientIp);
  const ipMasked = maskIp(clientIp);

  const token = typeof input.token === 'string' ? input.token.trim() : '';
  if (!TOKEN_RE.test(token)) {
    return {
      status: 400,
      html: buildVerificationPage({
        ok: false,
        lang: 'ar',
        title: 'رابط التحقق غير صالح',
        message: 'الرابط غير مكتمل أو غير صالح. يرجى تقديم طلب الانضمام مجدداً من الموقع.',
        homeUrl,
      }),
    };
  }

  let store: SupabaseStore;
  try {
    store = deps?.store ?? createSupabaseStore(env);
  } catch {
    return {
      status: 503,
      html: buildVerificationPage({
        ok: false,
        lang: 'ar',
        title: 'الخدمة غير متاحة مؤقتاً',
        message: 'تعذّر التحقق في هذه اللحظة، يرجى المحاولة بعد قليل.',
        homeUrl,
      }),
    };
  }

  const tokenHash = hashValue(salt, 'verify', token);
  let pendingRows: Array<{
    id: string;
    name: string;
    email: string;
    dept: string;
    area: string;
    msg: string;
    lang: Lang;
    content_hash: string;
    ip_hash: string;
    expires_at: string;
    verified_at: string | null;
  }> = [];

  try {
    pendingRows = await store.select(
      'pending_registrations',
      `select=id,name,email,dept,area,msg,lang,content_hash,ip_hash,expires_at,verified_at&token_hash=eq.${encodeURIComponent(tokenHash)}&limit=1`,
    );
  } catch {
    return {
      status: 503,
      html: buildVerificationPage({
        ok: false,
        lang: 'ar',
        title: 'خطأ مؤقت',
        message: 'تعذّر التحقق من الرابط الآن، يرجى المحاولة مجدداً.',
        homeUrl,
      }),
    };
  }

  if (!pendingRows.length) {
    await logSecurityEvent(store, {
      eventType: 'rejected_verification',
      reason: 'token_not_found',
      ipHash,
      ipMasked,
      uaSummary: ua,
    });
    return {
      status: 404,
      html: buildVerificationPage({
        ok: false,
        lang: 'ar',
        title: 'رابط غير صالح',
        message: 'لم يتم العثور على هذا الرابط أو انتهت صلاحيته. يمكنك تقديم الطلب مجدداً من الموقع.',
        homeUrl,
      }),
    };
  }

  const row = pendingRows[0];
  const lang = pickLang(row.lang);
  const emailHash = hashValue(salt, 'em', row.email.toLowerCase());

  if (row.verified_at) {
    return {
      status: 200,
      html: buildVerificationPage({
        ok: true,
        lang,
        title: msgByLang(lang, 'تم تأكيد البريد مسبقاً', 'E-mail déjà confirmé', 'Email already verified'),
        message: msgByLang(
          lang,
          'تم تأكيد بريدك الإلكتروني واعتماد طلب انضمامك إلى Nexoria Club بنجاح.',
          'Votre adresse e-mail a déjà été confirmée et votre demande est enregistrée.',
          'Your email has already been verified and your application is recorded.',
        ),
        homeUrl,
      }),
    };
  }

  if ((Date.parse(row.expires_at) || 0) <= now) {
    await logSecurityEvent(store, {
      eventType: 'rejected_verification',
      reason: 'token_expired',
      ipHash,
      ipMasked,
      emailHash,
      uaSummary: ua,
    });
    return {
      status: 410,
      html: buildVerificationPage({
        ok: false,
        lang,
        title: msgByLang(lang, 'انتهت صلاحية الرابط', 'Lien expiré', 'Verification link expired'),
        message: msgByLang(
          lang,
          'انتهت صلاحية رابط التحقق (30 دقيقة). يرجى إعادة إرسال طلبك من استمارة النادي.',
          'Ce lien de confirmation a expiré (30 minutes). Veuillez soumettre à nouveau le formulaire.',
          'This verification link expired (30 minutes). Please submit the form again.',
        ),
        homeUrl,
      }),
    };
  }

  const verifiedIso = new Date(now).toISOString();
  try {
    const claimed = await store.update<{ id: string }>(
      'pending_registrations',
      `id=eq.${encodeURIComponent(row.id)}&verified_at=is.null`,
      { verified_at: verifiedIso },
    );
    if (!claimed.length) {
      return {
        status: 200,
        html: buildVerificationPage({
          ok: true,
          lang,
          title: msgByLang(lang, 'تم تأكيد البريد مسبقاً', 'E-mail déjà confirmé', 'Email already verified'),
          message: msgByLang(
            lang,
            'تم تأكيد بريدك الإلكتروني واعتماد طلب انضمامك إلى Nexoria Club.',
            'Votre adresse e-mail a déjà été confirmée.',
            'Your email is already verified.',
          ),
          homeUrl,
        }),
      };
    }

    const existing = await store.select<{ id: string }>(
      'requests',
      `select=id&email=ilike.${encodeURIComponent(row.email)}&limit=1`,
    );
    if (!existing.length && !/estin/i.test(row.email)) {
      await store.insert('requests', {
        name: row.name,
        email: row.email,
        dept: row.dept || '',
        area: row.area || '',
        msg: row.msg || '',
        consent: true,
        lang,
        status: 'new',
        email_verified: true,
        verified_at: verifiedIso,
        content_hash: row.content_hash,
        ip_hash: row.ip_hash,
      });
    }
  } catch {
    return {
      status: 503,
      html: buildVerificationPage({
        ok: false,
        lang,
        title: msgByLang(lang, 'تعذّر إتمام التحقق', 'Erreur temporaire', 'Verification error'),
        message: msgByLang(
          lang,
          'حدث خطأ مؤقت أثناء حفظ التأكيد، يرجى إعادة فتح الرابط بعد قليل.',
          'Une erreur temporaire est survenue, veuillez réessayer.',
          'A temporary error occurred. Please reload this link shortly.',
        ),
        homeUrl,
      }),
    };
  }

  await logSecurityEvent(store, {
    eventType: 'verified_request',
    reason: 'email_verified_and_saved',
    ipHash,
    ipMasked,
    emailHash,
    uaSummary: ua,
    meta: { lang },
  });

  return {
    status: 200,
    html: buildVerificationPage({
      ok: true,
      lang,
      title: msgByLang(lang, 'تم تأكيد بريدك بنجاح 🎉', 'E-mail confirmé avec succès 🎉', 'Email verified successfully 🎉'),
      message: msgByLang(
        lang,
        'شكراً لك! تم توثيق بريدك الإلكتروني وإرسال طلب انضمامك إلى فريق Nexoria Club للمراجعة.',
        'Merci ! Votre e-mail est vérifié et votre demande d’adhésion a été transmise à Nexoria Club.',
        'Thank you! Your email is verified and your membership request has been submitted to Nexoria Club.',
      ),
      homeUrl,
    }),
  };
}

export function getPublicSecurityConfig(env: RegEnv = process.env as RegEnv): { turnstileSiteKey: string } {
  return {
    turnstileSiteKey: (env.TURNSTILE_SITE_KEY || '').trim(),
  };
}

export async function readJsonBody(req: IncomingMessage & { body?: unknown }): Promise<RegisterPayload> {
  if (req.body && typeof req.body === 'object') {
    return req.body as RegisterPayload;
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > 32 * 1024) throw new Error('payload_too_large');
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw) as RegisterPayload;
}

export function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>): void {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

export function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(html);
}
