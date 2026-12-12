import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  getPublicSecurityConfig,
  processRegister,
  processVerifyEmail,
  resetMemoryGuardsForTest,
  type RegEnv,
  type RegistrationDeps,
  type SupabaseStore,
} from '../lib/registration.js';
import configHandler from '../api/config.js';
import registerHandler from '../api/register.js';
import verifyEmailHandler from '../api/verify-email.js';

type Row = Record<string, unknown>;

function createInMemoryStore(): SupabaseStore & { tables: Record<string, Row[]> } {
  const tables: Record<string, Row[]> = {
    requests: [],
    pending_registrations: [],
    security_logs: [],
  };

  function parseFilters(query: string): Array<(row: Row) => boolean> {
    const preds: Array<(row: Row) => boolean> = [];
    for (const part of query.split('&')) {
      if (!part) continue;
      const eqIdx = part.indexOf('=');
      if (eqIdx === -1) continue;
      const key = decodeURIComponent(part.slice(0, eqIdx));
      const val = decodeURIComponent(part.slice(eqIdx + 1));
      if (['select', 'order', 'limit'].includes(key)) continue;

      if (val.startsWith('eq.')) {
        const target = val.slice(3);
        preds.push((r) => String(r[key] ?? '') === target);
      } else if (val.startsWith('ilike.')) {
        const target = val.slice(6).toLowerCase();
        preds.push((r) => String(r[key] ?? '').toLowerCase() === target);
      } else if (val === 'is.null') {
        preds.push((r) => r[key] === null || r[key] === undefined);
      } else if (val.startsWith('gte.')) {
        const target = val.slice(4);
        preds.push((r) => String(r[key] ?? '') >= target);
      } else if (val.startsWith('gt.')) {
        const target = val.slice(3);
        preds.push((r) => String(r[key] ?? '') > target);
      }
    }
    return preds;
  }

  return {
    tables,
    async select<T = Row>(table: string, query: string): Promise<T[]> {
      const list = [...(tables[table] || [])];
      const preds = parseFilters(query);
      let out = list.filter((r) => preds.every((fn) => fn(r)));
      if (query.includes('order=created_at.desc')) {
        out = out.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
      }
      const limMatch = query.match(/limit=(\d+)/);
      if (limMatch) out = out.slice(0, Number(limMatch[1]));
      return out as T[];
    },
    async insert<T = Row>(table: string, row: Row): Promise<T[]> {
      const created = {
        id: `${table}-${(tables[table]?.length || 0) + 1}`,
        created_at: new Date().toISOString(),
        ...row,
      };
      tables[table] ||= [];
      tables[table].push(created);
      return [created as T];
    },
    async update<T = Row>(table: string, filterQuery: string, patch: Row): Promise<T[]> {
      const preds = parseFilters(filterQuery);
      const updated: Row[] = [];
      for (const row of tables[table] || []) {
        if (preds.every((fn) => fn(row))) {
          Object.assign(row, patch);
          updated.push(row);
        }
      }
      return updated as T[];
    },
    async remove(table: string, filterQuery: string): Promise<void> {
      const preds = parseFilters(filterQuery);
      tables[table] = (tables[table] || []).filter((r) => !preds.every((fn) => fn(r)));
    },
  };
}

function makeDeps(overrides: Partial<RegistrationDeps> = {}) {
  const store = overrides.store ?? createInMemoryStore();
  const sentEmails: Array<{ to: string; subject: string; html: string }> = [];
  let fakeNow = 1_780_000_000_000;

  const env: RegEnv = {
    SUPABASE_URL: 'https://example.supabase.co',
    SUPABASE_SERVICE_ROLE_KEY: 'test-service-role-secret-do-not-log',
    TURNSTILE_SITE_KEY: '1x00000000000000000000AA',
    TURNSTILE_SECRET_KEY: 'test-turnstile-secret-do-not-log',
    SECURITY_HASH_SALT: 'test-salt-123',
    SITE_URL: 'https://nexoria.example.com',
    RATE_SURGE_THRESHOLD: '20',
    ...overrides.env,
  };

  const deps: RegistrationDeps = {
    env,
    store,
    now: overrides.now ?? (() => fakeNow),
    verifyTurnstile:
      overrides.verifyTurnstile ??
      (async ({ token }) => ({
        success: token.startsWith('valid-ts-'),
        hostname: 'nexoria.example.com',
      })),
    sendEmail:
      overrides.sendEmail ??
      (async (mail) => {
        sentEmails.push({ to: mail.to, subject: mail.subject, html: mail.html });
      }),
  };

  return {
    deps,
    store: store as ReturnType<typeof createInMemoryStore>,
    sentEmails,
    advanceTime: (ms: number) => {
      fakeNow += ms;
    },
  };
}

function basePayload(overrides: Record<string, unknown> = {}) {
  return {
    name: 'Amine Benali',
    email: 'amine.benali@gmail.com',
    dept: 'L2 Informatique',
    area: 'Tech & AI',
    msg: 'I want to build open-source robotics and AI workshops with Nexoria Club.',
    consent: true,
    lang: 'ar',
    turnstileToken: `valid-ts-${Math.random().toString(36).slice(2)}-${Date.now()}`,
    botField: '',
    companyWebsite: '',
    formStartedAt: 1_780_000_000_000 - 5000,
    ...overrides,
  };
}

test('valid registration creates pending verification, sends email, verifies token, and prevents replay', async () => {
  resetMemoryGuardsForTest();
  const { deps, store, sentEmails, advanceTime } = makeDeps();

  const res = await processRegister(
    {
      body: basePayload(),
      headers: {
        'user-agent': 'Mozilla/5.0 TestStudent',
        'x-vercel-forwarded-for': '41.105.18.42',
      },
    },
    deps,
  );

  assert.equal(res.status, 202);
  assert.equal(res.body.ok, true);
  assert.equal(store.tables.requests.length, 0, 'unverified request must NOT enter requests table directly');
  assert.equal(store.tables.pending_registrations.length, 1);
  assert.equal(sentEmails.length, 1);

  const linkMatch = sentEmails[0].html.match(/https:\/\/nexoria\.example\.com\/api\/verify-email\?token=([^"&]+)/);
  assert.ok(linkMatch, 'verification email must include verification link');
  const rawToken = decodeURIComponent(linkMatch[1]);
  assert.notEqual(store.tables.pending_registrations[0].token_hash, rawToken, 'token stored hashed, never plaintext');

  // Verify email works once
  advanceTime(15_000);
  const v1 = await processVerifyEmail(
    {
      token: rawToken,
      headers: { 'user-agent': 'Mozilla/5.0 TestStudent', 'x-vercel-forwarded-for': '41.105.18.42' },
    },
    deps,
  );
  assert.equal(v1.status, 200);
  assert.equal(store.tables.requests.length, 1);
  assert.equal(store.tables.requests[0].email_verified, true);
  assert.equal(store.tables.requests[0].email, 'amine.benali@gmail.com');

  // Re-opening same verification link is idempotent and does not duplicate
  const v2 = await processVerifyEmail(
    {
      token: rawToken,
      headers: { 'user-agent': 'Mozilla/5.0 TestStudent', 'x-vercel-forwarded-for': '41.105.18.42' },
    },
    deps,
  );
  assert.equal(v2.status, 200);
  assert.equal(store.tables.requests.length, 1);

  // Bad / unknown tokens fail safely
  const bad = await processVerifyEmail({ token: 'short', headers: {} }, deps);
  assert.equal(bad.status, 400);
  const missing = await processVerifyEmail({ token: 'A'.repeat(40), headers: {} }, deps);
  assert.equal(missing.status, 404);
});

test('honeypot fields and instant bot submissions are rejected and logged', async () => {
  resetMemoryGuardsForTest();
  const { deps, store, sentEmails } = makeDeps();

  const trap1 = await processRegister(
    {
      body: basePayload({ botField: 'http://spam.example' }),
      headers: { 'user-agent': 'Bot/1.0', 'x-real-ip': '197.140.10.1' },
    },
    deps,
  );
  assert.equal(trap1.status, 400);

  const trap2 = await processRegister(
    {
      body: basePayload({ companyWebsite: 'https://bot.example' }),
      headers: { 'user-agent': 'Bot/1.0', 'x-real-ip': '197.140.10.2' },
    },
    deps,
  );
  assert.equal(trap2.status, 400);

  const fastBot = await processRegister(
    {
      body: basePayload({ formStartedAt: 1_780_000_000_000 - 200 }),
      headers: { 'user-agent': 'FastScript/1.0', 'x-real-ip': '197.140.10.3' },
    },
    deps,
  );
  assert.equal(fastBot.status, 400);
  assert.equal(sentEmails.length, 0);
  assert.equal(store.tables.requests.length, 0);
  assert.equal(store.tables.security_logs.filter((l) => l.event_type === 'rejected_bot').length, 3);
});

test('estin email keyword is blocked server-side with expected Arabic message', async () => {
  resetMemoryGuardsForTest();
  const { deps } = makeDeps();
  const res = await processRegister(
    {
      body: basePayload({ email: 'student@estin.dz', lang: 'ar' }),
      headers: { 'user-agent': 'Mozilla/5.0', 'x-real-ip': '41.100.1.1' },
    },
    deps,
  );
  assert.equal(res.status, 400);
  assert.equal(res.body.message, 'الايميل غير صالح');
});

test('Turnstile verification fails closed on invalid token, missing secret, replay, and network outage', async () => {
  resetMemoryGuardsForTest();
  const { deps, store } = makeDeps();

  // Missing token -> 403
  const missingTok = await processRegister(
    { body: basePayload({ turnstileToken: '' }), headers: { 'x-real-ip': '41.101.1.1' } },
    deps,
  );
  assert.equal(missingTok.status, 403);

  // Invalid token -> 403
  const badTok = await processRegister(
    { body: basePayload({ turnstileToken: 'invalid-token-value-12345' }), headers: { 'x-real-ip': '41.101.1.2' } },
    deps,
  );
  assert.equal(badTok.status, 403);

  // Replay token -> 403 on second use
  const singleUseToken = 'valid-ts-single-use-1234567890';
  const ok1 = await processRegister(
    { body: basePayload({ email: 's1@gmail.com', turnstileToken: singleUseToken }), headers: { 'x-real-ip': '41.101.1.3' } },
    deps,
  );
  assert.equal(ok1.status, 202);
  const replay = await processRegister(
    { body: basePayload({ email: 's2@gmail.com', turnstileToken: singleUseToken }), headers: { 'x-real-ip': '41.101.1.4' } },
    deps,
  );
  assert.equal(replay.status, 403);

  // Network error from Turnstile -> 503 fail-closed
  const outageDeps = makeDeps({
    store,
    verifyTurnstile: async () => {
      throw new Error('ECONNRESET');
    },
  }).deps;
  const outageRes = await processRegister(
    { body: basePayload({ email: 's3@gmail.com' }), headers: { 'x-real-ip': '41.101.1.5' } },
    outageDeps,
  );
  assert.equal(outageRes.status, 503);

  // Missing TURNSTILE_SECRET_KEY -> 503 fail-closed
  const noSecretDeps = makeDeps({ store, env: { TURNSTILE_SECRET_KEY: '' } }).deps;
  const noSecretRes = await processRegister(
    { body: basePayload({ email: 's4@gmail.com' }), headers: { 'x-real-ip': '41.101.1.6' } },
    noSecretDeps,
  );
  assert.equal(noSecretRes.status, 503);
  assert.equal(store.tables.requests.length, 0);
});

test('duplicate and near-duplicate detection blocks spam without blocking distinct students with empty/short notes', async () => {
  resetMemoryGuardsForTest();
  const { deps, store, advanceTime } = makeDeps();

  // Student 1 submits long message
  const r1 = await processRegister(
    {
      body: basePayload({
        name: 'Sara Mansouri',
        email: 'sara@gmail.com',
        area: 'Scientific',
        dept: 'L2 Math',
        msg: 'I would love to organize physics and robotics workshops for first year students at ENS Bejaia.',
      }),
      headers: { 'x-real-ip': '41.102.1.1', 'user-agent': 'UA-1' },
    },
    deps,
  );
  assert.equal(r1.status, 202);

  // Exact same content from a different email -> rejected 409
  const dupExact = await processRegister(
    {
      body: basePayload({
        name: 'Sara Mansouri',
        email: 'spam1@gmail.com',
        area: 'Scientific',
        dept: 'L2 Math',
        msg: 'I would love to organize physics and robotics workshops for first year students at ENS Bejaia.',
      }),
      headers: { 'x-real-ip': '41.102.1.2', 'user-agent': 'UA-2' },
    },
    deps,
  );
  assert.equal(dupExact.status, 409);

  // Near-duplicate message from another spammer -> rejected 409
  const dupNear = await processRegister(
    {
      body: basePayload({
        name: 'Bot Name',
        email: 'spam2@gmail.com',
        area: 'Scientific',
        dept: 'L3 Info',
        msg: 'I would love to organize physics and robotics workshops for first year students at ENS Bejaia!',
      }),
      headers: { 'x-real-ip': '41.102.1.3', 'user-agent': 'UA-3' },
    },
    deps,
  );
  assert.equal(dupNear.status, 409);

  // Two distinct students in the same dept & area with empty msg -> BOTH allowed!
  const leg1 = await processRegister(
    {
      body: basePayload({ name: 'Yasmine K', email: 'yasmine@gmail.com', dept: 'L2 Math', area: 'Scientific', msg: '' }),
      headers: { 'x-real-ip': '41.102.1.4', 'user-agent': 'UA-4' },
    },
    deps,
  );
  const leg2 = await processRegister(
    {
      body: basePayload({ name: 'Nabil R', email: 'nabil@gmail.com', dept: 'L2 Math', area: 'Scientific', msg: '' }),
      headers: { 'x-real-ip': '41.102.1.4', 'user-agent': 'UA-5' },
    },
    deps,
  );
  assert.equal(leg1.status, 202);
  assert.equal(leg2.status, 202);

  // Verified student email cannot register twice
  await store.insert('requests', {
    name: 'Verified User',
    email: 'verified@gmail.com',
    dept: 'L1',
    area: 'Sports',
    msg: 'Football',
    consent: true,
    lang: 'ar',
    status: 'new',
  });
  advanceTime(60_000);
  const dupEmail = await processRegister(
    {
      body: basePayload({ name: 'Verified User', email: 'VERIFIED@gmail.com', msg: 'Different message completely' }),
      headers: { 'x-real-ip': '41.102.1.6', 'user-agent': 'UA-6' },
    },
    deps,
  );
  assert.equal(dupEmail.status, 409);
});

test('shared university Wi-Fi students succeed while single-device flooding and surge attacks are rate-limited cleanly without leaking secrets', async () => {
  resetMemoryGuardsForTest();
  const { deps, store } = makeDeps({ env: { RATE_SURGE_THRESHOLD: '10' } });

  const topics = [
    'Astronomy stargazing nights and physics problem solving sessions.',
    'Graphic design, digital illustration, and campus poster workshops.',
    'Inter-faculty football tournaments and weekly athletics training.',
    'Machine learning study group and open source web projects.',
    'English debating society, translation club, and reading circles.',
    'Blood donation drives and humanitarian charity outreach events.',
    'Cultural trips, photography walks, and university open day logistics.',
    'Chemistry lab demonstrations and environmental awareness campaigns.',
  ];

  // 8 distinct students behind shared campus NAT IP (41.105.50.1) with different browsers/devices
  for (let i = 1; i <= 8; i++) {
    const ok = await processRegister(
      {
        body: basePayload({
          name: `Student ${i}`,
          email: `campus.student.${i}@gmail.com`,
          msg: topics[i - 1],
        }),
        headers: {
          'x-vercel-forwarded-for': '41.105.50.1',
          'user-agent': `Mozilla/5.0 Device/${i}`,
        },
      },
      deps,
    );
    assert.equal(ok.status, 202, `shared Wi-Fi student ${i} should NOT be blocked`);
  }

  // Same single device trying repeatedly gets rate limited (with surge tightening active)
  const floodMsgs = [
    'Flood alpha robotics challenge registration message test.',
    'Flood beta creative painting workshop application text.',
    'Flood gamma volleyball competition sign up request now.',
    'Flood delta language exchange coffee meetup attendance.',
    'Flood epsilon volunteer hospital visit charity initiative.',
    'Flood zeta excursion hike mountain weekend organization.',
  ];
  let blocked = false;
  for (let i = 1; i <= 6; i++) {
    const r = await processRegister(
      {
        body: basePayload({
          name: `Flooder ${i}`,
          email: `flooder.${i}@gmail.com`,
          msg: floodMsgs[i - 1],
        }),
        headers: {
          'x-vercel-forwarded-for': '41.105.50.99',
          'user-agent': 'AttackClient/9.9',
        },
      },
      deps,
    );
    if (r.status === 429) {
      blocked = true;
      break;
    }
  }
  assert.equal(blocked, true, 'single-device flood must be blocked with 429');

  // Verify service_error logs do not count toward email rate limit
  resetMemoryGuardsForTest();
  const sErrStore = store;
  for (let k = 0; k < 5; k++) {
    await sErrStore.insert('security_logs', {
      event_type: 'service_error',
      reason: 'database_check_failed',
      ip_hash: 'h-err',
      ip_masked: '41.105.*.*',
      email_hash: 'ignored',
      ua_summary: 'Mobile',
      meta: {},
    });
  }
  const recoverOk = await processRegister(
    {
      body: basePayload({ email: 'recover.student@gmail.com', msg: 'Legitimate student retrying after outage.' }),
      headers: { 'x-vercel-forwarded-for': '41.105.60.1', 'user-agent': 'StudentMobile/1.0' },
    },
    deps,
  );
  assert.equal(recoverOk.status, 202);

  // Verify surge_alert was emitted and NO secrets exist anywhere in security_logs
  const hasSurge = store.tables.security_logs.some((l) => l.event_type === 'surge_alert');
  assert.equal(hasSurge, true);
  const serializedLogs = JSON.stringify(store.tables.security_logs);
  assert.equal(serializedLogs.includes('test-service-role-secret-do-not-log'), false);
  assert.equal(serializedLogs.includes('test-turnstile-secret-do-not-log'), false);
});

test('public config excludes all secrets and HTTP handlers enforce methods & JSON content-type', async () => {
  const pub = getPublicSecurityConfig({
    TURNSTILE_SITE_KEY: '1x00000000000000000000AA',
    TURNSTILE_SECRET_KEY: 'super-secret-value',
    SUPABASE_SERVICE_ROLE_KEY: 'super-secret-sb',
  });
  assert.deepEqual(pub, { turnstileSiteKey: '1x00000000000000000000AA' });

  const server = http.createServer((req, res) => {
    const url = req.url || '/';
    if (url.startsWith('/api/config')) return configHandler(req, res);
    if (url.startsWith('/api/register')) return void registerHandler(req, res);
    if (url.startsWith('/api/verify-email')) return void verifyEmailHandler(req, res);
    res.statusCode = 404;
    res.end('not found');
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const cfgRes = await fetch(`${base}/api/config`);
    assert.equal(cfgRes.status, 200);
    const cfgJson = (await cfgRes.json()) as Record<string, unknown>;
    assert.deepEqual(Object.keys(cfgJson), ['turnstileSiteKey']);

    const getReg = await fetch(`${base}/api/register`);
    assert.equal(getReg.status, 405);

    const badCt = await fetch(`${base}/api/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: 'hi',
    });
    assert.equal(badCt.status, 415);

    const badVerify = await fetch(`${base}/api/verify-email?token=bad`);
    assert.equal(badVerify.status, 400);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
