import { webcrypto } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { REFUSAL_COPY, pageContact } from './refusal-page.generated';

// What a refused visitor sees on AWS (#2558): the Worker's refused page, the
// Reference ID our server returned, and the site owner's contact link, only
// after a final refusal. Nothing here may change who is refused.

type Answer = Record<string, unknown> | 'network' | 'error';
type CfResult = { status?: string; body?: string; headers?: Record<string, { key?: string; value: string }[]> };

interface Element {
  id: string;
  hidden: boolean;
  textContent: string;
  href?: string;
  style: Record<string, string>;
}

const BROWSER_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0 Safari/537.36';
const realFetch = global.fetch;

afterEach(() => {
  global.fetch = realFetch;
});

/** The handler's answer to a browser with no clearance, under this config. */
async function refusedResponse(config: Record<string, unknown> = {}, accept = 'text/html,application/xhtml+xml'): Promise<CfResult> {
  jest.resetModules();
  const full = { mode: 'enforce', routes: ['/*'], allow: {}, keys: [], active_credentials: [], denied_fps: [], generated_at: 0, ...config };
  global.fetch = (async (input: RequestInfo | URL) => {
    if (String(input).includes('/api/v1/clearance/config')) return new Response(JSON.stringify(full), { status: 200 });
    return new Response('{}', { status: 200 });
  }) as typeof fetch;
  const { handler } = await import('./index');
  return (await handler({
    Records: [{ cf: { request: { clientIp: '203.0.113.7', method: 'GET', uri: '/page', querystring: 'q=secret', headers: {
      accept: [{ key: 'Accept', value: accept }],
      'user-agent': [{ key: 'User-Agent', value: BROWSER_UA }],
    } } } }],
  } as never)) as CfResult;
}

/** Run the real page script against a minimal DOM, with these mint answers. */
async function visit(answers: Answer[], config: Record<string, unknown> = {}) {
  const res = await refusedResponse(config);
  expect(res.status).toBe('403');
  const html = res.body ?? '';
  const elements = new Map<string, Element>();
  const el = (id: string): Element => {
    if (!elements.has(id)) {
      if (!new RegExp(`id="${id}"`).test(html)) throw new Error(`no #${id} on the page`);
      const hidden = new RegExp(`id="${id}"[^>]*\\shidden[\\s>]`).test(html);
      elements.set(id, { id, hidden, textContent: '', style: {} });
    }
    return elements.get(id)!;
  };
  const bodies: Record<string, unknown>[] = [];
  const document = { cookie: '', title: '', getElementById: el, createElement: () => ({ style: {} }) };
  let reloads = 0;
  let mints = 0;
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  expect(scripts).toHaveLength(1);
  await runInNewContext(scripts[0][1], {
    document, crypto: webcrypto, TextEncoder, Intl, screen: { width: 1, height: 1, colorDepth: 24 },
    setTimeout: (fn: () => void) => setTimeout(fn, 0), clearTimeout, AbortController,
    navigator: { userAgent: BROWSER_UA, language: 'en', platform: 'MacIntel', webdriver: false },
    location: { hostname: 'shop.example', reload() { reloads++; } },
    fetch: async (url: string, init: RequestInit = {}) => {
      if (!url.endsWith('/api/v1/clearance')) throw new Error(`unexpected fetch ${url}`);
      bodies.push(JSON.parse(String(init.body)));
      const answer = answers[Math.min(mints++, answers.length - 1)];
      if (answer === 'network') throw new Error('offline');
      if (answer === 'error') return { ok: false, status: 502 };
      return { ok: true, json: async () => answer };
    },
  });
  return {
    html, bodies, reloads, cookie: document.cookie,
    pageTitle: document.title,
    title: el('challenge-title').textContent,
    message: el('msg').textContent,
    spinner: el('spin').style.display,
    reference: el('wd-reference').hidden ? null : el('wd-reference-id').textContent,
    link: el('wd-contact').hidden ? null : el('wd-contact-link').href ?? null,
  };
}

const ID = 'A1B2C3D4E5F60718';
const email = { kind: 'email', value: 'help@shop.example' };
const site = { kind: 'url', value: 'https://shop.example/contact?topic=access' };

describe('the refused page on AWS', () => {
  it('asks ingest for a Reference ID, and sends nothing else new', async () => {
    const r = await visit([{ granted: false, reason: 'denied', reference_id: ID }]);
    expect(Object.keys(r.bodies[0]).sort()).toEqual(
      ['aid', 'fp', 'headless', 'refusal_reference', 'scope', 'ua', 'ua_hash', 'webdriver'],
    );
    expect(r.bodies[0].refusal_reference).toBe(true);
  });

  it('shows the Worker page: wording, logo and footer', async () => {
    const { html } = await visit([{ granted: true, token: 't' }]);
    expect(html).toContain('<img src="https://cdn.webdecoy.com/wordpress/assets/logo-180.png"');
    expect(html).toContain('<h1 id="challenge-title"');
    expect(html).toContain('This site is protected by <a href="https://webdecoy.com" rel="noopener">WebDecoy</a>.');
    expect(html).not.toContain('Verification did not pass');
  });

  it('shows exactly the ID the server returned, and no link when no contact is set', async () => {
    const r = await visit([{ granted: false, reason: 'denied', reference_id: ID }]);
    expect(r.reference).toBe(ID);
    expect(r.title).toBe(REFUSAL_COPY.title);
    expect(r.pageTitle).toBe(REFUSAL_COPY.title);
    expect(r.message).toBe(REFUSAL_COPY.refused);
    expect(r.spinner).toBe('none');
    expect(r.link).toBeNull();
  });

  it('adds an email link carrying the site and the ID, percent-encoded', async () => {
    const r = await visit([{ granted: false, reason: 'insufficient_trust', reference_id: ID }], { refusal_contact: email });
    expect(r.link).toBe(`mailto:help@shop.example?subject=Refused%20visit%20to%20shop.example%2C%20Reference%20ID%20${ID}`);
    expect(r.message).toBe(REFUSAL_COPY.refusedWithContact);
    expect(r.reference).toBe(ID);
  });

  it('uses a URL exactly as saved', async () => {
    const r = await visit([{ granted: false, reason: 'denied', reference_id: ID }], { refusal_contact: site });
    expect(r.link).toBe('https://shop.example/contact?topic=access');
  });

  it('a refusal answer without reference_id shows no ID but still the contact', async () => {
    const r = await visit([{ granted: false, reason: 'denied' }], { refusal_contact: email });
    expect(r.reference).toBeNull();
    expect(r.link).toBe('mailto:help@shop.example?subject=Refused%20visit%20to%20shop.example');
    expect(r.message).toBe(REFUSAL_COPY.refusedWithContact);
  });

  it('a refusal answer with neither shows the plain refusal', async () => {
    const r = await visit([{ granted: false, reason: 'denied' }]);
    expect(r.reference).toBeNull();
    expect(r.link).toBeNull();
    expect(r.message).toBe(REFUSAL_COPY.refused);
  });

  it.each(['0123456789abcdef', '0123456789ABCDE', '<img src=x onerror=alert(1)>', 42, null])('shows no ID for a malformed one (%s)', async (id) => {
    const r = await visit([{ granted: false, reason: 'denied', reference_id: id }]);
    expect(r.reference).toBeNull();
  });

  it('a visitor who passes sees none of it', async () => {
    const r = await visit([{ granted: true, token: 'tok', expires_in: 60 }], { refusal_contact: email });
    expect(r.reloads).toBe(1);
    expect(r.cookie).toBe('wd_clearance=tok; path=/; secure; samesite=lax; max-age=60');
    expect(r.reference).toBeNull();
    expect(r.link).toBeNull();
    expect(r.title).toBe('');
  });

  it.each(['network', 'error'] as const)('a failure to reach WebDecoy (%s) retries, then shows no ID and no contact', async (failure) => {
    const r = await visit([failure], { refusal_contact: email });
    expect(r.bodies).toHaveLength(3);
    expect(r.reference).toBeNull();
    expect(r.link).toBeNull();
    expect(r.message).toBe('Verification could not complete. Please retry shortly.');
  });

  it('a retry after a network failure shows the ID of the answer that refused', async () => {
    const r = await visit(['network', { granted: false, reason: 'denied', reference_id: 'FEDCBA9876543210' }], { refusal_contact: email });
    expect(r.bodies).toHaveLength(2);
    expect(r.reference).toBe('FEDCBA9876543210');
  });

  it.each([
    { kind: 'url', value: 'javascript:alert(1)' },
    { kind: 'url', value: 'http://shop.example/contact' },
    { kind: 'url', value: 'data:text/html,<b>x</b>' },
    { kind: 'url', value: 'https://shop.example/"><script>' },
    { kind: 'email', value: 'help@shop.example\nBcc: x@evil.example' },
    { kind: 'email', value: 'help@shop.example?cc=x@evil.example' },
    { kind: 'email', value: 'javascript:void(0)//@x.example' },
    { kind: 'phone', value: '+1 555 0100' },
    { kind: 'url', value: 42 },
    { kind: 'url', value: 'https://shop.example/' + 'a'.repeat(600) },
    'https://shop.example/contact',
    ['url', 'https://shop.example/'],
    null,
  ])('never builds a link from %j', async (contact) => {
    const r = await visit([{ granted: false, reason: 'denied', reference_id: ID }], { refusal_contact: contact });
    expect(r.link).toBeNull();
    expect(r.message).toBe(REFUSAL_COPY.refused);
    expect(r.reference).toBe(ID);
  });

  it('keeps a hostile contact inside its script string', async () => {
    const value = 'https://shop.example/</script><script>alert(1)</script><!--\u2028\u2029';
    const { html } = await visit([{ granted: true, token: 't' }], { refusal_contact: { kind: 'url', value } });
    expect(html.match(/<\/script>/gi)).toHaveLength(1);
    expect(html).not.toContain('<script>alert(1)');
    expect(html).not.toContain('<!--');
    expect(html).not.toMatch(/[\u2028\u2029]/);
  });

  it('builds the link and the ID with DOM properties, never markup', () => {
    const page = readFileSync(join(__dirname, 'index.ts'), 'utf8') + readFileSync(join(__dirname, 'refusal-page.generated.ts'), 'utf8');
    expect(page).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
    expect(page).toMatch(/\.href = href/);
    expect(page).toMatch(/\.textContent = reference/);
  });
});

describe('the config field', () => {
  it('reads only the two known kinds with a string value', () => {
    expect(pageContact(email)).toEqual(email);
    expect(pageContact({ ...email, extra: '<x>' })).toEqual(email);
    expect(pageContact({ kind: 'url', value: 'x'.repeat(513) })).toBeNull();
    expect(pageContact(undefined)).toBeNull();
  });

  it('an old config without the field refuses with the plain message', async () => {
    const r = await visit([{ granted: false, reason: 'denied', reference_id: ID }]);
    expect(r.html).not.toContain('refusal_contact');
    expect(r.link).toBeNull();
    expect(r.reference).toBe(ID);
  });

  it('the contact changes only the page: same status and headers with or without it', async () => {
    for (const accept of ['text/html', 'application/json']) {
      const without = await refusedResponse({}, accept);
      const withContact = await refusedResponse({ refusal_contact: email }, accept);
      expect(withContact.status).toBe(without.status);
      expect(withContact.headers).toEqual(without.headers);
      if (accept === 'application/json') expect(withContact.body).toBe(without.body);
    }
  });
});

// Lambda@Edge limits (AWS CloudFront quotas and edge function restrictions).
// A viewer-request function's generated response, headers and body together,
// may be at most 40 KB; over it CloudFront answers 502 instead of the page.
const VIEWER_RESPONSE_LIMIT = 40 * 1024;
const SIZE_BUDGET = 32 * 1024;
// Adding one of these fails CloudFront validation (502). Read-only ones for a
// viewer request may not be set either.
const DISALLOWED = [
  'connection', 'expect', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'trailer',
  'upgrade', 'x-accel-buffering', 'x-accel-charset', 'x-accel-limit-rate', 'x-accel-redirect', 'x-amzn-auth',
  'x-amzn-cf-billing', 'x-amzn-cf-id', 'x-amzn-cf-xff', 'x-amzn-errortype', 'x-amzn-fle-profile',
  'x-amzn-header-count', 'x-amzn-header-order', 'x-amzn-lambda-integration-tag', 'x-amzn-requestid', 'x-cache',
  'x-forwarded-proto', 'x-real-ip', 'cloudfront-viewer-cert-pem', 'client-cert', 'client-cert-chain',
  'cloudfront-viewer-country',
  // read-only in viewer-request events
  'cdn-loop', 'content-length', 'host', 'transfer-encoding', 'via',
];
const DISALLOWED_PREFIXES = ['x-amz-cf-', 'x-edge-'];

function responseBytes(res: CfResult): number {
  let n = Buffer.byteLength(`HTTP/1.1 ${res.status} Forbidden\r\n`);
  for (const values of Object.values(res.headers ?? {})) {
    for (const h of values) n += Buffer.byteLength(`${h.key}: ${h.value}\r\n`);
  }
  return n + 2 + Buffer.byteLength(res.body ?? '');
}

describe('Lambda@Edge limits', () => {
  // pageContact accepts up to 512 characters of anything; the backend accepts
  // less. The worst case for size is the one that escapes longest in the
  // inline script: every character a control character, 6 bytes each.
  const longest = [
    { kind: 'url', value: 'https://shop.example/' + 'a'.repeat(512 - 21) },
    { kind: 'url', value: '\u0001'.repeat(512) },
    { kind: 'url', value: '<'.repeat(512) },
    { kind: 'email', value: '\u2028'.repeat(512) },
  ];

  it.each(longest)('the refused page with the longest allowed contact stays well under 40 KB (%#)', async (contact) => {
    expect(pageContact(contact)).not.toBeNull();
    const res = await refusedResponse({ refusal_contact: contact });
    const bytes = responseBytes(res);
    expect(bytes).toBeLessThan(SIZE_BUDGET);
    expect(SIZE_BUDGET).toBeLessThan(VIEWER_RESPONSE_LIMIT);
  });

  it('a contact one character over the limit is not put on the page', async () => {
    const res = await refusedResponse({ refusal_contact: { kind: 'url', value: '\u0001'.repeat(513) } });
    expect(res.body).not.toContain('\\u0001');
  });

  it('every header a generated response sets is one Lambda@Edge allows', async () => {
    const responses = [await refusedResponse({ refusal_contact: email }), await refusedResponse({}, 'application/json')];
    jest.resetModules();
    global.fetch = (async () => new Response(JSON.stringify({ mode: 'enforce', routes: [], allow: {}, keys: [], active_credentials: [], denied_fps: [], generated_at: 0 }))) as typeof fetch;
    const { handler } = await import('./index');
    responses.push((await handler({ Records: [{ cf: { request: { clientIp: '203.0.113.7', method: 'GET', uri: '/', querystring: '__wd_clearance_check=n', headers: {} } } }] } as never)) as CfResult);
    for (const res of responses) {
      expect(Number(res.status)).toBeGreaterThanOrEqual(200);
      expect(Number(res.status)).toBeLessThanOrEqual(599);
      for (const [name, values] of Object.entries(res.headers ?? {})) {
        expect(name).toBe(name.toLowerCase());
        expect(DISALLOWED).not.toContain(name);
        expect(DISALLOWED_PREFIXES.some((p) => name.startsWith(p))).toBe(false);
        for (const h of values) expect((h.key ?? name).toLowerCase()).toBe(name);
      }
    }
  });
});

describe('the deployable package', () => {
  it('imports nothing from outside this package, so dist/ stays flat and zips as before', () => {
    for (const name of readdirSync(__dirname)) {
      if (!name.endsWith('.ts') || name.endsWith('.test.ts')) continue;
      const src = readFileSync(join(__dirname, name), 'utf8');
      expect(src).not.toMatch(/(?:\bfrom|\bimport|\brequire\(|\bimport\()\s*['"`]\.\.\//);
    }
  });
});
