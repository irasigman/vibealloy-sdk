// Vibe Alloy SDK: loads an app's granted secrets into the running process as
// environment variables. Every request is signed with the app's private key
// (DPoP, RFC 9449), which never leaves this machine. No dependencies, fails
// closed.
import { cloudNotice, discover, selectConnection, reviewPath, activationPlan } from './discovery.mjs';
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { dirname, join, resolve } from 'node:path';

export const version = '0.12.1';
const defaultUrl = 'https://api.vibealloy.app';
const vault = 'https://vault.vibealloy.app';
// Production splits the API (api.) from the web app (vault.). Any other
// deployment, such as the dev vault, serves both from the ALLOY_URL origin.
const site = (base) => (base === defaultUrl ? vault : new URL(base).origin);
const userAgent = `vibealloy-node/${version} node/${process.versions.node}`;
const attempts = 4;

const pattern = /^[A-Z][A-Z0-9_]{0,63}$/;
// Names that change how a process or its runtime starts. A stored secret must
// never set them, so a compromised account cannot turn secret delivery into
// code execution on the app's host.
const reservedNames = new Set([
  'PATH', 'HOME', 'SHELL', 'USER', 'PWD', 'IFS', 'ENV', 'BASH_ENV', 'TMPDIR',
  'NODE_OPTIONS', 'NODE_PATH', 'NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED',
  'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'RUBYOPT', 'RUBYLIB', 'PERL5OPT', 'PERL5LIB',
  'JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS', '_JAVA_OPTIONS', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
]);
export const validName = (name) =>
  typeof name === 'string' && pattern.test(name) && !reservedNames.has(name) && !/^(ALLOY_|LD_|DYLD_)/.test(name);

// Settings that locate the app key. `vibealloy run` and the preload remove
// them from the environment before app code runs.
export const keySettings = ['ALLOY_PRIVATE_KEY', 'ALLOY_KEY', 'ALLOY_KEY_FILE', 'ALLOY_AGENT_KEY', 'ALLOY_SESSION_FILE'];

export class AlloyError extends Error {
  constructor(message, status = 0, code = '') {
    super(message);
    this.name = 'AlloyError';
    this.status = status;
    this.code = code;
  }
}

const sha256 = (value) => createHash('sha256').update(value).digest('base64url');
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const algs = [
  { alg: 'ES256', kty: 'EC', crv: 'P-256', hash: 'sha256', members: ['crv', 'kty', 'x', 'y'] },
  { alg: 'EdDSA', kty: 'OKP', crv: 'Ed25519', hash: null, members: ['crv', 'kty', 'x'] },
];

// A new P-256 private key as a JWK. P-256 is the curve hardware keystores,
// cloud KMS and every major language's standard library support.
export function generateKey() {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { kty, crv, x, y, d } = privateKey.export({ format: 'jwk' });
  return { kty, crv, x, y, d };
}

function signer(jwk, label) {
  const spec = algs.find((s) => s.kty === jwk?.kty && s.crv === jwk?.crv);
  if (!spec || typeof jwk.d !== 'string') throw new AlloyError(`${label} is not a P-256 or Ed25519 private key.`);
  let key;
  try {
    key = createPrivateKey({ key: jwk, format: 'jwk' });
  } catch {
    throw new AlloyError(`${label} is not a valid private key.`);
  }
  const pub = Object.fromEntries(spec.members.map((m) => [m, jwk[m]]));
  return { spec, key, pub, jkt: sha256(JSON.stringify(pub)) };
}

// RFC 7638 thumbprint of a key's public part: the key's fingerprint in Vault.
export const thumbprint = (jwk) => signer(jwk, 'The key').jkt;

// A DPoP proof JWT for one request. Pass the access token for resource calls.
export function createProof(jwk, method, url, token, nonce) {
  return proof(signer(jwk, 'The key'), method, url, token, 0, nonce);
}

function proof(key, method, url, token, offset, nonce) {
  const claims = {
    jti: randomBytes(16).toString('base64url'),
    htm: method,
    htu: url.split(/[?#]/)[0], // RFC 9449: without query or fragment
    iat: Math.floor(Date.now() / 1000) + offset,
    ...(token && { ath: sha256(token) }),
    ...(nonce && { nonce }),
  };
  const input = encode({ typ: 'dpop+jwt', alg: key.spec.alg, jwk: key.pub }) + '.' + encode(claims);
  const options = key.spec.hash ? { key: key.key, dsaEncoding: 'ieee-p1363' } : key.key;
  return input + '.' + sign(key.spec.hash, Buffer.from(input), options).toString('base64url');
}

const configDirectory = (env) => join(env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'vibealloy');
export const keyDirectory = (env = process.env) => join(configDirectory(env), 'keys');
// An agent's key on this computer, and the current agent session.
export const agentKeyPath = (agent, env = process.env) =>
  join(configDirectory(env), 'agents', agent.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') + '.json');
// Each agent session has its own file, named by the session, so sessions of
// several agents (or windows) on one computer never overwrite each other.
// session.json is where versions before 0.8.1 kept the only session.
export const sessionName = /^session-[A-Za-z0-9_-]{1,40}$/;
const sessionsDirectory = (env) => join(configDirectory(env), 'sessions');
const legacySession = (env) => join(configDirectory(env), 'session.json');
export function sessionPath(env = process.env, name) {
  if (name !== undefined) {
    if (!sessionName.test(name)) throw new AlloyError('A session name looks like session-abcd1234.');
    const path = join(sessionsDirectory(env), name + '.json');
    // Renewals keep the original filename. Older sessions used session.json.
    // Only match a different file by its exact recorded session name.
    if (existsSync(path)) return path;
    for (const file of new Set([env.ALLOY_SESSION_FILE, ...sessionFiles(env)])) {
      if (!file) continue;
      try {
        if (readSession(file).session?.name === name) return file;
      } catch { /* Ignore unrelated unreadable files. */ }
    }
    return path;
  }
  return env.ALLOY_SESSION_FILE || findSession(env) || legacySession(env);
}
function sessionFiles(env) {
  let names = [];
  try { names = readdirSync(sessionsDirectory(env)).filter((f) => sessionName.test(f.replace(/\.json$/, '')) && f.endsWith('.json')); } catch {}
  return [...names.map((f) => join(sessionsDirectory(env), f)), ...(existsSync(legacySession(env)) ? [legacySession(env)] : [])];
}
// Keep renewable sessions in the selection even after local expiry. Only
// Vault can confirm timeout, and silently selecting another agent is unsafe.
export function openSessions(env = process.env) {
  const open = [];
  for (const file of sessionFiles(env)) {
    let saved;
    try { saved = JSON.parse(readFileSync(file, 'utf8')); } catch { continue; }
    const expires = Date.parse(saved?.session?.expires);
    if (expires <= Date.now() && !saved.parent) { rmSync(file, { force: true }); continue; }
    open.push({ file, name: saved?.session?.name, agent: saved?.agent, started: Date.parse(saved?.session?.started) || 0 });
  }
  return open.sort((a, b) => b.started - a.started);
}
// The one open session, or null. Several open sessions need a name.
function findSession(env) {
  const open = openSessions(env);
  if (open.length > 1) {
    throw new AlloyError('Several Vibe Alloy sessions are open on this computer: ' +
      open.map((o) => `${o.name} (${o.agent})`).join(', ') + '. Pass --session <name>.');
  }
  return open[0]?.file ?? null;
}

function readSession(path) {
  let saved;
  try {
    saved = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new AlloyError(`${path} is not a Vibe Alloy session. Run npx vibealloy session start.`);
  }
  if (!saved?.jwk || typeof saved.url !== 'string') throw new AlloyError(`${path} is not a Vibe Alloy session.`);
  return saved;
}

// Reads ALLOY_KEY, ALLOY_KEY_FILE and ALLOY_URL from a .env file in the working
// directory. Only these keys are read. A private key is never read from .env.
function dotenv(cwd) {
  const found = {};
  try {
    const text = readFileSync(join(cwd, '.env'), 'utf8');
    for (const line of text.split(/\r?\n/)) {
      const match = /^\s*(?:export\s+)?(ALLOY_KEY|ALLOY_KEY_FILE|ALLOY_URL|ALLOY_TOKEN|ALLOY_APP_TOKEN)\s*=\s*(.*?)\s*$/.exec(line);
      if (match) found[match[1]] = match[2].replace(/^(['"])(.*)\1$/, '$2');
    }
  } catch {}
  return found;
}

function readKeyFile(path) {
  let text;
  try {
    if (process.platform !== 'win32' && statSync(path).mode & 0o077) {
      throw new AlloyError(`${path} can be read by other users. Run: chmod 600 ${path}`);
    }
    text = readFileSync(path, 'utf8');
  } catch (error) {
    if (error instanceof AlloyError) throw error;
    throw new AlloyError(`Could not read the app key at ${path} (${error.code ?? error.message}).`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new AlloyError(`${path} is not a JSON private key.`);
  }
}

function context(options) {
  const env = options.env ?? process.env;
  const cwd = options.cwd ?? process.cwd();
  const file = dotenv(cwd);
  // An agent session (ALLOY_SESSION_FILE, or the saved session when no app key
  // is configured) signs with its session key against the Vault it started on.
  const appKey = options.keyFile || env.ALLOY_PRIVATE_KEY || env.ALLOY_KEY_FILE || file.ALLOY_KEY_FILE || env.ALLOY_KEY || file.ALLOY_KEY;
  // An isolated environment must not borrow the developer's home session.
  const implicit = env === process.env || env.XDG_CONFIG_HOME;
  const sessionFile = options.key || options.appOnly ? null : env.ALLOY_SESSION_FILE ||
    (implicit && !appKey ? findSession(env) : null);
  const saved = sessionFile ? readSession(sessionFile) : null;
  const base = new URL(options.url ?? saved?.url ?? env.ALLOY_URL ?? file.ALLOY_URL ?? defaultUrl);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname);
  if (base.protocol !== 'https:' && !(local && base.protocol === 'http:')) {
    throw new AlloyError('ALLOY_URL must use HTTPS.');
  }
  const ctx = { base: base.href.replace(/\/+$/, ''), fetch: options.fetch ?? fetch, offset: 0, skewed: false };
  ctx.site = site(ctx.base);
  // Enrollment only goes to production or to a host named in the environment:
  // a repository's .env must never send a key or a secret elsewhere.
  ctx.enrollable = ctx.base === defaultUrl || Boolean(options.url ?? env.ALLOY_URL);
  ctx.load = () => {
    if (options.key) return (ctx.key = signer(options.key, 'The key option'));
    if (saved) {
      ctx.session = saved;
      ctx.sessionFile = resolve(sessionFile);
      return (ctx.key = signer(saved.jwk, sessionFile));
    }
    if (env.ALLOY_PRIVATE_KEY) {
      let jwk;
      try {
        jwk = JSON.parse(env.ALLOY_PRIVATE_KEY);
      } catch {
        throw new AlloyError('ALLOY_PRIVATE_KEY must hold the JSON private key from vibealloy enroll --key-file.');
      }
      return (ctx.key = signer(jwk, 'ALLOY_PRIVATE_KEY'));
    }
    let path = options.keyFile ?? env.ALLOY_KEY_FILE ?? file.ALLOY_KEY_FILE;
    const id = env.ALLOY_KEY ?? file.ALLOY_KEY;
    if (!path && id) {
      if (!/^[\w-]{1,64}$/.test(id)) throw new AlloyError('ALLOY_KEY must be the key id that vibealloy enroll saved.');
      path = join(keyDirectory(env), id + '.json');
    }
    if (!path) {
      const retired = env.ALLOY_TOKEN ?? env.ALLOY_APP_TOKEN ?? file.ALLOY_TOKEN ?? file.ALLOY_APP_TOKEN;
      throw new AlloyError(
        (retired ? 'App tokens (ALLOY_TOKEN) are no longer accepted. ' : 'No app key found. ') +
          'Run npx vibealloy enroll on this machine, then approve the key in Vault.',
      );
    }
    ctx.path = resolve(cwd, path);
    return (ctx.key = signer(readKeyFile(ctx.path), ctx.path));
  };
  return ctx;
}

const clean = (text) => String(text).replace(/[^\x20-\x7e]/g, '').slice(0, 300);

function failure(status, body, where = vault) {
  if (status === 409 && body?.error === 'Reconnect provider') {
    const name = validName(body?.name) ? body.name : 'a provider';
    const path = body.service && body.connection ? reviewPath(body.service,body.connection) : '';
    return new AlloyError(`Reconnect ${name} at ${where}${path} before this app can load its secrets.`, status);
  }
  const code = typeof body?.error === 'string' ? clean(body.error) : '';
  if (typeof body?.message === 'string') return new AlloyError(clean(body.message), status, code);
  if (status === 401) return new AlloyError('Vibe Alloy rejected this app key.', status, code);
  return new AlloyError(`Vibe Alloy returned status ${status}.`, status, code);
}

const pause = (ms) => new Promise((done) => setTimeout(done, ms));
const backoff = (attempt) => Math.random() * 250 * 2 ** attempt;

// One signed request. Every attempt carries a fresh proof: a proof id is
// accepted once. `body` is a function so a retry can sign a new nested proof.
async function call(ctx, method, path, { token, body, retry = true, transport } = {}) {
  const url = ctx.base + path;
  let renonced = false;
  for (let attempt = 1; ; attempt++) {
    const headers = { Accept: 'application/json', 'User-Agent': userAgent };
    if (transport) {
      headers.Accept = 'application/json, text/event-stream';
      headers['MCP-Protocol-Version'] = transport;
    }
    headers.DPoP = proof(ctx.key, method, url, token, ctx.offset, ctx.nonce);
    if (token) headers.Authorization = 'DPoP ' + token;
    if (body) headers['Content-Type'] = 'application/json';
    let response;
    try {
      response = await ctx.fetch(url, {
        method,
        redirect: 'error',
        headers,
        body: body && JSON.stringify(body()),
        signal: AbortSignal.timeout(10000),
      });
    } catch (error) {
      if (!retry || attempt >= attempts) {
        throw new AlloyError(`Could not reach ${new URL(ctx.base).host} (${error.cause?.code ?? error.name}).`);
      }
      await pause(backoff(attempt));
      continue;
    }
    const data = await response.json().catch(() => null);
    // Every response names the next server nonce; proofs sign the latest one.
    const issued = response.headers.get('dpop-nonce');
    if (issued && /^[\w.-]{1,64}$/.test(issued)) ctx.nonce = issued;
    if (response.ok) return data;
    if (response.status === 401 && data?.error === 'use_dpop_nonce' && issued && !renonced) {
      renonced = true;
      continue;
    }
    // A proof outside the server's time window: correct for this machine's
    // clock once, using the server's Date header.
    if (response.status === 401 && data?.reason === 'clock' && !ctx.skewed) {
      const now = Date.parse(response.headers.get('date') ?? '');
      ctx.skewed = true;
      if (now) {
        ctx.offset = Math.round((now - Date.now()) / 1000);
        continue;
      }
    }
    if (retry && (response.status === 429 || response.status >= 500) && attempt < attempts) {
      const after = Number(response.headers.get('retry-after'));
      await pause(after > 0 ? Math.min(after, 10) * 1000 : backoff(attempt));
      continue;
    }
    throw failure(response.status, data, ctx.site);
  }
}

function writeKey(path, jwk) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, JSON.stringify(jwk) + '\n', { mode: 0o600, flag: 'wx' });
}

// A <key>.next file is left when a replacement was interrupted. If the server
// switched to it, the current key is unknown and the replacement takes over;
// if the current key still works, the replacement was never applied.
async function token(ctx) {
  const next = ctx.path && ctx.path + '.next';
  let grant;
  try {
    grant = await call(ctx, 'POST', '/v1/token');
    if (next) rmSync(next, { force: true });
  } catch (error) {
    if (error.code !== 'unknown_key' || !next || !existsSync(next)) throw error;
    renameSync(next, ctx.path);
    ctx.load();
    grant = await call(ctx, 'POST', '/v1/token');
  }
  if (grant?.token_type !== 'DPoP' || !/^vat_[\w-]{43}$/.test(grant?.access_token ?? '')) {
    throw new AlloyError('Vibe Alloy returned an unexpected token response.');
  }
  return grant;
}

// Replaces the key in its file. The new key signs a proof inside the request
// the current key signs, so the server knows both belong to this machine.
async function replace(ctx) {
  if (!ctx.path) throw new AlloyError('Only a key stored in a file can be replaced automatically.');
  const next = ctx.path + '.next';
  rmSync(next, { force: true });
  const jwk = generateKey();
  const key = signer(jwk, 'The new key');
  writeKey(next, jwk);
  let result;
  try {
    result = await call(ctx, 'POST', '/v1/keys/rotate', {
      body: () => ({ proof: proof(key, 'POST', ctx.base + '/v1/keys/rotate', undefined, ctx.offset, ctx.nonce) }),
    });
  } catch (error) {
    if (error.status) rmSync(next, { force: true });
    throw error;
  }
  renameSync(next, ctx.path);
  ctx.key = key;
  return result;
}

// After two thirds of its lifetime, a key in a writable file is replaced.
const due = (grant) => {
  const created = Date.parse(grant.key?.created);
  const expires = Date.parse(grant.key?.expires);
  return created && expires && Date.now() > created + ((expires - created) * 2) / 3;
};

async function session(options) {
  const ctx = context(options);
  ctx.load();
  if (options.forGrant && !ctx.enrollable && !ctx.session) throw new AlloyError(nonDefault);
  let grant;
  try { grant = await token(ctx); }
  catch (error) {
    // Only a server-confirmed timeout can trigger replacement. Unknown or
    // revoked keys fail closed. Never upgrade a one-time code to a place.
    if (error.code!=='session_ended' || !ctx.session?.parent || options.renewed) throw error;
    const saved = ctx.session;
    if (ctx.base!==saved.url) throw new AlloyError('Session belongs to a different Vault.');
    // Renew into the same file, so commands and AWS profiles bound to it continue.
    const env = {...(options.env ?? process.env), ALLOY_SESSION_FILE:ctx.sessionFile};
    await startSession({...options,env,agent:saved.agent,url:saved.url,autoRenew:true,parent:saved.parent});
    return session({...options,env,renewed:true});
  }
  if (due(grant) && options.rotate !== false && !ctx.session) {
    if (ctx.path) {
      try {
        await replace(ctx);
      } catch (error) {
        process.emitWarning(`Could not replace the app key: ${error.message}`, 'VibeAlloyWarning');
        ctx.load(); // Another process may have replaced it first.
      }
      grant = await token(ctx);
    } else {
      process.emitWarning(
        `App key "${grant.key.name}" expires ${grant.key.expires.slice(0, 10)}. Enroll a new key.`,
        'VibeAlloyWarning',
      );
    }
  }
  ctx.grant = grant;
  ctx.get = (path) => call(ctx, 'GET', path, { token: grant.access_token });
  ctx.query = selection(options);
  return ctx;
}

// Connections are named instances of a service. Every service an app is
// granted has a default connection, which a load gets unless it names
// another: options.connection, else ALLOY_CONNECTION (comma-separated). Each
// entry is "name" or "service:name" and replaces that service's default.
const connectionName = /^(?:[a-z0-9-]{1,40}:)?[a-z0-9][a-z0-9-]{0,39}$/;
function selection(options) {
  const env = options.env ?? process.env;
  const given = options.connection ?? env.ALLOY_CONNECTION ?? [];
  const list = (Array.isArray(given) ? given : String(given).split(','))
    .map((item) => String(item).trim())
    .filter(Boolean);
  for (const item of list) {
    if (!connectionName.test(item)) {
      throw new AlloyError(`Connection "${clean(item)}" must be a name or service:name in lowercase letters, digits and hyphens.`);
    }
  }
  return list.length ? '?' + list.map((item) => 'connection=' + encodeURIComponent(item)).join('&') : '';
}

// Returns every secret granted to the app as { NAME: value }. Does not touch
// the environment.
export async function fetchEnv(options = {}) {
  const ctx = await session(options);
  const body = await ctx.get('/v1/env' + ctx.query);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new AlloyError('Vibe Alloy returned an unexpected response.');
  }
  const secrets = Object.create(null);
  for (const [name, value] of Object.entries(body)) {
    if (!validName(name) || typeof value !== 'string' || value.includes('\0')) {
      throw new AlloyError('Vibe Alloy returned an invalid secret name or value.');
    }
    secrets[name] = value;
  }
  return secrets;
}

// Puts every granted secret into process.env (or options.env). A variable that
// is already set is kept unless override is true. Returns the names it set.
export async function load(options = {}) {
  const secrets = await fetchEnv(options);
  const target = options.env ?? process.env;
  const set = [];
  for (const [name, value] of Object.entries(secrets)) {
    if (!options.override && target[name] !== undefined) continue;
    target[name] = value;
    set.push(name);
  }
  return set;
}

// The app and key this machine authenticates as, and the granted names,
// without reading any values.
export async function identity(options = {}) {
  const ctx = await session(options);
  const app = await ctx.get('/v1/identity');
  const names = await ctx.get('/v1/env/names' + ctx.query);
  return { id: app.id, name: app.name, key: ctx.grant.key, names, vault: ctx.site };
}

// The connections granted to the app, with their authorization state. Reads
// no values. state is active, pending, degraded or reauthorize.
export async function connections(options = {}) {
  const list = await (await session(options)).get('/v1/connections');
  if (!Array.isArray(list)) throw new AlloyError('Vibe Alloy returned an unexpected response.');
  return list;
}

// Replaces the app key now, keeping its name, app and allowed addresses.
export async function rotateKey(options = {}) {
  const ctx = context(options);
  ctx.load();
  await token(ctx);
  return replace(ctx);
}

// Creates a key on this machine and asks Vault to enroll it. onCode receives
// { code, url, fingerprint } to show the person who approves it in Vault.
// Resolves once approved; the private key is saved to keyFile (default
// ~/.config/vibealloy/keys/<id>.json) and never sent anywhere.
export async function enroll({ name, keyFile, onCode, agent, ...options }) {
  const jwk = generateKey();
  const ctx = context({ ...options, key: jwk });
  if (!ctx.enrollable) throw new AlloyError(nonDefault);
  ctx.load();
  const id = ctx.key.jkt.slice(0, 16);
  const path = resolve(options.cwd ?? process.cwd(), keyFile ?? join(keyDirectory(options.env ?? process.env), id + '.json'));
  if (existsSync(path)) throw new AlloyError(`${path} already exists. Choose another --key-file.`);
  const started = await call(ctx, 'POST', '/v1/enroll', { body: () => ({ name, ...(agent && { agent }) }) });
  if (!/^[A-Z]{4}-[A-Z]{4}$/.test(started?.code ?? '')) throw new AlloyError('Vibe Alloy returned an unexpected enrollment response.');
  // The key is saved before approval, so an interrupted enrollment loses nothing.
  writeKey(path, jwk);
  const link = /^https:\/\/[\w.-]+(:\d+)?\/enroll\?code=[A-Z]{4}-[A-Z]{4}$/.test(started.url ?? '')
    ? started.url
    : ctx.site + '/enroll?code=' + started.code;
  await onCode?.({ code: started.code, url: link, fingerprint: ctx.key.jkt.slice(0, 12) });
  const deadline = Date.now() + Math.min(Number(started.expires_in) || 600, 900) * 1000;
  const interval = Math.min(Math.max(Number(started.interval) || 3, 1), 10) * 1000;
  try {
    while (Date.now() < deadline) {
      await pause(options.interval ?? interval);
      const status = await call(ctx, 'POST', '/v1/enroll/status');
      if (status?.status === 'approved') return { app: status.app, key: status.key, path, id, url: ctx.base };
      if (status?.status !== 'pending') break;
    }
  } catch (error) {
    rmSync(path, { force: true });
    throw error;
  }
  rmSync(path, { force: true });
  throw new AlloyError('The key was denied or the code expired. Run vibealloy enroll again.');
}

const nonDefault = 'ALLOY_URL in .env cannot choose where to enroll. Set ALLOY_URL in the environment instead.';

// Only these pairs can expand a request. Never let an API response choose
// additional values to read out of a user's process.
const pairs = [
  ['SUPABASE_URL', 'SUPABASE_SECRET_KEY'],
  ['TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN'],
  ['CLOUDFLARE_ACCOUNT_ID', 'CLOUDFLARE_API_TOKEN'],
];

export async function enrollSecret(name, options = {}) {
  if (!validName(name)) throw new AlloyError('Invalid or reserved environment variable name.');
  if (typeof options.onApproval !== 'function') throw new AlloyError('Provide an onApproval callback.');
  const names = pairs.find(pair => pair.includes(name)) ?? [name];
  const values = Object.create(null);
  for (const key of names) {
    const value = (options.env ?? process.env)[key];
    if (typeof value !== 'string' || !value || value.length > 8192 || value.includes('\0'))
      throw new AlloyError(`Set ${key} in the process environment before enrolling.`);
    values[key] = value;
  }
  // A repository's .env must never redirect enrollment to another host.
  let config;
  try {
    config = context(options);
  } catch (error) {
    if (error instanceof AlloyError) throw error;
    throw new AlloyError('Check the Vibe Alloy configuration.');
  }
  const { base, fetch } = config;
  if (!config.enrollable) throw new AlloyError(nonDefault);
  config.load();
  const grant = await token(config);
  async function send(path, ticketProof, body) {
    const url = base + '/v1/enrollments' + path;
    const method = body ? 'POST' : 'GET';
    let response;
    try {
      response = await fetch(url, {
        method,
        headers: {
          Authorization: 'DPoP ' + grant.access_token,
          DPoP: proof(config.key, method, url, grant.access_token, config.offset),
          ...(ticketProof && { 'X-Enrollment-Proof': ticketProof }),
          'Content-Type': 'application/json', 'User-Agent': userAgent,
        },
        body: body ? JSON.stringify(body) : undefined,
        redirect: 'error',
        signal: AbortSignal.timeout(15000),
      });
      if (response.ok) return await response.json();
    } catch {
      throw new AlloyError('Enrollment response unavailable. Check Vault before starting again.');
    }
    const message = {
      400: 'Check the variable name, key type and credential values.',
      401: 'App key or session expired. Start again.',
      403: 'Enrollment was not approved.',
      404: 'Enrollment expired or unavailable. Start again.',
      409: 'Already saved or app key changed. Check grants in Vault.',
      429: 'Too many requests. Try again later.',
      502: 'Provider verification failed. Try again later.',
    }[response.status];
    throw new AlloyError(message ?? 'Enrollment failed. Check Vault before starting again.', response.status);
  }

  const deadline = Date.now() + 300000;
  const ticket = await send('', null, { name });
  if (typeof ticket?.id !== 'string' || typeof ticket?.proof !== 'string' ||
      !/^[\w-]{43}$/.test(ticket.id) || !/^ve_[\w-]{43}$/.test(ticket?.proof) ||
      JSON.stringify(ticket?.names) !== JSON.stringify(names))
    throw new AlloyError('Unexpected enrollment request. No values sent.');
  const { id, proof: ticketProof } = ticket;
  await options.onApproval({ url: config.site + '/enroll/' + id, code: id.slice(0, 8), names: [...names] });
  while (Date.now() < deadline) {
    const status = await send('/' + id, ticketProof);
    if (status?.state === 'denied') throw new AlloyError('Enrollment denied. No values sent.');
    if (status?.state === 'approved') {
      if (Date.now() >= deadline) break;
      const receipt = await send('/' + id, ticketProof, values);
      if (receipt?.name !== name || receipt.status !== 'enrolled' || receipt.granted !== true)
        throw new AlloyError('Unexpected receipt. Check Vault before starting again.');
      return { name, status: 'enrolled', granted: true };
    }
    if (status?.state !== 'pending') throw new AlloyError('Unexpected approval status. No values sent.');
    await pause(2500);
  }
  throw new AlloyError('Enrollment expired. Start again.');
}

const requestId = id => typeof id === 'string' && /^[a-f0-9]{32}$/.test(id);
async function grantRequest(options, id, spec) {
  const signed = await session({...options,connection:[],rotate:false,forGrant:true});
  const { access_token } = signed.grant;
  const path = '/v1/grant-requests';
  const result = id
    ? await call(signed, 'GET', path + '/' + id, { token: access_token })
    : await call(signed, 'POST', path, { token: access_token, body: () => spec, retry: false });
  if (!requestId(result?.id) || (id && id !== result.id) ||
      !['aws','opencode','github','gcp'].includes(result.provider) || !Number.isSafeInteger(result.expires) ||
      !['pending','waiting','approved','denied'].includes(result.state))
    throw new AlloyError('Unexpected grant request response.');
  return { id: result.id, provider: result.provider, state: result.state, expires: result.expires,
    ...(result.provider==='gcp' && result.state==='approved' && {guidance:cloudNotice.consent}),
    ...(result.provider === 'aws' && typeof result.bucket === 'string' && /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(result.bucket) && { bucket: result.bucket }),
    url: signed.site + '/requests/' + result.id };
}

export function requestGrant(spec, options = {}) {
  const fields = spec?.provider === 'aws' ? ['provider','name','scopes','bucket']
    : spec?.provider === 'gcp' ? ['provider','name','project','resource','scopes']
    : spec?.provider === 'github' ? ['provider','name','owner','repositories','scopes','expires'] : ['provider','scopes'];
  fields.push('reason');
  if (!['aws','opencode','github','gcp'].includes(spec?.provider) || !Array.isArray(spec.scopes) ||
      Object.keys(spec).some(k => !fields.includes(k)))
    throw new AlloyError('Use a supported provider and explicit scopes.');
  return grantRequest(options, null, spec);
}

export function grantStatus(id, options = {}) {
  if (!requestId(id)) throw new AlloyError('Invalid request ID.');
  return grantRequest(options, id);
}

// Resolve only one authorized instance. Pin its revision across renewals so
// deleting and recreating a name cannot redirect a running workload.
// Services only Carbon includes. The server enforces this; the SDK only
// fails early with the same answer.
const carbonOnly = new Map([['aws','AWS'],['cloudflare','Cloudflare']]);
function checkPlan(ctx,...selectors) {
  const paused = ctx.grant.plan==='free' && selectors.map(s=>String(s).split(':')[0]).find(s=>carbonOnly.has(s));
  if (paused)
    throw new AlloyError(carbonOnly.get(paused)+' requires Carbon. Upgrade for $4/month or $30/year at '+ctx.site+'/billing',402,'upgrade_required');
}

export async function binding(name, options = {}) {
  if (!connectionName.test(name) || !name.includes(':')) throw new AlloyError('Use service:name.');
  const ctx = await session({ ...options, connection: [] });
  checkPlan(ctx,name);
  const list = await ctx.get('/v1/connections');
  const matches = list.filter(c => c.service + ':' + c.name === name);
  if (matches.length !== 1) throw new AlloyError('Connection unavailable. Check your app in Vault.');
  const { id, revision } = matches[0];
  return { id, revision, keyFile: ctx.path, sessionFile: ctx.sessionFile, url: ctx.base };
}

export async function connectionSession(pin, options = {}) {
  if (!/^[a-f0-9-]{36}$/.test(pin.id) || !Number.isSafeInteger(pin.revision))
    throw new AlloyError('Invalid connection reference. Reconfigure this connection.');
  const ctx = await session({ ...options, connection: [] });
  return issueConnection(ctx,pin);
}

async function issueConnection(ctx,pin) {
  const result = await call(ctx, 'POST', '/v1/connections/' + pin.id + '/session', {
    token:ctx.grant.access_token, body: () => ({ revision: pin.revision }),
  });
  if (!result?.values || !Object.entries(result.values).every(([name,value]) => validName(name) && typeof value === 'string'))
    throw new AlloyError('Invalid connection response.');
  return result;
}

// One identity and one grant snapshot per operation, even if the project
// configuration or active session changes while a command is starting.
export async function status({selector, fields=false, scopes=false, ...options} = {}) {
  const ctx = await session({...options,connection:[],rotate:false});
  checkPlan(ctx,selector);
  const rows = await ctx.get('/v1/connections');
  try {
    return discover(rows,{name:ctx.grant.app,kind:ctx.session?'agent':'app',session:ctx.session && sessionName.test(ctx.grant.key.name) ? ctx.grant.key.name : undefined,
      vault:ctx.site,expires:ctx.grant.key.expires},{connection:selector,fields,scopes});
  } catch {
    throw new AlloyError('Connection unavailable. Ask the owner for access at '+ctx.site+(ctx.session?'/agents':'/apps'));
  }
}

export async function fetchSelected(selectors, options={}) {
  return (await selectedValues(selectors, options)).values;
}

async function selectedValues(selectors, options, native = false) {
  if (!Array.isArray(selectors) || !selectors.length || selectors.some(s=>typeof s!=='string' || !s))
    throw new AlloyError('Specify a service or service:name after --use.');
  const ctx = await session({...options,connection:[]});
  checkPlan(ctx,...selectors);
  const rows = await ctx.get('/v1/connections');
  const selected = selectors.map(selector=>{
    try { return selectConnection(rows,selector); }
    catch { throw new AlloyError('Connection unavailable. Ask the owner for access at '+ctx.site+(ctx.session?'/agents':'/apps')); }
  });
  let plan;
  if (native) {
    try { plan = activationPlan(selected, selectors); }
    catch (error) { throw new AlloyError(error.message); }
  }
  const names = selected.flatMap(row=>row.names);
  if (new Set(selected.map(row=>row.service)).size!==selected.length ||
      new Set(names).size!==names.length || !names.every(validName))
    throw new AlloyError('Choose distinct services with non-overlapping variables.');
  const values = Object.create(null);
  for (const row of selected) {
    if (!/^[a-f0-9-]{36}$/.test(row.id) || !Number.isSafeInteger(row.revision))
      throw new AlloyError('Invalid connection metadata.');
    const result = await issueConnection(ctx,row);
    if (Object.keys(result.values).length!==row.names.length ||
        !row.names.every(name=>Object.hasOwn(result.values,name) && !result.values[name].includes('\0')))
      throw new AlloyError('Unexpected variables for selected connection.');
    Object.assign(values,result.values);
  }
  if (native && selected.some(row => row.service === 'stripe')) values.STRIPE_API_KEY = values.STRIPE_SECRET_KEY;
  return {values, connections:plan?.connections};
}

// A single snapshot per environment retains the original values across renewals.
const activations = new WeakMap();
export async function activate(...selectors) {
  const options = typeof selectors.at(-1) === 'object' ? selectors.pop() : {};
  const env = options.env ?? process.env;
  const {values, connections} = await selectedValues(selectors, options, true);
  const previous = activations.get(env) ?? new Map();
  // gh prefers GH_TOKEN over GITHUB_TOKEN, even for a different account.
  if (Object.hasOwn(values,'GITHUB_TOKEN')) values.GH_TOKEN = undefined;
  for (const [key,value] of Object.entries(values)) {
    if (!previous.has(key)) previous.set(key, env[key]);
    if (value === undefined) delete env[key];
    else env[key] = value;
  }
  activations.set(env,previous);
  return connections;
}

export function deactivate({env = process.env} = {}) {
  for (const [key,value] of activations.get(env) ?? []) {
    if (value === undefined) delete env[key];
    else env[key] = value;
  }
  activations.delete(env);
}

// The stdio adapter may sign only the fixed hosted MCP endpoint.
export function mcpTransport(options={}) {
  let ctx, until = 0;
  return async (message, protocol) => {
    if (!ctx || Date.now()>=until) {
      ctx = await session({...options,rotate:false,connection:[],forGrant:true});
      until = Date.now()+Math.max(0,ctx.grant.expires_in-10)*1000;
    }
    try {
      return await call(ctx,'POST','/v1/mcp',{token:ctx.grant.access_token,
        body:()=>message,retry:false,transport:protocol});
    } catch (error) {
      ctx = null;
      throw error;
    }
  };
}

export async function resolveConnection(name, options = {}) {
  return connectionSession(await binding(name,options),options);
}

// Call before each operation. Pin once, coalesce concurrent refreshes and
// never return an old credential when a renewal has been refused.
export function connectionProvider(name, options = {}) {
  let pin, pending, cached, refreshAt = 0;
  async function issue() {
    pin ??= await binding(name,options);
    const scoped = {...options, url:pin.url, keyFile:pin.keyFile, appOnly:!pin.sessionFile};
    if (pin.sessionFile) scoped.env = {...(options.env ?? process.env), ALLOY_SESSION_FILE:pin.sessionFile};
    const result = await connectionSession(pin,scoped);
    const now = Date.now();
    const {expires} = result;
    if (expires !== null && (!Number.isSafeInteger(expires) || expires <= now))
      throw new AlloyError('Invalid connection expiry.');
    // Credentials without a known lifetime must be resolved on each use.
    if (expires !== null) {
      refreshAt = Math.min(now + 300000, expires - Math.min(60000,(expires-now)/2));
      cached = result;
    }
    return result;
  }
  return async () => {
    if (Date.now() >= refreshAt) cached = undefined;
    const result = cached ?? await (pending ??= issue().finally(() => { pending = undefined; }));
    return {values:{...result.values}, expires:result.expires};
  };
}

export function awsCredentials(name, options = {}) {
  let pin, pending;
  async function issue() {
    pin ??= typeof name === 'string' ? await binding('aws:' + name,options) : name;
    const { values, expires } = await connectionSession(pin,options);
    const { AWS_ACCESS_KEY_ID:accessKeyId, AWS_SECRET_ACCESS_KEY:secretAccessKey, AWS_SESSION_TOKEN:sessionToken } = values;
    if (!accessKeyId || !secretAccessKey || !sessionToken || !Number.isSafeInteger(expires) || expires <= Date.now()+30000)
      throw new AlloyError('Invalid AWS session.');
    return { accessKeyId, secretAccessKey, sessionToken, expiration:new Date(expires) };
  }
  // AWS SDK clients handle expiration. Only coalesce concurrent calls.
  return () => pending ??= issue().finally(() => { pending = undefined; });
}

// Coding agents. An agent key on a computer (from agentLogin) or in a cloud
// environment (ALLOY_AGENT_KEY, made on the Agents page) only starts sessions.
// Each session makes a fresh key in memory first, so every request Vault sees
// from it is signed by a key that never leaves this machine.
// Agents name themselves, such as Claude Code or Codex. Without a name, a
// few agents are recognized from the environment they give commands.
export function agentName(agent, env = process.env) {
  const name = (agent ?? (env.CLAUDECODE === '1' ? 'Claude Code' : env.GEMINI_CLI === '1' ? 'Gemini CLI' : ''))
    .trim()
    .replace(/\s+/g, ' ');
  if (!/^[A-Za-z0-9][\w .()-]{0,39}$/.test(name)) {
    throw new AlloyError('Name the agent with --agent, such as --agent "Claude Code" (up to 40 letters, digits, spaces, dots or dashes).');
  }
  return name;
}

// Authorizes this computer for an agent: prints a link for the owner to
// approve, then keeps the agent key under ~/.config/vibealloy/agents.
export function agentLogin({ agent, name, ...options }) {
  const env = options.env ?? process.env;
  const fallback = hostname().replace(/[^\w.-]/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 40);
  const label = agentName(agent, env);
  return enroll({ ...options, agent: label, name: name ?? (fallback || 'computer'), keyFile: agentKeyPath(label, env) });
}

// Without an agent key, asks the owner to approve this place without waiting,
// so it works from hooks and agent tools that show output only at the end.
// Returns the link to show, or null once the owner has approved.
async function approveHere({ agent, name, ...options }) {
  const env = options.env ?? process.env;
  const path = agentKeyPath(agent, env);
  const pending = path + '.pending';
  const waiting = existsSync(pending);
  const jwk = waiting ? readKeyFile(pending) : generateKey();
  const ctx = context({ ...options, key: jwk });
  if (!ctx.enrollable) throw new AlloyError(nonDefault);
  ctx.load();
  if (waiting && (await call(ctx, 'POST', '/v1/enroll/status'))?.status === 'approved') {
    renameSync(pending, path);
    return null;
  }
  const fallback = hostname().replace(/[^\w.-]/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 40) || 'cloud';
  // Asking again with the same key replaces the code, so a stale link never works.
  const started = await call(ctx, 'POST', '/v1/enroll', { body: () => ({ name: name ?? fallback, agent }) });
  if (!/^[A-Z]{4}-[A-Z]{4}$/.test(started?.code ?? '')) throw new AlloyError('Vibe Alloy returned an unexpected enrollment response.');
  if (!waiting) writeKey(pending, jwk);
  return { url: ctx.site + '/enroll?code=' + started.code, code: started.code, fingerprint: ctx.key.jkt.slice(0, 12) };
}

// Starts a session: the agent key vouches for a new session key in one
// request that both keys sign with Vault's current nonce. Without an agent
// key it first runs agentLogin, so the owner approves this place once.
// With a one-time code from the Agents page, no agent key is needed: the new
// session key signs the request and the code is used up.
export async function startSession({ agent: given, name, code, autoRenew=false, parent, ...options }) {
  const env = options.env ?? process.env;
  const agent = agentName(given, env);
  if (code !== undefined && autoRenew) throw new AlloyError('Automatic renewal requires an approved computer or cloud key.');
  if (code !== undefined) return linkedSession(agent, code, options);
  let jwk;
  if (env.ALLOY_AGENT_KEY) {
    try {
      jwk = JSON.parse(env.ALLOY_AGENT_KEY);
    } catch {
      throw new AlloyError('ALLOY_AGENT_KEY must hold the JSON key from the Agents page in Vault.');
    }
  } else {
    const path = agentKeyPath(agent, env);
    if (!existsSync(path)) {
      if (parent) throw new AlloyError('The authorized computer key is missing. Start a new session.');
      const approval = await approveHere({ ...options, agent, name });
      if (approval) return { approval };
    }
    jwk = readKeyFile(path);
  }
  const ctx = context({ ...options, key: jwk });
  ctx.load();
  if (parent && ctx.key.jkt!==parent) throw new AlloyError('The authorized agent key changed. Start a new session.');
  const sessionKey = generateKey();
  const inner = signer(sessionKey, 'The session key');
  const url = ctx.base + '/v1/sessions';
  const started = await call(ctx, 'POST', '/v1/sessions', {
    body: () => ({ proof: proof(inner, 'POST', url, undefined, ctx.offset, ctx.nonce) }),
  });
  return saveSession(started, sessionKey, agent, ctx, env, autoRenew ? ctx.key.jkt : undefined);
}

async function linkedSession(agent, code, options) {
  if (typeof code !== 'string' || !/^[A-Za-z]{4}-[A-Za-z]{4}$/.test(code)) {
    throw new AlloyError('The code looks like ABCD-EFGH. Copy it again from the Agents page.');
  }
  const env = options.env ?? process.env;
  const sessionKey = generateKey();
  const ctx = context({ ...options, key: sessionKey });
  ctx.load();
  const started = await call(ctx, 'POST', '/v1/sessions', { body: () => ({ code, agent }) });
  return saveSession(started, sessionKey, agent, ctx, env);
}

// Keeps the session key where run, check and connections find it.
function saveSession(started, sessionKey, agent, ctx, env, parent) {
  if (typeof started?.session?.name !== 'string') throw new AlloyError('Vibe Alloy returned an unexpected session response.');
  if (!sessionName.test(started.session.name)) throw new AlloyError('Invalid session name.');
  const file = env.ALLOY_SESSION_FILE || join(sessionsDirectory(env), started.session.name + '.json');
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = file+'.'+randomBytes(12).toString('hex');
  writeKey(tmp,{jwk:sessionKey,agent,url:ctx.base,session:started.session,parent});
  renameSync(tmp,file);
  // Claude Code passes CLAUDE_ENV_FILE to session hooks; later commands in the
  // session then find this session even inside an app's project folder.
  if (env.CLAUDE_ENV_FILE) appendFileSync(env.CLAUDE_ENV_FILE, `export ALLOY_SESSION_FILE='${file.replaceAll("'", "'\\''")}'\n`);
  return { agent: started.agent, ...started.session, connections: Array.isArray(started.connections) ? started.connections : [], file };
}

// Ends a session in Vault and removes its key: the named one, or the only one.
export async function endSession(options = {}) {
  const env = options.env ?? process.env;
  const file = options.name ? sessionPath(env, options.name) : sessionPath(env);
  if (!existsSync(file)) return { status: 'none' };
  const ctx = context({ ...options, env: { ...env, ALLOY_SESSION_FILE: file } });
  ctx.load();
  try {
    await call(ctx, 'POST', '/v1/sessions/end');
  } catch (error) {
    if (!['unknown_key', 'session_ended'].includes(error.code)) throw error;
  } finally {
    rmSync(file, { force: true });
  }
  return { status: 'ended' };
}
