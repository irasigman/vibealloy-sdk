#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fstatSync, appendFileSync, mkdirSync, mkdtempSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { constants, hostname } from 'node:os';
import { accessSpec, health, reviewPath } from './discovery.mjs';
import { activate, status, fetchSelected, binding, resolveConnection, awsCredentials, requestGrant, grantStatus, enroll, enrollSecret, fetchEnv, identity, connections, keySettings, rotateKey, version, agentLogin, startSession, endSession, sessionPath, sessionName } from './index.mjs';

import { usage } from './usage.mjs';

function fail(message, code = 1) {
  process.stderr.write(`vibealloy: ${message}\n`);
  process.exit(code);
}

function options(args, allowed) {
  const found = {};
  while (args.length) {
    const flag = args.shift();
    if (!allowed.includes(flag)) fail(`unknown option ${flag}\n\n${usage}`, 2);
    const value = args.shift();
    if (!value || value.startsWith('--')) fail(`${flag} needs a value`, 2);
    found[flag.slice(2)] = value;
  }
  return found;
}

// Points ./.env at the saved key, and at the vault when it isn't production:
// replaces each setting's line or appends one.
function remember(settings) {
  let text = '';
  try {
    text = readFileSync('.env', 'utf8');
  } catch {}
  for (const [name, value] of Object.entries(settings)) {
    const line = `${name}=${value}`;
    const pattern = new RegExp(`^\\s*(?:export\\s+)?${name}\\s*=.*$`, 'm');
    text = pattern.test(text) ? text.replace(pattern, line) : text + (text && !text.endsWith('\n') ? '\n' : '') + line + '\n';
  }
  writeFileSync('.env', text);
  return /^\s*(?:export\s+)?ALLOY_(APP_)?TOKEN\s*=/m.test(text);
}

async function sessionStart(args) {
  const autoRenew = flag(args,'--auto-renew');
  const flags = options(args, ['--agent', '--code']);
  const result = await startSession({ agent: flags.agent, code: flags.code, autoRenew });
  if (result.approval) {
    const { url, code, fingerprint } = result.approval;
    process.stdout.write(`${flags.agent ?? 'This agent'} is not authorized here yet. Ask the owner to open ${url} and approve code ${code} ` +
      `(fingerprint ${fingerprint}), then run this command again.\n`);
    return;
  }
  const list = result.connections.filter(c=>!/^[A-Z]/.test(c.service)).map((c) => `${c.service}:${c.name}${c.default ? ' (default)' : ''} ${c.state}`);
  const hidden = result.connections.length - list.length;
  if (hidden) list.push(`${hidden} named secret${hidden===1?'':'s'} (status --session --fields)`);
  const use = `--session ${result.name}`;
  process.stdout.write(`${result.agent} session ${result.name} started; it ends by ${result.expires.slice(11, 16)} UTC or after an idle hour.\n` +
    `Pass ${use} to every vibealloy command in this session, so other sessions on this computer stay separate.\n` +
    (list.length ? `Vibe Alloy connections: ${list.join(', ')}. Use npx vibealloy run ${use} --use <service[:name]> -- <command>; never print their values.\n` +
        (result.connections.some((c) => c.service === 'aws') ? `For AWS jobs longer than 15 minutes: npx vibealloy aws configure <name> --profile <profile> ${use}, then use that profile.\n` : '')
      : `No Vibe Alloy connections are granted to ${result.agent} yet. Ask the owner to choose its access on the Agents page in Vault, then use run ${use}.\n`));
}

// Shows the owner where to approve an agent's computer or cloud session.
const approval = (agent, out = process.stdout) => ({ code, url, fingerprint }) =>
  out.write(`Authorize ${agent} here in Vault:\n\n  ${url}\n\n  Code ${code} · fingerprint ${fingerprint}\n\nWaiting for approval (10 minutes)...\n`);

async function enrollCommand(args) {
  const { name = hostname().replace(/[^\w.-]/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 40) || 'key', 'key-file': keyFile } =
    options(args, ['--name', '--key-file']);
  const result = await enroll({
    name,
    keyFile,
    onCode: ({ code, url, fingerprint }) =>
      process.stdout.write(
        `Approve this key in Vault:\n\n  ${url}\n\n  Code ${code} · key "${name}" · fingerprint ${fingerprint}\n\nWaiting for approval (10 minutes)...\n`,
      ),
  });
  const where = result.key.cidrs.length ? result.key.cidrs.join(', ') : 'any address';
  process.stdout.write(
    `Approved for app "${result.app}" as key "${result.key.name}", allowed from ${where}, until ${result.key.expires.slice(0, 10)}.\n` +
      `Private key saved to ${result.path}\n`,
  );
  if (keyFile) {
    const url = result.url === 'https://api.vibealloy.app' ? '' : ` and ALLOY_URL=${result.url}`;
    process.stdout.write(`Set ALLOY_KEY_FILE=${result.path}${url} where the app starts.\n`);
  } else {
    const settings = { ALLOY_KEY: result.id, ...(result.url !== 'https://api.vibealloy.app' && { ALLOY_URL: result.url }) };
    const wrote = Object.entries(settings).map(([name, value]) => `${name}=${value}`).join(' and ');
    process.stdout.write(
      remember(settings)
        ? `Wrote ${wrote} to .env. Delete the old ALLOY_TOKEN line: it no longer works.\n`
        : `Wrote ${wrote} to .env.\n`,
    );
  }
}

// Leading --connection <name> flags, repeatable. Undefined when none are
// given, so ALLOY_CONNECTION applies.
function selected(args, extra = []) {
  const chosen = [];
  const flags = new Set();
  while (args[0]?.startsWith('-') && args[0] !== '--') {
    const flag = args.shift();
    if (flag === '--connection' && args.length && !args[0].startsWith('-')) chosen.push(args.shift());
    else if (extra.includes(flag)) flags.add(flag);
    else fail(`unknown option ${flag}\n\n${usage}`, 2);
  }
  return { connection: chosen.length ? chosen : undefined, flags };
}

// --session: use this machine's agent session even in a project whose .env
// names an app key.
const useSession = (flags) => {
  if (flags.has('--session') && !named) process.env.ALLOY_SESSION_FILE = sessionPath();
};
// --session <name>: take the name out of the arguments and use that session.
let named = false;
function namedSession(args) {
  const end = args.includes('--') ? args.indexOf('--') : args.length;
  const i = args.indexOf('--session');
  if (i < 0 || i >= end || !sessionName.test(args[i + 1] ?? '')) return;
  const file = sessionPath(process.env, args.splice(i + 1, 1)[0]);
  if (!existsSync(file)) fail('No open session by that name on this computer. Run npx vibealloy session start again.');
  process.env.ALLOY_SESSION_FILE = file;
  named = true;
}

async function run(args) {
  const separator = args.indexOf('--');
  const optionsEnd = separator < 0 ? 0 : separator;
  const use = args.slice(0,optionsEnd).indexOf('--use');
  let services;
  if (use>=0) {
    if (use+1>=separator) fail('Specify services after --use.',2);
    services = args.splice(use,2)[1].split(',');
    if (args[0]!=='--' && !(args[0]==='--session' && args[1]==='--')) fail(usage,2);
  }
  const only = args[0] === '--only-connection' ? args.splice(0,2)[1] : undefined;
  if (only !== undefined && (!only.includes(':') || args[0] !== '--')) fail(usage,2);
  const { connection, flags } = selected(args, ['--override', '--session']);
  useSession(flags);
  const override = !!services || !!only || flags.has('--override');
  if (args[0] === '--') args.shift();
  if (!args.length) fail(`missing command\n\n${usage}`, 2);
  const secrets = services ? await fetchSelected(services) : only ? (await resolveConnection(only)).values : await fetchEnv({ connection });
  // Selective execution inherits basic process settings, never a second set
  // of provider credentials or the agent's own authentication settings.
  const env = services ? Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    /^(PATH|HOME|USER|LOGNAME|SHELL|PWD|TMPDIR|TEMP|TMP|LANG|LC_.*|TERM|TZ|SystemRoot|ComSpec|PATHEXT|USERPROFILE)$/i.test(key))) : { ...process.env };
  if (only?.startsWith('aws:') || services?.some(s=>s==='aws'||s.startsWith('aws:'))) {
    for (const key of Object.keys(env)) if (key.startsWith('AWS_')) delete env[key];
    env.AWS_EC2_METADATA_DISABLED='true';
    env.AWS_DEFAULT_REGION='us-east-1';
  }
  // The app gets its secrets, not the means to fetch them again.
  for (const name of [...keySettings, 'ALLOY_TOKEN', 'ALLOY_APP_TOKEN', 'ALLOY_CONNECTION']) delete env[name];
  for (const [name, value] of Object.entries(secrets)) {
    if (override || env[name] === undefined) env[name] = value;
  }
  const [command, ...rest] = args;
  const child = spawn(command, rest, { stdio: 'inherit', env, shell: process.platform === 'win32' });
  // A terminal already sends Ctrl-C and Ctrl-\ to the whole process group, so
  // only forward those when there is no terminal. Always forward the signals a
  // supervisor or container runtime sends to this process alone.
  const forward = ['SIGTERM', 'SIGHUP', ...(process.stdin.isTTY ? [] : ['SIGINT', 'SIGQUIT'])];
  for (const signal of ['SIGINT', 'SIGQUIT', 'SIGTERM', 'SIGHUP']) {
    if (process.platform === 'win32' && signal !== 'SIGINT') continue;
    process.on(signal, () => {
      if (forward.includes(signal)) child.kill(signal);
    });
  }
  child.on('error', (error) => fail(`could not start ${command} (${error.code ?? error.message})`, 127));
  child.on('exit', (code, signal) => process.exit(signal ? 128 + (constants.signals[signal] ?? 0) : code));
}

async function check(args) {
  const { connection, flags } = selected(args, ['--session']);
  useSession(flags);
  if (args.length) fail(usage, 2);
  const app = await identity({ connection });
  const where = app.key.cidrs.length ? app.key.cidrs.join(', ') : 'any address';
  process.stdout.write(
    `Key "${app.key.name}" works for app "${app.name}". Allowed from ${where}, until ${app.key.expires.slice(0, 10)}.\n`,
  );
  process.stdout.write(
    app.names.length
      ? `Granted: ${app.names.join(', ')}\n`
      : `No secrets are granted to this app yet. Grant them at ${app.vault}/apps\n`,
  );
  const states = { active: 'active', pending: 'not verified yet', degraded: 'retrying', reauthorize: 'reconnect needed' };
  for (const c of await connections()) {
    const label = c.service + ':' + c.name + (c.default ? ' (default)' : '');
    const until = c.expires ? `, until ${c.expires.slice(0, 10)}` : '';
    const {state, expiringSoon} = health(c);
    process.stdout.write(`  ${label}: ${states[state] ?? state}${until}\n`);
    if (expiringSoon || state==='reauthorize')
      console.log('  '+(expiringSoon?'Expiring soon. ':'')+'Re-authorize at '+app.vault+reviewPath(c.service,c.name));
  }
}

async function rotate() {
  const result = await rotateKey();
  process.stdout.write(`Replaced key "${result.key.name}" for app "${result.app}". It lasts until ${result.key.expires.slice(0, 10)}.\n`);
}

// Install a private, versioned copy so AWS never executes code from a project
// checkout or the current working directory. No secret values in the profile.
async function awsCommand(args) {
  const action = args.shift();
  if (action === 'credentials') {
    if (args.length !== 1 || process.stdout.isTTY) fail('Only use this helper through an AWS profile.',2);
    const pin = JSON.parse(readFileSync(args[0],'utf8'));
    // A profile bound to an agent session renews through the session key, and
    // stops when the session ends and its file is removed.
    const c = await awsCredentials(pin, pin.sessionFile
      ? {url:pin.url,env:{ALLOY_SESSION_FILE:pin.sessionFile},cwd:dirname(args[0])}
      : {keyFile:pin.keyFile,url:pin.url,env:{},cwd:dirname(args[0])})();
    process.stdout.write(JSON.stringify({ Version:1, AccessKeyId:c.accessKeyId, SecretAccessKey:c.secretAccessKey,
      SessionToken:c.sessionToken, Expiration:c.expiration.toISOString() }));
    return;
  }
  if (action !== 'configure') fail(usage,2);
  const name = args.shift();
  const sessionBound = flag(args,'--session');
  if (sessionBound && !named) process.env.ALLOY_SESSION_FILE = sessionPath();
  const {profile} = options(args,['--profile']);
  if (!profile || !/^[a-zA-Z0-9_-]{1,64}$/.test(profile) || profile==='default') fail('Use a new named AWS profile.',2);
  const pin = await binding('aws:'+name);
  if (sessionBound ? !pin.sessionFile : !pin.keyFile || (pin.url !== 'https://api.vibealloy.app' && process.env.ALLOY_URL !== pin.url))
    fail(sessionBound ? 'Start an agent session first.' : 'Use an enrolled file key and export ALLOY_URL explicitly for a custom Vault.',2);
  if (!sessionBound) delete pin.sessionFile;
  const home = homedir();
  const config = process.env.AWS_CONFIG_FILE || join(home,'.aws','config');
  const credentials = process.env.AWS_SHARED_CREDENTIALS_FILE || join(home,'.aws','credentials');
  for (const path of [config,credentials]) {
    if (existsSync(path) && new RegExp('^\\s*\\[\\s*(?:profile\\s+)?'+profile+'\\s*\\]', 'mi').test(readFileSync(path,'utf8')))
      fail('That AWS profile already exists. Choose another name.',2);
  }
  const root = join(home,'.config','vibealloy','profiles');
  mkdirSync(root,{recursive:true,mode:0o700});
  const dir = mkdtempSync(join(root,profile+'-'));
  const command = [process.execPath,join(dir,'cli.mjs'),'aws','credentials',join(dir,'binding.json')];
  if (command.some(arg => /["\r\n%$]/.test(arg))) fail('Unsupported helper path.',2);
  for (const file of ['index.mjs','cli.mjs','discovery.mjs','usage.mjs'])
    writeFileSync(join(dir,file),readFileSync(new URL(file,import.meta.url)),{mode:0o600,flag:'wx'});
  writeFileSync(command.at(-1),JSON.stringify(pin),{mode:0o600,flag:'wx'});
  mkdirSync(dirname(config),{recursive:true,mode:0o700});
  const line = command.map(arg=>'"'+arg+'"').join(' ');
  appendFileSync(config,'\n[profile '+profile+']\ncredential_process = '+line+'\nregion = us-east-1\n',{mode:0o600});
  console.log('Configured AWS profile '+profile+'. Use aws --profile '+profile+' …');
}

function flag(args,name) {
  const i = args.indexOf(name);
  if (i < 0) return false;
  args.splice(i,1);
  return true;
}

async function overview(command,args) {
  const json = flag(args,'--json');
  const fields = flag(args,'--fields');
  const scopes = flag(args,'--scopes');
  const selector = command==='describe' ? args.shift() : undefined;
  if (args.length || (command==='describe' && !selector)) fail(usage,2);
  const info = await status({selector,fields,scopes});
  if (json) return console.log(JSON.stringify(info));
  console.log(info.kind+' · '+info.name+' · '+info.vault+' · active until '+info.expires);
  for (const item of info.connections) {
    console.log([item.selector,item.default?'default':null,item.access,item.state,item.strategy].filter(Boolean).join(' · '));
    if (item.provides) console.log('  '+item.provides);
    if (item.guidance) console.log('  '+item.guidance);
    if (item.accessSummary) console.log('  '+item.accessSummary);
    const p = item.permission;
    if (p) {
      if (item.pendingRequest) console.log('  Separate scope request pending');
      if (p.verifiedAt) console.log('  Evidence recorded '+p.verifiedAt);
      for (const [label,values] of [['Scopes',p.scopes],['Requested',p.requested],['Beyond request',p.extra],
        ['Missing',p.missing],['Added',p.change?.added],['Removed',p.change?.removed]]) {
        if (values?.length) console.log('  '+label+' '+values.join(', '));
      }
      if (p.change) console.log('  Last change '+p.change.at);
    }
    if (item.checked && item.checked!==p?.verifiedAt) console.log('  Last recorded '+item.checked);
    if (item.expires) console.log('  Authorization expires '+item.expires);
    if (item.fields) console.log('  '+item.fields.join(', '));
    if (item.cli && !item.native) console.log('  CLI · '+item.cli+(item.activation?' · vibealloy activate':item.cliUnavailable?' · '+item.cliUnavailable:''));
    if (item.native) console.log('  '+item.native.cli+' · '+(item.native.reason ?? item.native.variables.join(', ')));
    if (item.review) console.log('  '+(item.expiringSoon?'Expiring soon. ':'')+
      (item.state==='pending'?'Review ':'Re-authorize at ')+item.review);
    if (item.run) console.log('  '+item.run);
  }
  if (info.namedSecrets && !fields) console.log(info.namedSecrets+' named secrets. Include --fields to list names.');
  console.log('Manage access at '+info.manage);
}

function shellInit() {
  const quote = text => "'" + text.replaceAll("'", "'\\''") + "'";
  const script = readFileSync(new URL('./shell.bash',import.meta.url),'utf8');
  // Pin the same executable even when shell-init was launched via npx.
  console.log('_va_cli() { command '+quote(process.execPath)+' '+quote(process.argv[1])+' "$@"; }');
  process.stdout.write(script);
}

async function shellActivate(args) {
  if (!fstatSync(3).isFIFO()) fail('Activation requires the Bash function.',2);
  const app = flag(args,'--app');
  if (app && args.includes('--session')) fail(usage,2);
  if (!app) {
    namedSession(args);
    flag(args,'--session');
    if (!named) process.env.ALLOY_SESSION_FILE = sessionPath();
  }
  if (args.some(arg=>arg.startsWith('-'))) fail(usage,2);
  const connections = await activate(...args, {appOnly:app});
  const records = [];
  for (const {selector,variables} of connections) {
    for (const key of variables) records.push(selector,key,process.env[key]);
    if (selector.startsWith('github:')) records.push(selector,'GH_TOKEN','');
  }
  writeFileSync(3,records.join('\0')+'\0DONE\0');
}

const [command, ...args] = process.argv.slice(2);
try {
  if (['status','describe','connections','request','mcp','run','check','aws'].includes(command)) namedSession(args);
  if (['status','describe','connections','request','mcp'].includes(command) && flag(args,'--session'))
    process.env.ALLOY_SESSION_FILE = sessionPath();
  if (command==='shell-init' && !args.length) shellInit();
  else if (command==='_activate') await shellActivate(args);
  else if (command==='activate' || command==='deactivate' || (command==='status' && args.includes('--active')))
    fail('In Bash, first run eval "$(vibealloy shell-init)"',2);
  else if (command === 'status' || command === 'describe') await overview(command,args);
  else if (command==='mcp' && !args.length) await (await import('./mcp.mjs')).serve();
  else if (command === 'run') await run(args);
  else if (command === 'aws') await awsCommand(args);
  else if (command === 'connections') {
    if (args[0]==='list') args.shift();
    const json = flag(args,'--json');
    if (args.length) fail(usage,2);
    const list = await connections({connection:[]});
    if (json) console.log(JSON.stringify(list));
    else for (const c of list) console.log(c.service+':'+c.name+(c.access?'  '+c.access:'')+'  '+c.state+(c.default?'  default':''));
  }
  else if (command === 'request') {
    const provider = args.shift();
    let result;
    if (provider === 'status' && args.length === 1) {
      result = await grantStatus(args[0]);
    } else {
      if (!['aws','opencode','github','gcp'].includes(provider)) fail(usage, 2);
      const flags = options(args, provider === 'aws' ? ['--name','--scopes','--bucket','--reason','--access']
        : provider === 'gcp' ? ['--name','--project','--resource','--access','--reason']
        : provider === 'github' ? ['--name','--owner','--repos','--scopes','--expires','--reason'] : ['--scopes','--reason']);
      if (flags.scopes && flags.access) fail(usage,2);
      if (provider === 'github') {
        const { repos, scopes, expires, ...rest } = flags;
        if (!flags.owner || !repos || !scopes || (expires !== undefined && !/^\d{1,2}$/.test(expires))) fail(usage, 2);
        result = await requestGrant({provider,...rest,repositories:repos.split(','),scopes:scopes.split(','),
          ...(expires !== undefined && {expires:Number(expires)})});
      }
      else if (flags.scopes) result = await requestGrant({provider,...flags,scopes:flags.scopes.split(',')});
      else {
        let spec;
        try { spec = accessSpec({provider,...flags}); } catch { fail(usage,2); }
        result = await requestGrant(spec);
      }
    }
    console.log(JSON.stringify(result));
  }
  else if (command === 'check') await check(args);
  else if (command === 'enroll' && args.includes('--from-env')) {
    if (args.length !== 2 || args[1] !== '--from-env') fail(usage, 2);
    const receipt = await enrollSecret(args[0], {
      onApproval({ url, code, names }) {
        process.stderr.write(`Review ${names.join(', ')} within five minutes at ${url}\nMatch code: ${code}\n`);
      },
    });
    process.stdout.write(JSON.stringify(receipt) + '\n');
  }
  else if (command === 'enroll') await enrollCommand(args);
  else if (command === 'rotate') await rotate();
  else if (command === 'agent' && args[0] === 'login') {
    const agent = args[1];
    const flags = options(args.slice(2), ['--name']);
    const result = await agentLogin({ agent, name: flags.name, onCode: approval(agent) });
    process.stdout.write(`${result.app} is authorized on this computer as "${result.key.name}" until ${result.key.expires.slice(0, 10)}.\n` +
      `Sessions now start without a browser: npx vibealloy session start --agent "${result.app}"\n`);
  }
  else if (command === 'session' && args[0] === 'start') await sessionStart(args.slice(1));
  else if (command === 'session' && args[0] === 'end' && args.length <= 2) {
    if (args[1] !== undefined && !sessionName.test(args[1])) fail(usage, 2);
    const result = await endSession({ name: args[1] });
    process.stdout.write(result.status === 'ended' ? 'Session ended.\n' : 'No session to end.\n');
  }
  else if (command === '--version' || command === '-v') process.stdout.write(version + '\n');
  else if (!command || command === 'help' || command === '--help' || command === '-h') process.stdout.write(usage + '\n');
  else fail(`unknown command ${command}\n\n${usage}`, 2);
} catch (error) {
  fail(error.name === 'AlloyError' ? error.message : `unexpected error: ${error.message}`);
}
