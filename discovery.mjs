// The CLI and the hosted MCP server project the same limited set of metadata.
// Never spread server rows here. In particular, omit provider error details.
const secret = service => /^[A-Z][A-Z0-9_]{0,63}$/.test(service);
// Same three-day warning window for the gallery, CLI and hosted MCP.
export function health(row) {
  const remaining = row.expires ? new Date(row.expires).getTime() - Date.now() : Infinity;
  const state = remaining <= 0 ? 'reauthorize' : row.state ?? 'active';
  return { state, expiringSoon: state !== 'reauthorize' && remaining <= 3 * 86400000 };
}

export function reviewPath(service, name) {
  if (typeof service !== 'string' || typeof name !== 'string') return '';
  if (secret(service)) return '/secrets';
  if (!/^[a-z][a-z0-9-]{0,39}$/.test(service) || !/^[a-z0-9][a-z0-9-]{0,39}$/.test(name)) return '';
  return service === 'aws' ? '/aws/' + name : '/connections/' + service + '/' + name;
}

export function selectConnection(rows, selector) {
  const matches = rows.filter(row => selector === row.service ? row.default :
    selector === row.service + ':' + row.name);
  if (matches.length !== 1) throw Error('Select one granted service or service:name. Check status for available connections.');
  return matches[0];
}

// Only these provider fields can become shell variables. No named secrets,
// server-supplied aliases or executable text cross the activation boundary.
const clients = new Map([
  ['gcp',['gcloud','CLOUDSDK_AUTH_ACCESS_TOKEN CLOUDSDK_CORE_PROJECT']],
  ['aws', ['aws', 'AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN']],
  ['github', ['gh', 'GITHUB_TOKEN']],
  ['huggingface', ['hf', 'HF_TOKEN']],
  ['stripe', ['stripe', 'STRIPE_SECRET_KEY']],
  ['openai', ['openai', 'OPENAI_API_KEY']],
  ['anthropic', ['claude', 'ANTHROPIC_API_KEY']],
  ['gemini', ['gemini', 'GEMINI_API_KEY']],
  ['mistral', ['vibe', 'MISTRAL_API_KEY']],
  ['opencode', ['opencode', 'OPENCODE_API_KEY']],
  ['openrouter', ['aider', 'OPENROUTER_API_KEY']],
  ['groq', ['aider', 'GROQ_API_KEY']],
  ['deepseek', ['aider', 'DEEPSEEK_API_KEY']],
  ['resend', ['resend', 'RESEND_API_KEY']],
  ['twilio', ['twilio', 'TWILIO_ACCOUNT_SID TWILIO_AUTH_TOKEN']],
  ['supabase', ['supabase', 'SUPABASE_URL SUPABASE_SECRET_KEY']],
  ['cloudflare', ['wrangler', 'CLOUDFLARE_ACCOUNT_ID CLOUDFLARE_API_TOKEN']],
]);

export function nativeClient(service) {
  const entry = clients.get(service);
  if (!entry) return;
  const [cli, fields] = entry;
  if (service === 'supabase') return {cli, variables:[], reason:'Supabase CLI requires a management access token.'};
  const variables = fields.split(' ');
  if (service === 'stripe') variables.push('STRIPE_API_KEY');
  return {cli, variables};
}

// Share only local Google Cloud guidance across web, CLI and MCP.
export const cloudNotice = {
  consent:'Consent approved. Check connection status for verified Google Cloud access.',
  iam:'Google IAM access is not visible yet. Vault will retry automatically.',
  outage:'Google Cloud verification is temporarily unavailable. Vault will retry automatically.',
  owner:'Review Google Cloud permissions and re-authorize this connection.',
  mismatch:'Bucket access changed. Remove write access from the reader identity and re-authorize.',
};
function cloudStatus(row) {
  if (row.service!=='gcp') return;
  if (row.state==='reauthorize') return row.detail===cloudNotice.mismatch ? cloudNotice.mismatch : cloudNotice.owner;
  if (row.state==='degraded') return row.detail===cloudNotice.iam ? cloudNotice.iam : cloudNotice.outage;
}
const verifying = row => row.service==='gcp' && row.state==='degraded' && !row.lastSuccess;

export function activationPlan(rows, selectors, {kind, session} = {}) {
  if (!selectors.length) throw Error('Select one or more connections.');
  const seen = new Set();
  const connections = selectors.map(selector => {
    const row = selectConnection(rows, selector);
    const {service, name} = row;
    const client = nativeClient(service);
    if (!client || !reviewPath(service, name)) throw Error('Select a supported provider connection.');
    if (client.reason) throw Error(client.reason);
    if (verifying(row)) throw Error(cloudStatus(row));
    if (seen.has(service)) throw Error('Choose one connection per service.');
    seen.add(service);
    if (!['active','degraded'].includes(health(row).state)) throw Error('Review the connection in Vault before activation.');
    const fields = clients.get(service)[1].split(' ');
    if (fields.length !== row.names.length || !fields.every(key => row.names.includes(key)))
      throw Error('Unexpected provider fields. Update the SDK.');
    return {selector:service+':'+name, ...client};
  });
  const identity = kind === 'agent' ? '--session' + (session ? ' '+session : '') : '--app';
  return {connections, command:'vibealloy activate '+identity+' '+connections.map(c=>c.selector).join(' ')};
}

export function discover(rows, {name, kind, vault, expires, session}, {connection, fields=false, scopes=false} = {}) {
  const items = connection ? [selectConnection(rows,connection)] : rows.filter(r=>fields || !secret(r.service));
  const agent = kind === 'agent';
  const manage = vault + (agent ? '/agents' : '/apps');
  return {
    name, kind, vault, expires, manage, ...(session && {session}),
    ...(!connection && {namedSecrets:rows.filter(r=>secret(r.service)).length}),
    connections:items.map(row=>{
      const selector = secret(row.service) ? row.service : row.service + ':' + row.name;
      const {state, expiringSoon} = health(row);
      const usable = ['active','degraded'].includes(state) && !verifying(row);
      const native = nativeClient(row.service);
      return {
        selector, default:row.default, state, expiringSoon, access:row.access,
        ...((state==='pending' || state==='reauthorize' || expiringSoon) && {review:vault+reviewPath(row.service,row.name)}),
        provides:row.provides, strategy:row.strategy, checked:row.checked, expires:row.expires,
        ...(row.service==='gcp' && {nextCheck:row.nextCheck,lastSuccess:row.lastSuccess,
          guidance:cloudStatus(row),
          renewal:'Vault exchanges a new token on demand. Reactivate gcp when the exported gcloud token expires.'}),
        ...(row.service==='aws' && {sessionSeconds:900,capabilitySource:'configured',
          accessSummary: row.access==='readonly' ? 'ReadOnlyAccess. Account policies can restrict individual reads.' :
            row.access==='full' ? 'PowerUserAccess. Can change and delete resources. Most IAM administration excluded.' :
            'Resource-specific permissions. Ask the owner to review the connection for exact resources.'}),
        ...permissionInfo(row, scopes || Boolean(connection)),
        ...(fields && {fields:row.names}),
        ...(native && {cli:native.cli}),
        ...(native?.reason && {cliUnavailable:native.reason}),
        ...(usable && native && !native.reason && {activation:'activate', authentication:'environment'}),
        ...(native && (fields || connection) && {native}),
        ...(usable && agent && row.service==='aws' && {longRun:'vibealloy aws configure '+row.name+' --profile <profile> --session'+(session?' '+session:'')}),
        ...(usable && {run:'vibealloy run '+(agent?'--session '+(session?session+' ':''):'')+'--use '+selector+' -- <command>'}),
      };
    }),
  };
}

const list = (value) => value.split(',').map((item) => item.trim()).filter(Boolean);

export function accessSpec({provider, access, name, project, resource, bucket, reason, owner, repositories, permissions, expires}) {
  if (provider!=='gcp' && (project!==undefined || resource!==undefined)) throw Error('Google Cloud settings only');
  const github = [owner, repositories, permissions, expires].some((v) => v!==undefined);
  if (provider==='github' && access===undefined && bucket===undefined &&
      typeof owner==='string' && typeof repositories==='string' && typeof permissions==='string')
    return {provider,...(name!==undefined && {name}),owner,repositories:list(repositories),scopes:list(permissions),
      ...(expires!==undefined && {expires}),reason};
  if (github) throw Error('GitHub requests name an owner, repositories and permissions.');
  if (provider==='gcp' && !github && bucket===undefined && project && resource &&
      ['storage-read','storage-publish','bigquery-read'].includes(access))
    return {provider,name,project,resource,scopes:[access],reason};
  if (provider==='opencode' && access===undefined && name===undefined && bucket===undefined)
    return {provider,scopes:['models:read','models:request'],reason};
  if (provider!=='aws' || !['readonly','full','s3','metrics','s3,metrics'].includes(access))
    throw Error('Choose an explicit AWS access level or request opencode.');
  return {provider,name:name ?? (['readonly','full'].includes(access) ? undefined : 'aws-'+access.replace(',','-')),scopes:access.split(','),bucket,reason};
}

// One short line for a gallery or inventory. Include lists only on inspection.
export function permissionSummary(p) {
  if (!p) return '';
  const preset = ({all:'Full access', read:'Read only', restricted:'Restricted'})[p.preset] ?? p.preset;
  const kind = ({personal_key:'Personal key',service_key:'Service key'})[p.kind] ?? p.kind;
  return [preset, kind, p.role, p.operation, p.scopes && p.scopes.length+' scopes', p.scopeCoverage,
    p.source === 'unknown' ? 'Permissions unknown' : p.source,
    p.extra?.length ? p.extra.length+' beyond request' : null,
    p.missing?.length ? p.missing.length+' missing' : null,
    p.change && 'Changed '+p.change.fields.join(', ')].filter(Boolean).join(' · ');
}

function permissionInfo(row, detailed) {
  const p = row.permission;
  if (!p) return {};
  const {source,kind,role,preset,operation,scopeCoverage,verifiedAt,change} = p;
  return {
    capabilitySource:source, accessSummary:permissionSummary(p),
    grantSource:row.grantSource, pendingRequest:row.pendingRequest,
    permission:{source,kind,role,preset,operation,scopeCoverage,verifiedAt,
      scopeCount:p.scopes?.length,extraCount:p.extra?.length,missingCount:p.missing?.length,
      ...(change && {change:{at:change.at,fields:change.fields,
        ...(detailed && {added:change.added,removed:change.removed})}}),
      ...(detailed && {scopes:p.scopes,requested:p.requested,extra:p.extra,missing:p.missing}),
    },
  };
}
