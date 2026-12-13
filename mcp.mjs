import { createInterface } from 'node:readline';
import { readFileSync } from 'node:fs';
import { mcpTransport } from './index.mjs';

// Same catalog the hosted endpoint advertises. Listing it does not contact Vault
// and cannot return a secret. Tool calls still go through the signed bridge.
const protocolVersions = ['2025-11-25','2025-06-18','2025-03-26'];
const version = JSON.parse(readFileSync(new URL('./package.json', import.meta.url))).version;
const schema = (properties,required=[])=>({type:'object',properties,required,additionalProperties:false});
const tools = [
  { name:'vault_status',description:'Discover existing authentication before asking for login. Lists granted connections, health, native CLI names and activation availability. Call activate for local CLI access. Select a connection for variable names and permission evidence. No secret values.',
    inputSchema:schema({
      connection:{type:'string',description:'Service, service:name or exact named secret'},
      scopes:{type:'boolean',description:'Include permission lists and changes for every visible connection. A single connection includes them automatically.'},
      fields:{type:'boolean',description:'Include environment variable names and named secrets'},
    }), annotations:{readOnlyHint:true} },
  { name:'request_access',description:'Request missing Google Cloud, AWS, OpenCode or GitHub access after checking vault_status. Give the returned review link to the owner. Only request Google Storage publisher, full AWS access or GitHub write access if explicitly directed. Never include secrets.',
    inputSchema:schema({
      provider:{type:'string',enum:['aws','opencode','github','gcp']},
      project:{type:'string',description:'Google Cloud project ID for gcp'},
      resource:{type:'string',description:'Existing bucket or dataset name for gcp'},
      owner:{type:'string',description:'GitHub only: the user or organization that owns the repositories'},
      repositories:{type:'string',description:'GitHub only: up to 10 comma-separated repository names under owner'},
      permissions:{type:'string',description:'GitHub only: comma-separated, e.g. contents:read,pull_requests:write. From contents, pull_requests, issues, actions (read or write) and workflows:write'},
      expires:{type:'number',description:'GitHub only: token lifetime in days, 1 to 90 (default 30)'},
      access:{type:'string',enum:['readonly','full','s3','metrics','s3,metrics','storage-read','storage-publish','bigquery-read'],description:'For gcp choose storage-read, storage-publish (includes deletion) or bigquery-read. AWS requires an AWS preset.'},
      name:{type:'string',description:'Google Cloud or AWS connection name, if known, or a GitHub connection name'},
      bucket:{type:'string',description:'Optional S3 bucket for publishing'},
      reason:{type:'string',maxLength:240},
    },['provider']), annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false} },
  { name:'request_status',description:'Check owner approval of an existing access request from this session or app. After approval, refresh vault_status.',
    inputSchema:schema({id:{type:'string',pattern:'^[a-f0-9]{32}$'}},['id']),annotations:{readOnlyHint:true} },
  { name:'activate',description:'Authenticate native CLI tools such as aws, gcloud, gh or hf with existing connections. Use before provider login or when credentials are missing. Run the returned init, command and native CLI together in one local Bash 4.4+ invocation, then vibealloy deactivate. Returns instructions only, never credentials.',
    inputSchema:schema({connections:{type:'array',minItems:1,maxItems:15,items:{type:'string',maxLength:81},
      description:'Granted services or service:name selectors. One per service.'}},['connections']),
    annotations:{readOnlyHint:true} },
];
const instructions = 'Before asking for credentials or starting a provider login, check vault_status. For a granted native CLI, call activate with only the required connections. Use the Vibe Alloy CLI (vibealloy shell-init and vibealloy activate) as returned. Run initialization, activation and the trusted CLI in one Bash invocation, then vibealloy deactivate. Never print credentials or dump the environment. Missing access requires owner approval.';

// undefined means the signed bridge must handle the message. null means no reply.
function catalog(message) {
  const {method,id,params} = message ?? {};
  if (typeof method === 'string' && method.startsWith('notifications/')) return null;
  if (method === 'ping') return {jsonrpc:'2.0',id,result:{}};
  if (method === 'initialize') {
    if (typeof params?.protocolVersion !== 'string')
      return {jsonrpc:'2.0',id:id??null,error:{code:-32602,message:'Missing protocol version'}};
    const protocolVersion = protocolVersions.includes(params.protocolVersion) ? params.protocolVersion : protocolVersions[0];
    return {jsonrpc:'2.0',id,result:{protocolVersion,capabilities:{tools:{}},
      serverInfo:{name:'vibealloy',version},instructions}};
  }
  if (method === 'tools/list') return {jsonrpc:'2.0',id,result:{tools}};
}

// One line per JSON-RPC message. Keep stdout protocol-only. Never accept a
// destination URL or a credential from tool arguments.
export async function serve() {
  const send = mcpTransport();
  const input = createInterface({input:process.stdin,crlfDelay:Infinity});
  let protocol = '2025-11-25';
  for await (const line of input) {
    if (!line.trim()) continue;
    let message, response;
    try {
      message = JSON.parse(line);
      const listed = catalog(message);
      response = listed === undefined ? await send(message,protocol) : listed;
      if (message?.method==='initialize' && response?.result?.protocolVersion)
        protocol = response.result.protocolVersion;
    } catch (error) {
      if (message?.method && !Object.hasOwn(message,'id')) continue;
      const parse = error instanceof SyntaxError;
      response = {jsonrpc:'2.0',id:message?.id ?? null,error:{
        code:parse?-32700:-32001,message:parse?'Parse error':
          error.code==='upgrade_required'?error.message:
          error.status===429?'Vault rate limit reached. Try again shortly.':
          'Vault unavailable. Check the selected identity with vibealloy status and reconnect if necessary.',
      }};
    }
    if (response) process.stdout.write(JSON.stringify(response)+'\n');
  }
}
