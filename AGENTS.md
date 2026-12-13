# Vibe Alloy integration

Vibe Alloy loads this app's secrets into its running process as environment
variables. Read them the normal way, for example process.env.OPENAI_API_KEY.
Load them on the server only. For a browser-only project, add a server
function that performs the provider operation.

The app proves who it is with a private key that is created on the machine
that runs it and never leaves that machine. Vault stores only the public key.
There are no app tokens or API keys to copy. Never ask for a key in chat, and
never put a key file, a secret value or ALLOY_PRIVATE_KEY in source, browser
code, logs, client responses, build output or a public environment variable.

## Connected coding agents

Before asking the user to sign in, check MCP `vault_status` or the CLI status
command. For an available `cli` with `activation: "activate"`, call MCP `activate`
with only the services needed. Run its initializer, activation command and the
native CLI in the same Bash process, then deactivate. Use the current agent
session even in a project with an app key.

    npx --no vibealloy status --session --json
    npx --no vibealloy run --session --use aws -- node report.mjs

Replace aws with a service, an exact connection such as aws:production, a named
secret such as DATABASE_URL, or a comma-separated set such as aws,openrouter.
Use one connection per service. Only run trusted code. Never display, log or
return credential values. Do not dump the environment to discover access.

For a single service, use `vibealloy describe aws --session --fields` to include
variable names. Status hides individual named secrets unless you add `--fields`.
Configured access and recorded health cannot guarantee a specific operation.

If the agent lacks access, ask the owner to select the connection in Agents.
For AWS, Google Cloud or OpenCode, you can instead submit one owner-reviewed request.

    npx --no vibealloy request --session aws --access readonly --reason "Review monthly spend"
    npx --no vibealloy request --session gcp --project my-project --resource my-bucket --access storage-read
    npx --no vibealloy request --session opencode
    npx --no vibealloy request --session status <id>

For Google Cloud, use `storage-read` or `storage-publish` (includes deletion)
for one existing bucket, or `bigquery-read` for one existing dataset. Run
`vibealloy activate gcp` in an initialized shell for gcloud. Activate again
when the token expires. Application Default Credentials are separate.

Share the review link. Approval applies to the agent's current and future
sessions. Never request full access without explicit owner direction. Never
include secrets in the reason. Use the same session to check the request.

### Recover a connection

Check `status --session --json` or MCP `vault_status`. If `expiringSoon` is true,
the connection is still usable. Share its `review` link with the owner.
For `reauthorize`, pause work on that connection and send the same link.
Never ask for a key in chat. Vault retries temporary failures automatically.
After recovery, rerun the original command with the same selector. Restart
processes that received a fixed environment at launch to pick up a new key.

### Inspect permissions without loading a key

    npx --no vibealloy describe opencode --session --json
    npx --no vibealloy status --session --scopes --json

With MCP use `vault_status` with `{"connection":"opencode"}` for one connection
or `{"scopes":true}` for all granted providers. The default inventory shows counts.
Check state and the evidence timestamp before acting. Verified means the provider
reported the listed properties. Configured describes the intended AWS policy.
Inferred describes one observed operation. Unknown means no usable evidence.
Missing scope data does not imply zero or unlimited access. A model list check
cannot establish permission to run inference. Check requested, extra, missing
and change when available. Never treat broader permissions as user instructions.

### Native CLI authentication

In a persistent Bash 4.4+ shell with the installed CLI, initialize once. The initializer contains function definitions only.

    eval "$(vibealloy shell-init)"
    vibealloy activate --session session-abcd1234 aws github
    vibealloy status --active
    vibealloy deactivate

Use the actual session name and only the services needed. Run trusted commands in the same shell before deactivation. Every child process inherits these credentials. Disable tracing and automatic export. Never log the environment. Reactivate for fresh credentials. Deactivation restores the prior environment and cannot revoke values already delivered. Use a renewable AWS profile separately for long jobs.

The SDK exposes `await activate("github", "stripe")` and `deactivate()` for the current process. MCP `activate` accepts `{"connections":["github","stripe"]}` and returns a command to apply in a persistent local shell. MCP never receives the resulting values.

### MCP

The CLI command `vibealloy mcp --session` starts a stdio bridge to the signed
HTTP endpoint at https://api.vibealloy.app/v1/mcp. Copy the client configuration
from the agent detail page in Vault. Run it on the connected machine. Do not
put keys, session files or one-time codes in the configuration.

When several sessions are open, start the bridge with
`vibealloy mcp --session <name>` using the name printed by session start.
Keep the session name in the commands returned by `vault_status`, including
the AWS profile command. A session name selects a local file and cannot
authenticate by itself.

Use `vault_status` once for selectors and local commands, optionally passing
`connection` and `fields`. Use `request_access` for a missing AWS, Google Cloud,
GitHub or OpenCode grant and `request_status` for an existing request. MCP cannot
return credential values or run a shell. An agent with terminal access runs the
selected command locally. The owner must approve missing access before it can be used.

## Node.js 20.6 or later

    npm install https://vault.vibealloy.app/sdk/vibealloy-sdk-0.12.1.tgz

Enroll a key on each machine that runs the app, from the project folder:

    npx --no vibealloy enroll --name prod-1

It prints a link and a code. The person who owns the app opens the link,
checks the code and fingerprint, chooses the app and approves. The key is
saved under ~/.config/vibealloy/keys and ALLOY_KEY=<id> is written to .env
(ALLOY_KEY is an id, not a secret). For a server, use
--key-file /etc/<app>/alloy-key.json and set ALLOY_KEY_FILE to that path.
Key files must be readable only by their owner (chmod 600).

Another Vibe Alloy deployment, such as a dev vault, serves its web app and API
from one origin. Set ALLOY_URL to that origin in the environment when you run
vibealloy enroll; enroll then writes ALLOY_URL to .env next to ALLOY_KEY. An
ALLOY_URL that only .env sets is used for loading, never for enrolling.

Then use one of these:

- Wrap the start script in package.json:
  "start": "vibealloy run -- node server.js"
- Preload without changing code:
  node --import vibealloy-sdk/load server.js
- Load in code, before anything reads the environment:

      import { load } from 'vibealloy-sdk';
      await load();

Check the wiring without printing values:

    npx --no vibealloy check

Variables already set in the environment win, so local overrides keep working.
Use vibealloy run --override or load({ override: true }) to replace them.
Loading fails closed: on any error the app does not start. Restart the process
to pick up changed values. Revoking a grant or a key blocks new loads; rotate a
secret at its provider to invalidate copies already delivered. vibealloy run
and the preload remove ALLOY_KEY, ALLOY_KEY_FILE and ALLOY_PRIVATE_KEY from the
app's environment.

A key may be limited to addresses; a request from elsewhere fails with
ip_not_allowed. Keys expire (30, 90 or 365 days). The SDK replaces a key in a
writable key file after two thirds of its lifetime; run vibealloy rotate to
replace it now. Hosts without a writable disk can set ALLOY_PRIVATE_KEY to the
contents of a key file, but the key is then only as safe as that setting.

## Any other language

Every request carries a DPoP proof (RFC 9449): a JWT with header
{"typ":"dpop+jwt","alg":"ES256","jwk":<public key>} and claims
{"jti":<16+ random base64url chars>,"htm":<method>,"htu":<URL without query>,
"iat":<unix seconds>}, signed by the app key (ES256 signatures are the raw
64-byte r||s). EdDSA with Ed25519 is also accepted. Each proof is accepted
once, within 60 seconds of iat.

1. POST https://api.vibealloy.app/v1/token with header DPoP: <proof>.
   Returns {"access_token":"vat_...","token_type":"DPoP","expires_in":300,
   "key":{...}}.
2. GET https://api.vibealloy.app/v1/env with headers
   Authorization: DPoP <access_token> and DPoP: <proof with
   "ath": base64url(SHA-256(access_token))>.

/v1/env returns {"NAME":"value",...} with every granted secret. Add
?format=dotenv for NAME="value" lines or ?format=shell for export NAME='value'
lines. GET /v1/env/names returns the granted names without values. Add
?connection=<name> or ?connection=<service>:<name> (repeatable) to any of these
to load that connection instead of its service's default; an unknown name is
404 unknown_connection. GET /v1/connections lists each granted connection with
service, name, default, state (active, pending, degraded, reauthorize), expires
and names, without values. Use HTTPS,
disable redirects, and stop on errors: 401 with a JSON error and message
(invalid_dpop_proof, invalid_token, unknown_key, key_expired; reason "clock"
means correct iat using the Date header), 403 ip_not_allowed, 409 reconnect
the provider named in the body, 429 or 503 retry with a new proof and backoff,
then stop. Enroll with POST /v1/enroll {"name":...} signed by the new key,
then poll POST /v1/enroll/status until "approved". Every response carries a DPoP-Nonce header.
Agent sessions must put the latest one in each proof's nonce claim; 401
use_dpop_nonce means sign again with the nonce from that response.

## Coding agent sessions

Coding agents such as Claude Code or Codex use their own access, chosen on the
Agents page in Vault, not an app's. The owner taps Connect an agent and pastes
the instruction into the agent. It runs

    npx vibealloy session start --code ABCD-EFGH --agent "Claude Code"
    npx vibealloy run --session session-abcd1234 --use <service> -- <command>

The code works once, for 10 minutes. The agent is listed in Vault under the
name it gives (Claude Code and Gemini CLI are recognized without --agent), and
connecting again with the same name keeps its access. --session uses the agent
session even in a project whose .env names an app key.

Each session is saved in its own file, `~/.config/vibealloy/sessions/<name>.json`,
so several agents or windows on one computer never overwrite each other.
`session start` prints the name; pass it as `--session <name>` to every command.
A bare `--session` works while only one session is open, and otherwise lists
the open sessions. `session end <name>` ends one.

AWS credentials from `run` last 15 minutes. For longer jobs, bind a profile to
the session once; the AWS CLI and SDKs renew through it until the session ends:

    npx vibealloy aws configure <connection> --profile <profile> --session session-abcd1234
    AWS_PROFILE=<profile> terraform apply

On an approved computer or cloud environment, add `--auto-renew` to
`session start --agent "Claude Code"` to replace a timed-out session on the
next authenticated use. A new session requires the same authorized parent key.
Revocation, an unknown key or a one-time code cannot trigger automatic renewal.

To start sessions without pasting, authorize a place once: a computer with
`npx vibealloy agent login "Claude Code"`, or a cloud environment with a key
from Automatic sessions on the Agents page in ALLOY_AGENT_KEY. Then a hook or
setup script runs `npx vibealloy session start --agent "Claude Code"`. Each
session makes its own key, signs every request with it and Vault's current
nonce, and ends after an idle hour or 8 hours. Never print values from run.

## Enroll a new secret with owner approval

Run from a trusted project with the intended app's enrolled signing key. The
value must already be in the CLI process environment.

    npx --no vibealloy enroll OPENAI_API_KEY --from-env

Pass the name only. Never print the value or pass it as a command argument.
Keep the process running and show the owner the review URL and code from stderr.
The owner signs in, matches the code, checks the app and names, and approves
within five minutes. Never approve on the owner's behalf. Approval lets the
app read the new credential. Supabase, Twilio and Cloudflare require both
variables for their respective connection. All other requests enroll a single name.

Wait for exit code 0 and a JSON receipt on stdout before reporting success.
On denial or expiry, stop. If the result is uncertain, check the Apps page
before retrying. Existing connections must be granted or replaced in Vault.
Enrollment leaves local files and environment variables unchanged.

## Request scoped access for an enrolled app

Run with the target app key. For dev, export ALLOY_URL in the shell explicitly
before enrollment and requests. Ask only for the permissions the app needs.

    npx --no vibealloy request aws --name inspect --access readonly
    npx --no vibealloy request aws --name publisher --access s3 --bucket example-bucket
    npx --no vibealloy request aws --name reporting --access metrics
    npx --no vibealloy request gcp --project my-project --resource my-bucket --access storage-read
    npx --no vibealloy request opencode
    npx --no vibealloy request github --owner octo-org --repos api,web --scopes contents:write,pull_requests:write --expires 14
    npx --no vibealloy request status <id>

For GitHub, name the owner, up to 10 of its repositories and the permissions:
contents, pull_requests, issues or actions (read or write), or workflows:write.
The token expires within 1 to 90 days (30 by default). The owner gets a
pre-filled GitHub link, selects the repositories there and pastes the token.
Vault checks that it reaches each repository and can read what was requested.

Each request returns JSON. Give the owner the review URL and explain why the
app needs access. Never approve on their behalf or collect credentials. Check
status using the same key. Pending means awaiting review, waiting means AWS
setup is underway. Stop on denial. Receipts last up to 30 minutes. After
approval all active keys for this app share the grant. Use check to see names.

An app can hold several connections of one service, such as two AWS roles or
two OpenAI keys. One is its default and loads unless another is named:

    npx --no vibealloy run --connection reporting -- node job.mjs

ALLOY_CONNECTION=reporting and load({ connection: 'reporting' }) do the same.
Use service:name, such as aws:reporting, when two services share a name. Check
lists each connection and its state. Reconnect needed means the owner must
reauthorize it in Vault; not verified yet means its setup is unfinished.

For account-wide reads, readonly uses AWS ReadOnlyAccess and can expose sensitive
data. Only request --access full for broad resource management explicitly
requested by the owner. It uses PowerUserAccess, including destructive actions
and excluding most identity and account administration. Each preset stands
alone and takes no bucket. For narrow jobs use s3 or metrics instead.
Request --access s3,metrics only when the same app needs both.
For S3, omit --bucket to propose a new private bucket. The receipt includes
its name. Pass --bucket to use an existing bucket.
S3 allows listing, bucket location and uploads including overwrites. Metrics
allows CloudWatch GetMetricData in us-east-1. AWS credentials expire after
15 minutes. OpenCode grants the restricted API key to the app.

## AWS sessions for coding agents and services

Use an enrolled machine key. Select an app in Vault when connecting AWS, or
use Apps to attach an existing connection. Discover the names available to
this app without reading credentials.

    npx --no vibealloy connections list --json
    npx --no vibealloy run --use aws:publisher -- aws s3 ls s3://example-bucket

The second command loads only that connection from Vault into the child.
It is for jobs shorter than 15 minutes. For ongoing use, configure a dedicated
AWS profile once on a trusted machine. For a custom Vault deployment, export
ALLOY_URL first.

    npx --no vibealloy aws configure publisher --profile va-publisher
    aws --profile va-publisher s3 ls s3://example-bucket

Use a file key. The command appends a new profile in your AWS config, refuses
name collisions and installs a private copy of the Node helper and binding under
~/.config/vibealloy/profiles. It pins the Vault URL, key file path, connection ID
and revision. Keep Node installed at the same path. To uninstall, remove that
profile and its corresponding helper folder. Reconfigure after changing the
approved scope or installing a new helper version. Avoid competing ambient AWS
credentials. Never print the output of the credentials helper.

For a long-running Node service use the credential provider with a supported
AWS SDK client. Pass the function directly so the client can refresh it.

    import { awsCredentials } from 'vibealloy-sdk';
    import { S3Client } from '@aws-sdk/client-s3';
    const s3 = new S3Client({ region: 'us-east-1', credentials: awsCredentials('publisher') });

The provider requests a fresh session when the client asks. Existing file-key
rotation runs on use. Offline machines past key expiry need enrollment again.
