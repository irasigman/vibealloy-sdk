/** A private key as a JSON Web Key: P-256 (ES256) or Ed25519 (EdDSA). */
export type PrivateJwk = { kty: 'EC'; crv: 'P-256'; x: string; y: string; d: string } | { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string };

export interface Options {
  /**
   * The app key. Defaults to ALLOY_PRIVATE_KEY (JSON), then the file named by
   * ALLOY_KEY_FILE, then ~/.config/vibealloy/keys/<ALLOY_KEY>.json. ALLOY_KEY,
   * ALLOY_KEY_FILE and ALLOY_URL are also read from ./.env.
   */
  key?: PrivateJwk;
  /** Path to the app key file. */
  keyFile?: string;
  /** API base. Defaults to ALLOY_URL or https://api.vibealloy.app. HTTPS only, except localhost. */
  url?: string;
  /** Replace variables that are already set. Default false. */
  override?: boolean;
  /** Environment to read settings from and write secrets to. Default process.env. */
  env?: Record<string, string | undefined>;
  /** Directory holding the .env file. Default process.cwd(). */
  cwd?: string;
  /**
   * Connections to load instead of their service's default: "name" or
   * "service:name". Defaults to ALLOY_CONNECTION (comma-separated). Services
   * not named load their default connection.
   */
  connection?: string | string[];
  /** Replace a file key after two thirds of its lifetime. Default true. */
  rotate?: boolean;
  /** Custom fetch, for tests. */
  fetch?: typeof fetch;
}

export interface KeyInfo {
  name: string;
  created: string;
  expires: string;
  /** Allowed addresses in CIDR form; empty means any address. */
  cidrs: string[];
}

export declare const version: string;
export declare const keySettings: string[];

/** Loads every granted secret into the environment and returns the names it set. */
export declare function load(options?: Options): Promise<string[]>;

/** Returns every granted secret as { NAME: value } without changing the environment. */
export declare function fetchEnv(options?: Options): Promise<Record<string, string>>;

/** The app and key this machine authenticates as, and the granted names. Reads no values. */
export declare function identity(options?: Options): Promise<{ id: string; name: string; key: KeyInfo; names: string[]; /** Where to manage grants. */ vault: string }>;

export interface PermissionEvidence {
  source: 'verified' | 'inferred' | 'unknown' | 'configured';
  kind?: string; role?: string; preset?: string; operation?: string; scopeCoverage?: string;
  verifiedAt?: string | null; scopes?: string[]; scopeCount?: number;
  requested?: string[]; extra?: string[]; missing?: string[]; extraCount?: number; missingCount?: number;
  change?: {at: string; fields: string[]; added?: string[]; removed?: string[]};
}
export interface Connection {
  permission?: PermissionEvidence;
  grantSource?: 'scoped request' | 'connection';
  pendingRequest?: boolean;
  provides?: string;
  access?: 'readonly' | 'full';
  id: string;
  revision: number;
  strategy: string;
  service: string;
  /** "default" for the connection a load gets unless it names another. */
  name: string;
  label: string;
  /** Whether this is the app's default connection for its service. */
  default: boolean;
  /** pending: not verified yet. degraded: Vault is retrying. reauthorize: the owner must reconnect. */
  state: 'pending' | 'active' | 'degraded' | 'reauthorize';
  detail: string | null;
  checked: string | null;
  nextCheck?: string | null; lastSuccess?: string | null;
  /** When the authorization itself ends, if the provider says. */
  expires: string | null;
  names: string[];
}

/** The connections granted to the app and their authorization state. Reads no values. */
export declare function connections(options?: Options): Promise<Connection[]>;

/** Creates a key on this machine and resolves once it is approved in Vault. */
export declare function enroll(
  options: Options & {
    name: string;
    keyFile?: string;
    onCode?: (request: { code: string; url: string; fingerprint: string }) => void | Promise<void>;
  },
): Promise<{ app: string; key: KeyInfo; path: string; id: string }>;

/** Replaces the app key in its file now. */
export declare function rotateKey(options?: Options): Promise<{ app: string; key: KeyInfo }>;

/** A new P-256 private key. */
export declare function generateKey(): PrivateJwk;

/** The key's RFC 7638 thumbprint, its fingerprint in Vault. */
export declare function thumbprint(key: PrivateJwk): string;

/** A DPoP proof JWT (RFC 9449) for one request. Pass the access token for resource calls. */
export declare function createProof(key: PrivateJwk, method: string, url: string, token?: string, nonce?: string): string;

export declare function keyDirectory(env?: Record<string, string | undefined>): string;

export declare function validName(name: unknown): boolean;

export declare class AlloyError extends Error {
  /** HTTP status, or 0 when the API could not be reached or no key is set. */
  status: number;
  /** The API's error code, such as unknown_key or ip_not_allowed. */
  code: string;
}

/** Request owner approval, then save and grant one new credential from the process environment. */
export declare function enrollSecret(name: string, options: Pick<Options, 'env' | 'cwd' | 'key' | 'keyFile' | 'fetch'> & {
  onApproval: (request: { url: string; code: string; names: string[] }) => void | Promise<void>;
}): Promise<{ name: string; status: 'enrolled'; granted: true }>;

export type GrantSpec = { reason?: string } & (
  | { provider: 'aws'; name?: string; scopes: ['readonly'] | ['full']; bucket?: never }
  | { provider: 'aws'; name: string; scopes: ('s3' | 'metrics')[]; bucket?: string }
  | { provider: 'gcp'; project: string; resource: string; name?: string; scopes: ['storage-read' | 'storage-publish' | 'bigquery-read'] }
  | { provider: 'opencode'; scopes: ('models:read' | 'models:request')[] }
  | { provider: 'github'; name?: string; owner: string; repositories: string[]; scopes: GitHubScope[]; expires?: number });
/** One level per permission. Metadata read is implied. */
export type GitHubScope = `${'contents' | 'pull_requests' | 'issues' | 'actions'}:${'read' | 'write'}` | 'workflows:write';
export interface GrantReceipt {
  guidance?: string;
  bucket?: string;
  id: string;
  provider: GrantSpec['provider'];
  state: 'pending' | 'waiting' | 'approved' | 'denied';
  /** Unix milliseconds */
  expires: number;
  url: string;
}
export declare function requestGrant(spec: GrantSpec, options?: Options): Promise<GrantReceipt>;
export declare function grantStatus(id: string, options?: Options): Promise<GrantReceipt>;

export interface ConnectionPin { id: string; revision: number }
export interface SessionResult { values: Record<string,string>; expires: number | null }
export declare function binding(name: string, options?: Options): Promise<ConnectionPin & {keyFile?: string; url: string}>;
export declare function connectionSession(pin: ConnectionPin, options?: Options): Promise<SessionResult>;
export declare function resolveConnection(name: string, options?: Options): Promise<SessionResult>;
/** Pin service:name and get credentials before each operation. Refresh on use before expiry or after five minutes. Unknown expiry disables caching. */
export declare function connectionProvider(name: string, options?: Options): () => Promise<SessionResult>;
export declare function awsCredentials(name: string | ConnectionPin, options?: Options): () => Promise<{
  accessKeyId: string; secretAccessKey: string; sessionToken: string; expiration: Date;
}>;

/** The agent's name: the given one, or Claude Code or Gemini CLI recognized from the environment. */
export declare function agentName(agent?: string, env?: Record<string, string | undefined>): string;

/** Authorizes this computer for an agent; resolves once the owner approves the printed link. */
export declare function agentLogin(options: Options & { agent?: string; name?: string; onCode?: (info: { code: string; url: string; fingerprint: string }) => void | Promise<void> }): Promise<{ app: string; key: KeyInfo; path: string; id: string; url: string }>;

/**
 * Starts an agent session with a fresh key, using ALLOY_AGENT_KEY or this
 * computer's agent key. Without either, returns { approval } for the owner to
 * approve; call again afterwards. load, fetchEnv and connections then use the session.
 */
export declare function startSession(options: Options & { autoRenew?: boolean; agent?: string; name?: string; /** One-time code from Connect on the Agents page. */ code?: string }): Promise<
  | { approval: { url: string; code: string; fingerprint: string } }
  | { agent: string; name: string; started: string; expires: string; idle: number; connections: Connection[]; file: string; approval?: undefined }
>;

/** Ends the current agent session in Vault and removes its key. */
export declare function endSession(options?: Options): Promise<{ status: 'ended' | 'none' }>;

export interface NativeClient { cli: string; variables: string[]; reason?: string }
/** Export selected service credentials to process.env or options.env. Returns metadata only. */
export declare function activate(...args: [string, ...string[]] | [string, ...string[], Options]): Promise<(NativeClient & {selector: string})[]>;
/** Restore the environment before the first activation, including overwritten variables. */
export declare function deactivate(options?: Pick<Options,'env'>): void;
export interface Discovery {
  name: string;
  kind: 'agent' | 'app';
  vault: string;
  expires: string;
  manage: string;
  namedSecrets?: number;
  connections: Array<Pick<Connection,'permission'|'grantSource'|'pendingRequest'|'state'|'access'|'default'|'provides'|'strategy'|'checked'|'expires'|'nextCheck'|'lastSuccess'> & {
    guidance?: string; renewal?: string; cli?: string; cliUnavailable?: string; activation?: 'activate'; authentication?: 'environment';
    selector: string; native?: NativeClient; expiringSoon: boolean; sessionSeconds?: number; capabilitySource?: PermissionEvidence['source']; accessSummary?: string; fields?: string[]; run?: string; review?: string;
  }>;
}
/** Read connection metadata without retrieving secrets. */
export declare function status(options?: Options & {selector?: string; fields?: boolean; scopes?: boolean}): Promise<Discovery>;
/** Resolve only the requested connections. The result contains sensitive values. */
export declare function fetchSelected(selectors: string[], options?: Options): Promise<Record<string,string>>;
export declare function mcpTransport(options?: Options): (message: unknown, protocol: string) => Promise<unknown>;
