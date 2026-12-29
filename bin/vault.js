import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { constants } from 'node:os';
import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
import { parseArgs } from 'node:util';

const help = `Usage:
  securstack vault collections
  securstack vault create --name NAME [--path PATH] [--description TEXT]
  securstack vault edit --collection ID [--name NAME] [--path PATH] [--description TEXT]
  securstack vault grants --collection ID
  securstack vault grant --collection ID --subject-type TYPE --subject-id ID --permission read [--permission write ...] [--key KEY | --key-prefix PREFIX]
  securstack vault revoke --collection ID --grant-id ID
  securstack vault list
  securstack vault get KEY [--version N] [--reason TEXT]
  securstack vault set KEY                  (hidden prompt or stdin)
  securstack vault delete KEY               (soft delete)
  securstack vault history KEY
  securstack vault restore KEY --version N
  securstack vault run [--key KEY ...] [--reason TEXT] -- program [args...]

Administration:
  edit, grants, grant and revoke require SECURSTACK_VAULT_USER_TOKEN and a collection ID.
  Subject types: user, role, api_key, approle. Permissions: read, write, delete, manage.
  grant replaces permissions for the same subject and scope.

Options:
  --collection ID  Defaults to SECURSTACK_VAULT_COLLECTION or the only visible collection.
  --tenant-id ID   Defaults to SECURSTACK_TENANT_ID or the API key tenant.
  --format json    Metadata by default. get prints the secret. run inherits child I/O.
  run injects all visible keys unless --key is specified. Only run trusted programs.`;

const string = { type: 'string' };
const collectionFields = { name: string, path: string, description: string };
const administration = ['edit', 'grants', 'grant', 'revoke'];
const actions = {
  create: collectionFields, edit: collectionFields, grants: {}, revoke: { 'grant-id': string },
  grant: {
    'subject-type': string, 'subject-id': string, permission: { ...string, multiple: true },
    key: string, 'key-prefix': string
  },
  collections: {}, list: {}, get: { version: string, reason: string },
  set: {}, delete: {}, history: {}, restore: { version: string },
  run: { key: { ...string, multiple: true }, reason: string }
};

function segment(value) {
  if (!value?.trim() || value !== value.trim() || value === '.' || value === '..') {
    throw new Error('Invalid Vault identifier.');
  }
  return encodeURIComponent(value);
}

function client({ apiKey, apiUrl }, tenant, cliVersion) {
  if (!apiKey) throw new Error('Missing SECURSTACK_API_KEY. Run securstack login.');
  const url = new URL(apiUrl);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) {
    throw new Error('Vault requires HTTPS outside localhost.');
  }
  const headers = { authorization: `Bearer ${apiKey}`, 'user-agent': `securstack-cli/${cliVersion}` };
  if (tenant) headers['x-tenant-id'] = tenant;
  return async (path = '', method = 'GET', body) => {
    let response;
    try {
      response = await fetch(`${apiUrl}/v1/vault/collections${path}`, {
        method, redirect: 'error', signal: AbortSignal.timeout(30000),
        headers: body ? { ...headers, 'content-type': 'application/json' } : headers,
        body: JSON.stringify(body)
      });
    } catch {
      throw new Error('Cannot reach Vault. Check SECURSTACK_API_URL and connectivity.');
    }
    // Error bodies can echo submitted values.
    if (!response.ok) {
      const tips = {
        400: 'Check the key, version and collection policies.',
        401: 'Check your credentials and token expiration.',
        403: 'Check roles, scopes, collection grants and reveal policies.',
        404: 'Check the collection, key and version.',
        429: 'Reveal limit reached. Retry later or select fewer keys.'
      };
      throw new Error(`Vault HTTP ${response.status}. ${tips[response.status] || 'Check the API configuration.'}`);
    }
    return response.json().catch(() => { throw new Error('Invalid Vault response.'); });
  };
}

async function readSecret() {
  let value = '';
  if (process.stdin.isTTY) {
    const output = new Writable({ write(chunk, encoding, done) { done(); } });
    const prompt = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
    process.stderr.write('Secret: ');
    try {
      value = await new Promise((resolve, reject) => {
        prompt.once('close', () => reject(new Error('Input cancelled.')));
        prompt.once('SIGINT', () => prompt.close());
        prompt.question('', resolve);
      });
    } finally {
      prompt.close();
      process.stderr.write('\n');
    }
  } else {
    process.stdin.setEncoding('utf8');
    for await (const chunk of process.stdin) value += chunk;
  }
  if (!value) throw new Error('Empty secret. Provide a value through the prompt or stdin.');
  return value;
}

function rows(result) {
  if (!Array.isArray(result?.data)) throw new Error('Invalid Vault list response.');
  return result.data;
}

function collectionInfo({ id, name, path, description, itemCount, encryptionMode, policies }) {
  return { id, name, path, description, itemCount, encryptionMode, policies };
}

function grantInfo({ id, _id, collectionId, subjectType, subjectId, permissions, key, keyPrefix, pathPrefix }) {
  return { id: id ?? _id, collectionId, subjectType, subjectId, permissions, key, keyPrefix, pathPrefix };
}

function grantBody(values) {
  const { 'subject-type': subjectType, 'subject-id': subjectId, permission: permissions, key, 'key-prefix': keyPrefix } = values;
  if (!['user', 'role', 'api_key', 'approle'].includes(subjectType) || !subjectId?.trim()) {
    throw new Error('Provide --subject-type user|role|api_key|approle and --subject-id ID.');
  }
  if (!permissions?.length || permissions.some(p => !['read', 'write', 'delete', 'manage'].includes(p))) {
    throw new Error('Specify --permission read|write|delete|manage once per permission.');
  }
  if (key !== undefined && keyPrefix !== undefined) throw new Error('Choose either --key or --key-prefix.');
  for (const scope of [key, keyPrefix]) {
    if (scope !== undefined && (!scope.trim() || scope.trim() !== scope)) throw new Error('Invalid grant scope.');
  }
  return { subjectType, subjectId: subjectId.trim(), permissions, key, keyPrefix };
}

async function manageCollection(request, action, collection, values) {
  if (action === 'create' || action === 'edit') {
    const { name, path, description } = values;
    if ((action === 'create' || name !== undefined) && !name?.trim()) throw new Error('Provide --name NAME.');
    if ([name, path, description].every(field => field === undefined)) throw new Error('Provide --name, --path or --description.');
    const body = { name, path, description };
    const result = action === 'create' ? await request('', 'POST', body)
      : await request(`/${segment(collection)}`, 'PATCH', body);
    return collectionInfo(result);
  }
  const endpoint = `/${segment(collection)}/grants`;
  if (action === 'grant') return grantInfo(await request(endpoint, 'POST', grantBody(values)));
  const id = values['grant-id'];
  if (action === 'revoke' && !id?.trim()) throw new Error('Provide --grant-id ID.');
  const grants = rows(await request(endpoint)).map(grantInfo);
  if (action === 'grants') return grants;
  // A path grant can affect several collections. Only remove direct grants here.
  if (!grants.some(g => g.id === id && g.collectionId === collection && !g.pathPrefix)) {
    throw new Error('Grant not found on this collection. Manage inherited grants in the Web app.');
  }
  const { deleted } = await request(`${endpoint}/${segment(id)}`, 'DELETE');
  return { id, deleted };
}

function metadata({ id, key, version, createdAt, updatedAt }) {
  return { id, key, version, createdAt, updatedAt };
}

async function runChild(command, keys, reveal) {
  if (!keys.length) throw new Error('No secrets to inject.');
  const env = { ...process.env };
  const names = new Set();
  for (const name of Object.keys(env)) {
    if (/^SECURSTACK_(API_KEY|TOKEN|VAULT_USER_TOKEN)$/i.test(name)) delete env[name];
  }
  for (const key of keys) {
    const name = process.platform === 'win32' ? key.toUpperCase() : key;
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || names.has(name) ||
        /^(PATH|HOME|SHELL|IFS|ENV|BASH_ENV|NODE_OPTIONS|NODE_PATH|COMSPEC|PATHEXT|SECURSTACK_API_KEY|SECURSTACK_TOKEN|SECURSTACK_VAULT_USER_TOKEN|LD_.*|DYLD_.*|NPM_CONFIG_.*|PYTHONPATH|PYTHONHOME|RUBYOPT|PERL5OPT)$/i.test(key)) {
      throw new Error('Invalid, reserved or duplicate environment key. Select keys with --key.');
    }
    names.add(name);
  }
  for (const key of keys) {
    const value = await reveal(key);
    if (value.includes('\0')) throw new Error('Environment values cannot contain NUL.');
    env[key] = value;
  }
  const child = spawn(command[0], command.slice(1), { env, stdio: 'inherit', shell: false });
  const interrupt = () => child.kill('SIGINT');
  const terminate = () => child.kill('SIGTERM');
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', terminate);
  try {
    const [code, signal] = await once(child, 'exit');
    process.exitCode = code ?? 128 + constants.signals[signal];
  } catch {
    throw new Error('Could not start the Vault child process. Check the executable and permissions.');
  } finally {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', terminate);
  }
}

export async function vault([action, ...args], readConfig, cliVersion) {
  const separator = args.indexOf('--');
  const command = separator < 0 ? [] : args.splice(separator).slice(1);
  if (!action || ['help', '-h', '--help'].includes(action) || args.includes('--help')) return console.log(help);
  if (!Object.hasOwn(actions, action)) throw new Error('Unknown Vault action. See securstack vault --help.');
  const run = action === 'run';
  if (run ? !command[0] : separator >= 0) throw new Error('Use securstack vault run -- program [args...].');
  let parsed;
  try {
    parsed = parseArgs({ args, allowPositionals: true, options: {
      'tenant-id': string, ...(run ? {} : { format: string }),
      ...(['collections', 'create'].includes(action) ? {} : { collection: string }), ...actions[action]
    } });
  } catch {
    throw new Error('Invalid Vault options. See securstack vault --help.');
  }
  const { positionals, values } = parsed;
  const needsKey = ['get', 'set', 'delete', 'history', 'restore'].includes(action);
  if (positionals.length !== Number(needsKey)) throw new Error('Unexpected arguments. See securstack vault --help.');
  const [key] = positionals;
  if (needsKey) segment(key);
  const version = Number(values.version);
  if ((action === 'restore' || values.version !== undefined) && (!Number.isSafeInteger(version) || version < 1)) {
    throw new Error('Provide --version with a positive integer.');
  }
  if (values.format !== undefined && values.format !== 'json') throw new Error('Use --format json.');
  let collection = values.collection ?? process.env.SECURSTACK_VAULT_COLLECTION;
  const admin = administration.includes(action);
  const userToken = process.env.SECURSTACK_VAULT_USER_TOKEN;
  if (admin && !collection) throw new Error('Select --collection ID or set SECURSTACK_VAULT_COLLECTION.');
  if (admin && !userToken) throw new Error('Set SECURSTACK_VAULT_USER_TOKEN to an authorized user access token.');
  const useSession = userToken && (admin || action === 'create' || action === 'collections');
  const config = useSession ? readConfig(userToken) : readConfig();
  const request = client(config, values['tenant-id'] ?? process.env.SECURSTACK_TENANT_ID, cliVersion);
  if (admin || action === 'create') {
    return console.log(JSON.stringify(await manageCollection(request, action, collection, values), null, 2));
  }
  if (action === 'collections' || collection === undefined) {
    const collections = rows(await request());
    if (action === 'collections') {
      return console.log(JSON.stringify(collections.map(collectionInfo), null, 2));
    }
    if (collections.length !== 1) throw new Error('Select --collection ID from securstack vault collections.');
    collection = collections[0].id;
  }
  const items = `/${segment(collection)}/items`;
  const item = (name) => `${items}/${segment(name)}`;
  const reveal = async (name) => {
    const result = await request(`${item(name)}/reveal`, 'POST', {
      reason: values.reason ?? `securstack vault ${action}`, version: version || undefined
    });
    if (typeof result?.value !== 'string' || result.item?.key !== name) throw new Error('Unexpected Vault reveal response.');
    return result.value;
  };
  const print = (data) => console.log(JSON.stringify(data, null, 2));
  switch (action) {
    case 'list': return print(rows(await request(items)).map(metadata));
    case 'set': return print(metadata(await request(items, 'POST', { key, value: await readSecret() })));
    case 'get': {
      const value = await reveal(key);
      return values.format ? print({ key, value }) : process.stdout.write(value);
    }
    case 'delete': {
      const { deleted } = await request(item(key), 'DELETE');
      return print({ key, deleted });
    }
    case 'history': return print(rows(await request(`${item(key)}/versions`)).map(metadata));
    case 'restore': return print(metadata(await request(`${item(key)}/restore`, 'POST', { version })));
    case 'run': {
      const keys = values.key ?? rows(await request(items)).map(({ key }) => key);
      return runChild(command, keys, reveal);
    }
  }
}
