#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import {
  deleteAvisoKeyApi,
  formatRemaining,
  formatUtcTimestamp,
  getAvisoValueApi,
  getCloudflareApiConfig,
  listAvisoKeysApi,
  resolveKvNamespaceId,
} from './avisos-digest.mjs';
import { decryptTipPacket } from './decrypt-aviso.mjs';

/**
 * Radar Brechas — Asistente local para listar, descargar, descifrar y limpiar avisos de AVISOS_KV.
 *
 * Usa la API REST de Cloudflare si están definidas CLOUDFLARE_ACCOUNT_ID y CLOUDFLARE_API_TOKEN
 * (o CLOUDFLARE_KV_API_TOKEN), o recurre automáticamente a Wrangler local (`wrangler kv key ...`).
 *
 * Uso:
 *   node scripts/pull-avisos.mjs --list
 *   node scripts/pull-avisos.mjs [--key private-key.pem] [--id aviso:...] [--delete] [--yes]
 *   node scripts/pull-avisos.mjs --delete-key <aviso:...> [--yes]
 */

const WRANGLER_CONFIG = path.resolve(process.cwd(), 'worker', 'wrangler.toml');
const SAFE_KEY_RE = /^aviso:[A-Za-z0-9_-]{8,128}$/;

function parseArgs(argv) {
  const opts = {
    listOnly: false,
    ids: [],
    deleteKeys: [],
    deleteAfterDecrypt: false,
    yes: false,
    allowLegacyV1: false,
    jsonStdout: false,
    via: 'auto', // 'auto' | 'api' | 'wrangler'
    outDir: null,
    keyPath: path.resolve(process.cwd(), process.env.AVISOS_PRIVATE_KEY || 'private-key.pem'),
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--list' || arg === '-l') {
      opts.listOnly = true;
    } else if ((arg === '--id' || arg === '--key-name') && argv[i + 1]) {
      for (const part of argv[++i].split(',')) {
        const clean = part.trim();
        if (clean) opts.ids.push(clean);
      }
    } else if (arg === '--delete-key' && argv[i + 1]) {
      for (const part of argv[++i].split(',')) {
        const clean = part.trim();
        if (clean) opts.deleteKeys.push(clean);
      }
    } else if (arg === '--delete') {
      opts.deleteAfterDecrypt = true;
    } else if (arg === '--yes' || arg === '-y') {
      opts.yes = true;
    } else if (arg === '--key' && argv[i + 1]) {
      opts.keyPath = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === '--out' && argv[i + 1]) {
      opts.outDir = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === '--via' && argv[i + 1]) {
      const mode = argv[++i].trim().toLowerCase();
      if (mode === 'auto' || mode === 'api' || mode === 'wrangler') opts.via = mode;
    } else if (arg === '--allow-v1') {
      opts.allowLegacyV1 = true;
    } else if (arg === '--json') {
      opts.jsonStdout = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(`Radar Brechas — Asistente local del buzón cifrado (AVISOS_KV)

Uso:
  npm run pull-avisos -- --list
  npm run pull-avisos -- [--key private-key.pem] [--id aviso:...] [--delete] [--yes]
  npm run pull-avisos -- --delete-key aviso:... [--yes]

Opciones:
  --list                Lista las claves pendientes en AVISOS_KV (no requiere clave privada)
  --id <clave>          Descarga y descifra una o más claves específicas (repetible o separadas por coma)
  --key <archivo>       Ruta a private-key.pem (defecto: $AVISOS_PRIVATE_KEY o ./private-key.pem)
  --delete              Borra de AVISOS_KV cada aviso descifrado correctamente (pide confirmación salvo --yes)
  --delete-key <clave>  Borra explícitamente una o más claves ya procesadas sin descifrarlas de nuevo
  --yes, -y             Omite la confirmación interactiva antes de borrar claves en AVISOS_KV
  --out <carpeta>       Guarda cada aviso descifrado como JSON en la carpeta indicada (recomendado: fuera del repo)
  --via <modo>          Transporte: auto (defecto), api (Cloudflare REST) o wrangler (CLI local)
  --allow-v1            Permite descifrar paquetes legados v1
  --json                Imprime la salida en formato JSON por stdout
`);
      process.exit(0);
    } else {
      throw new Error(`Argumento no reconocido: "${arg}". Usá --help para ver las opciones.`);
    }
  }
  return opts;
}

function getWranglerBin() {
  const localScript = path.resolve(process.cwd(), 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  if (fs.existsSync(localScript)) {
    return { cmd: process.execPath, prefixArgs: [localScript] };
  }
  throw new Error(
    'No se encontró Wrangler instalado en node_modules (ejecutá "npm install" o configurá CLOUDFLARE_ACCOUNT_ID y CLOUDFLARE_API_TOKEN).',
  );
}

function runWrangler(args) {
  const { cmd, prefixArgs } = getWranglerBin();
  return execFileSync(cmd, [...prefixArgs, ...args], {
    encoding: 'utf8',
    env: { ...process.env, WRANGLER_HIDE_BANNER: 'true' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function createKvClient(viaMode) {
  const namespaceId = resolveKvNamespaceId(WRANGLER_CONFIG);
  const { accountId, apiToken, apiBase } = getCloudflareApiConfig();
  const hasApiCreds = Boolean(accountId && apiToken);

  const chosen =
    viaMode === 'api'
      ? 'api'
      : viaMode === 'wrangler'
        ? 'wrangler'
        : hasApiCreds
          ? 'api'
          : 'wrangler';

  if (chosen === 'api') {
    if (!hasApiCreds) {
      throw new Error(
        'Modo --via api seleccionado pero faltan CLOUDFLARE_ACCOUNT_ID y/o CLOUDFLARE_API_TOKEN (o CLOUDFLARE_KV_API_TOKEN).',
      );
    }
    return {
      mode: 'api',
      namespaceId,
      list: () => listAvisoKeysApi({ accountId, apiToken, namespaceId, apiBase }),
      get: (key) => getAvisoValueApi({ accountId, apiToken, namespaceId, key, apiBase }),
      del: (key) => deleteAvisoKeyApi({ accountId, apiToken, namespaceId, key, apiBase }),
    };
  }

  return {
    mode: 'wrangler',
    namespaceId,
    list: async () => {
      const out = runWrangler([
        'kv',
        'key',
        'list',
        '-c',
        WRANGLER_CONFIG,
        '--binding',
        'AVISOS_KV',
        '--remote',
        '--prefix',
        'aviso:',
      ]);
      const parsed = JSON.parse(out);
      const keys = (Array.isArray(parsed) ? parsed : [])
        .filter((item) => item && typeof item.name === 'string' && SAFE_KEY_RE.test(item.name))
        .map((item) => ({
          name: item.name,
          expiration:
            typeof item.expiration === 'number' && Number.isFinite(item.expiration)
              ? item.expiration
              : null,
        }));
      keys.sort((a, b) => (a.expiration ?? Number.MAX_SAFE_INTEGER) - (b.expiration ?? Number.MAX_SAFE_INTEGER));
      return keys;
    },
    get: async (key) => {
      if (!SAFE_KEY_RE.test(key)) throw new Error(`Clave inválida: "${key}"`);
      const out = runWrangler([
        'kv',
        'key',
        'get',
        key,
        '-c',
        WRANGLER_CONFIG,
        '--binding',
        'AVISOS_KV',
        '--remote',
        '--text',
      ]);
      return Buffer.from(out.trim(), 'utf8');
    },
    del: async (key) => {
      if (!SAFE_KEY_RE.test(key)) throw new Error(`Clave inválida: "${key}"`);
      runWrangler([
        'kv',
        'key',
        'delete',
        key,
        '-c',
        WRANGLER_CONFIG,
        '--binding',
        'AVISOS_KV',
        '--remote',
      ]);
      return true;
    },
  };
}

async function confirmPrompt(question) {
  if (!process.stdin.isTTY) {
    return false;
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = (await rl.question(`${question} [s/N] `)).trim().toLowerCase();
    return answer === 's' || answer === 'si' || answer === 'sí' || answer === 'y' || answer === 'yes';
  } finally {
    rl.close();
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const kv = createKvClient(opts.via);
  const nowMs = Date.now();

  // Modo borrado explícito de claves ya procesadas
  if (opts.deleteKeys.length > 0) {
    for (const k of opts.deleteKeys) {
      if (!SAFE_KEY_RE.test(k)) {
        throw new Error(`Clave de aviso inválida para borrar: "${k}"`);
      }
    }
    if (!opts.yes) {
      const ok = await confirmPrompt(
        `¿Confirmás borrar ${opts.deleteKeys.length} clave(s) de AVISOS_KV (${opts.deleteKeys.join(', ')})?`,
      );
      if (!ok) {
        console.error('Operación cancelada (pasá --yes para confirmar sin prompt interactivo).');
        process.exit(1);
      }
    }
    for (const k of opts.deleteKeys) {
      await kv.del(k);
      if (!opts.jsonStdout) console.log(`Borrada de AVISOS_KV: ${k}`);
    }
    if (opts.jsonStdout) {
      process.stdout.write(JSON.stringify({ deleted: opts.deleteKeys }, null, 2) + '\n');
    }
    return;
  }

  const listed = await kv.list();
  const expirationByName = new Map(listed.map((k) => [k.name, k.expiration]));

  if (opts.listOnly) {
    if (opts.jsonStdout) {
      process.stdout.write(
        JSON.stringify({ transport: kv.mode, namespaceId: kv.namespaceId, count: listed.length, keys: listed }, null, 2) +
          '\n',
      );
      return;
    }
    console.log(`AVISOS_KV (${kv.mode}) — ${listed.length} aviso(s) pendiente(s):`);
    if (listed.length === 0) {
      console.log('  (sin avisos pendientes)');
      return;
    }
    for (const item of listed) {
      const expStr = item.expiration ? formatUtcTimestamp(item.expiration * 1000) : 'Sin TTL';
      console.log(`  - ${item.name} | vence: ${expStr} (${formatRemaining(item.expiration, nowMs)})`);
    }
    return;
  }

  const targetKeys =
    opts.ids.length > 0
      ? opts.ids.map((id) => {
          if (!SAFE_KEY_RE.test(id)) throw new Error(`Clave de aviso inválida: "${id}"`);
          return { name: id, expiration: expirationByName.get(id) ?? null };
        })
      : listed;

  if (targetKeys.length === 0) {
    if (opts.jsonStdout) {
      process.stdout.write(JSON.stringify({ transport: kv.mode, decrypted: [], errors: [], deleted: [] }, null, 2) + '\n');
    } else {
      console.log(`AVISOS_KV (${kv.mode}): no hay avisos cifrados pendientes.`);
    }
    return;
  }

  if (!fs.existsSync(opts.keyPath)) {
    throw new Error(
      `No se encontró la clave privada en ${opts.keyPath}. Pasá --key <ruta-a-private-key.pem> o definí AVISOS_PRIVATE_KEY.`,
    );
  }
  const privPem = fs.readFileSync(opts.keyPath, 'utf8');
  const privObj = crypto.createPrivateKey(privPem);
  const pubJwk = crypto.createPublicKey(privObj).export({ format: 'jwk' });
  const expectedKid = crypto.createHash('sha256').update(pubJwk.n, 'utf8').digest('hex').slice(0, 16);

  if (opts.outDir) {
    const relToRepo = path.relative(process.cwd(), opts.outDir);
    if (!relToRepo.startsWith('..') && !path.isAbsolute(relToRepo)) {
      console.error(
        `AVISO: --out (${opts.outDir}) está dentro del repositorio; asegurate de NO subir archivos descifrados a Git.`,
      );
    }
    fs.mkdirSync(opts.outDir, { recursive: true, mode: 0o700 });
  }

  const decrypted = [];
  const errors = [];

  for (const item of targetKeys) {
    try {
      const rawBuf = await kv.get(item.name);
      const packet = decryptTipPacket(rawBuf, privPem, expectedKid, { allowLegacyV1: opts.allowLegacyV1 });
      const record = {
        key: item.name,
        expiration: item.expiration,
        expiresAtUtc: item.expiration ? formatUtcTimestamp(item.expiration * 1000) : null,
        remaining: formatRemaining(item.expiration, nowMs),
        version: packet.version,
        kid: packet.kid,
        data: packet.data,
      };
      decrypted.push(record);

      if (opts.outDir) {
        const safeFile = `${item.name.replace(/[^A-Za-z0-9_-]/g, '_')}.json`;
        fs.writeFileSync(path.join(opts.outDir, safeFile), JSON.stringify(record, null, 2) + '\n', {
          encoding: 'utf8',
          mode: 0o600,
        });
      }
    } catch (err) {
      errors.push({ key: item.name, error: err.message });
    }
  }

  if (!opts.jsonStdout) {
    console.log(
      `AVISOS_KV (${kv.mode}) — Descifrados: ${decrypted.length}/${targetKeys.length}${errors.length ? ` | Errores: ${errors.length}` : ''}`,
    );
    for (const rec of decrypted) {
      console.log('\n' + '='.repeat(72));
      console.log(`Clave:   ${rec.key}`);
      console.log(`Vence:   ${rec.expiresAtUtc || 'Sin TTL'} (${rec.remaining})`);
      console.log(`País:    ${rec.data?.country || '(no especificado)'}`);
      console.log('-'.repeat(72));
      console.log(rec.data?.message || JSON.stringify(rec.data, null, 2));
      console.log('='.repeat(72));
    }
    for (const fail of errors) {
      console.error(`\nERROR al descifrar ${fail.key}: ${fail.error}`);
    }
    if (opts.outDir && decrypted.length > 0) {
      console.log(`\nGuardados en: ${opts.outDir}`);
    }
  }

  const deleted = [];
  if (opts.deleteAfterDecrypt && decrypted.length > 0) {
    let proceed = opts.yes;
    if (!proceed) {
      proceed = await confirmPrompt(
        `\n¿Borrar de AVISOS_KV los ${decrypted.length} aviso(s) descifrado(s) correctamente?`,
      );
    }
    if (proceed) {
      for (const rec of decrypted) {
        await kv.del(rec.key);
        deleted.push(rec.key);
        if (!opts.jsonStdout) console.log(`Borrado de AVISOS_KV: ${rec.key}`);
      }
    } else if (!opts.jsonStdout) {
      console.error('Borrado omitido: las claves siguen en AVISOS_KV hasta su vencimiento o borrado manual.');
    }
  }

  if (opts.jsonStdout) {
    process.stdout.write(JSON.stringify({ transport: kv.mode, decrypted, errors, deleted }, null, 2) + '\n');
  }

  if (errors.length > 0 && decrypted.length === 0) {
    process.exit(1);
  }
}

if (
  import.meta.url === `file://${path.resolve(process.argv[1] || '').replace(/\\/g, '/')}` ||
  process.argv[1]?.endsWith('pull-avisos.mjs')
) {
  main().catch((err) => {
    console.error(`ERROR: ${err.message}`);
    process.exit(1);
  });
}
