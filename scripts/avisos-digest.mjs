#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

/**
 * Radar Brechas — Resumen diario de avisos cifrados pendientes en Cloudflare KV (AVISOS_KV).
 *
 * Consulta únicamente las claves opacas (`aviso:*`) y sus vencimientos (sin leer ni exponer
 * contenido cifrado) y mantiene actualizado un Issue privado en Forgejo.
 *
 * Uso:
 *   node scripts/avisos-digest.mjs [--publish-forgejo] [--notify-if-empty] [--urgent-days 5] [--json] [--quiet]
 */

const USER_AGENT = 'RadarBrechas-AvisosDigest/1.0 (+https://radarbrechas.com.ar)';
const DEFAULT_CF_API_BASE = 'https://api.cloudflare.com/client/v4';
const DEFAULT_PREFIX = 'aviso:';
const DEFAULT_URGENT_DAYS = 5;
const ISSUE_LABEL = 'avisos';
const ISSUE_TITLE = 'Buzón privado — Avisos cifrados pendientes';
const SAFE_KEY_RE = /^aviso:[A-Za-z0-9_-]{8,128}$/;

export function resolveKvNamespaceId(
  wranglerPath = path.resolve(process.cwd(), 'worker', 'wrangler.toml'),
) {
  const fromEnv = (process.env.AVISOS_KV_NAMESPACE_ID || '').trim();
  if (fromEnv) return fromEnv;

  if (!fs.existsSync(wranglerPath)) {
    throw new Error(
      `No se encontró ${wranglerPath} y no se definió AVISOS_KV_NAMESPACE_ID.`,
    );
  }
  const toml = fs.readFileSync(wranglerPath, 'utf8');
  const blocks = toml.split(/\[\[\s*kv_namespaces\s*\]\]/i).slice(1);
  for (const block of blocks) {
    const section = block.split(/^\s*\[/m)[0];
    const bindingMatch = /^\s*binding\s*=\s*["']([^"']+)["']/m.exec(section);
    const idMatch = /^\s*id\s*=\s*["']([^"']+)["']/m.exec(section);
    if (bindingMatch?.[1] === 'AVISOS_KV' && idMatch?.[1]) {
      return idMatch[1].trim();
    }
  }
  throw new Error(
    `No se encontró el binding AVISOS_KV con id en ${wranglerPath} (podés definir AVISOS_KV_NAMESPACE_ID).`,
  );
}

export function loadActiveKeyKid(
  pubKeyPath = path.resolve(process.cwd(), 'src', 'data', 'tip-public-key.json'),
) {
  try {
    const parsed = JSON.parse(fs.readFileSync(pubKeyPath, 'utf8'));
    return typeof parsed.kid === 'string' && parsed.kid.trim() ? parsed.kid.trim() : null;
  } catch {
    return null;
  }
}

export function getCloudflareApiConfig() {
  const accountId = (process.env.CLOUDFLARE_ACCOUNT_ID || '').trim();
  const apiToken = (
    process.env.CLOUDFLARE_KV_API_TOKEN ||
    process.env.CLOUDFLARE_API_TOKEN ||
    ''
  ).trim();
  const apiBase = (process.env.CLOUDFLARE_API_BASE || DEFAULT_CF_API_BASE).replace(/\/+$/, '');
  return { accountId, apiToken, apiBase };
}

function buildCfError(action, status, bodyText) {
  const hint =
    status === 401 || status === 403
      ? ' Verificá que CLOUDFLARE_API_TOKEN (o CLOUDFLARE_KV_API_TOKEN) tenga permiso "Account > Workers KV Storage: Read" (y Edit para borrar).'
      : '';
  return new Error(`Cloudflare KV ${action} HTTP ${status}: ${bodyText.slice(0, 240)}.${hint}`);
}

export async function listAvisoKeysApi({
  accountId,
  apiToken,
  namespaceId,
  prefix = DEFAULT_PREFIX,
  apiBase = DEFAULT_CF_API_BASE,
}) {
  if (!accountId || !apiToken || !namespaceId) {
    throw new Error(
      'Faltan CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_API_TOKEN (o CLOUDFLARE_KV_API_TOKEN) o el ID de AVISOS_KV.',
    );
  }

  const headers = {
    Authorization: `Bearer ${apiToken}`,
    Accept: 'application/json',
    'User-Agent': USER_AGENT,
  };

  const keys = [];
  let cursor = '';
  let page = 0;

  while (page < 100) {
    page += 1;
    const params = new URLSearchParams({ prefix, limit: '1000' });
    if (cursor) params.set('cursor', cursor);

    const url = `${apiBase}/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/keys?${params.toString()}`;
    const res = await fetch(url, { headers });
    if (!res.ok) {
      throw buildCfError('list keys', res.status, await res.text());
    }
    const payload = await res.json();
    if (!payload.success || !Array.isArray(payload.result)) {
      throw new Error(
        `Cloudflare KV list keys respondió error: ${JSON.stringify(payload.errors || payload).slice(0, 240)}`,
      );
    }

    for (const item of payload.result) {
      if (!item || typeof item.name !== 'string') continue;
      if (!SAFE_KEY_RE.test(item.name)) continue;
      keys.push({
        name: item.name,
        expiration:
          typeof item.expiration === 'number' && Number.isFinite(item.expiration)
            ? item.expiration
            : null,
      });
    }

    const nextCursor = payload.result_info?.cursor || '';
    if (!nextCursor || nextCursor === cursor) break;
    cursor = nextCursor;
  }

  keys.sort((a, b) => {
    const expA = a.expiration ?? Number.MAX_SAFE_INTEGER;
    const expB = b.expiration ?? Number.MAX_SAFE_INTEGER;
    if (expA !== expB) return expA - expB;
    return a.name.localeCompare(b.name);
  });

  return keys;
}

export async function getAvisoValueApi({
  accountId,
  apiToken,
  namespaceId,
  key,
  apiBase = DEFAULT_CF_API_BASE,
}) {
  if (!SAFE_KEY_RE.test(key)) {
    throw new Error(`Nombre de clave de aviso inválido: "${key}"`);
  }
  const url = `${apiBase}/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/values/${encodeURIComponent(key)}`;
  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${apiToken}`,
      'User-Agent': USER_AGENT,
    },
  });
  if (!res.ok) {
    throw buildCfError(`get ${key}`, res.status, await res.text());
  }
  return Buffer.from(await res.arrayBuffer());
}

export async function deleteAvisoKeyApi({
  accountId,
  apiToken,
  namespaceId,
  key,
  apiBase = DEFAULT_CF_API_BASE,
}) {
  if (!SAFE_KEY_RE.test(key)) {
    throw new Error(`Nombre de clave de aviso inválido: "${key}"`);
  }
  const url = `${apiBase}/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces/${encodeURIComponent(namespaceId)}/values/${encodeURIComponent(key)}`;
  const res = await fetch(url, {
    method: 'DELETE',
    headers: {
      Authorization: `Bearer ${apiToken}`,
      Accept: 'application/json',
      'User-Agent': USER_AGENT,
    },
  });
  if (!res.ok) {
    throw buildCfError(`delete ${key}`, res.status, await res.text());
  }
  return true;
}

export function formatUtcTimestamp(ms) {
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function getRemainingSeconds(expirationUnixSec, nowMs = Date.now()) {
  if (typeof expirationUnixSec !== 'number' || !Number.isFinite(expirationUnixSec)) {
    return null;
  }
  return expirationUnixSec - Math.floor(nowMs / 1000);
}

export function formatRemaining(expirationUnixSec, nowMs = Date.now()) {
  const sec = getRemainingSeconds(expirationUnixSec, nowMs);
  if (sec === null) return 'Sin vencimiento';
  if (sec <= 0) return 'Vencido / por purgar';
  const totalHours = Math.floor(sec / 3600);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  if (days >= 1) return `${days}d ${hours}h`;
  const mins = Math.max(1, Math.floor((sec % 3600) / 60));
  if (totalHours >= 1) return `${totalHours}h ${mins}m`;
  return `${mins}m`;
}

export function isUrgentKey(item, nowMs = Date.now(), urgentDays = DEFAULT_URGENT_DAYS) {
  const sec = getRemainingSeconds(item.expiration, nowMs);
  if (sec === null) return false;
  return sec <= urgentDays * 86_400;
}

export function parsePreviousDigestState(body) {
  if (typeof body !== 'string' || !body) {
    return { keys: [], urgent: [] };
  }
  const marker = /<!--\s*avisos-state:\s*(\{[\s\S]*?\})\s*-->/.exec(body);
  if (marker) {
    try {
      const parsed = JSON.parse(marker[1]);
      return {
        keys: Array.isArray(parsed.keys)
          ? parsed.keys.filter((k) => typeof k === 'string' && SAFE_KEY_RE.test(k))
          : [],
        urgent: Array.isArray(parsed.urgent)
          ? parsed.urgent.filter((k) => typeof k === 'string' && SAFE_KEY_RE.test(k))
          : [],
      };
    } catch {
      // Continuar con extracción de respaldo
    }
  }
  const fallbackKeys = Array.from(new Set(body.match(/aviso:[A-Za-z0-9_-]{8,128}/g) || []));
  return { keys: fallbackKeys, urgent: [] };
}

export function buildDigestMarkdown(
  keys,
  { nowMs = Date.now(), urgentDays = DEFAULT_URGENT_DAYS, activeKid = null } = {},
) {
  const urgentKeys = keys.filter((k) => isUrgentKey(k, nowMs, urgentDays));
  const stateJson = JSON.stringify({
    keys: keys.map((k) => k.name),
    urgent: urgentKeys.map((k) => k.name),
  });

  const lines = [
    'Resumen diario automático del buzón cifrado (`/avisar/` → `AVISOS_KV`).',
    'Este issue **solo vive en el repositorio privado de Forgejo** y únicamente lista claves opacas de KV (sin contenido ni metadatos del remitente).',
    '',
    `- **Última revisión:** ${formatUtcTimestamp(nowMs)}`,
    `- **Avisos pendientes:** ${keys.length}`,
    `- **Por vencer (≤ ${urgentDays} días):** ${urgentKeys.length}`,
  ];
  if (activeKid) {
    lines.push(`- **Clave pública activa (\`kid\`):** \`${activeKid}\``);
  }
  lines.push('');

  if (keys.length === 0) {
    lines.push('No hay avisos cifrados pendientes en `AVISOS_KV`.');
  } else {
    lines.push('## Avisos pendientes en `AVISOS_KV`', '');
    lines.push('| # | Clave KV | Vence (UTC) | Restante | Estado |');
    lines.push('|---:|---|---|---|---|');
    keys.forEach((item, idx) => {
      const expiresAt = item.expiration ? formatUtcTimestamp(item.expiration * 1000) : 'Sin TTL';
      const remaining = formatRemaining(item.expiration, nowMs);
      const urgent = isUrgentKey(item, nowMs, urgentDays);
      const status = urgent ? `⚠️ Urgente (≤ ${urgentDays}d)` : 'Pendiente';
      lines.push(`| ${idx + 1} | \`${item.name}\` | ${expiresAt} | ${remaining} | ${status} |`);
    });

    lines.push(
      '',
      '## Cómo descargar, descifrar y limpiar localmente',
      '',
      'Ejecutá el asistente local en una máquina con tu `private-key.pem` fuera de línea:',
      '',
      '```powershell',
      '# 1. Descargar y descifrar todos los avisos pendientes (solo imprime en consola)',
      'npm run pull-avisos -- --key private-key.pem',
      '',
      '# 2. O descifrar uno puntual',
      `npm run pull-avisos -- --key private-key.pem --id ${keys[0].name}`,
      '',
      '# 3. Descifrar y borrar de AVISOS_KV al terminar (pide confirmación interactiva)',
      'npm run pull-avisos -- --key private-key.pem --delete',
      '',
      '# 4. O borrar manualmente una clave ya procesada',
      `npm run pull-avisos -- --delete-key ${keys[0].name}`,
      '```',
      '',
      '> **Seguridad:** nunca pegues contenido descifrado ni datos personales de víctimas en el repositorio público de GitHub. Una vez vaciado `AVISOS_KV`, el próximo digest cerrará automáticamente este issue.',
    );
  }

  lines.push('', `<!-- avisos-state: ${stateJson} -->`);
  return {
    markdown: lines.join('\n'),
    urgentKeys,
  };
}

function buildUpdateComment(newKeys, newlyUrgentKeys, { nowMs, urgentDays }) {
  const lines = [`### Actualización del buzón (${formatUtcTimestamp(nowMs)})`, ''];
  if (newKeys.length > 0) {
    lines.push(`**Nuevos avisos cifrados recibidos (${newKeys.length}):**`);
    for (const item of newKeys) {
      lines.push(`- \`${item.name}\` — vence en ${formatRemaining(item.expiration, nowMs)}`);
    }
    lines.push('');
  }
  if (newlyUrgentKeys.length > 0) {
    lines.push(`**⚠️ Avisos próximos a vencer (≤ ${urgentDays} días):**`);
    for (const item of newlyUrgentKeys) {
      lines.push(`- \`${item.name}\` — vence en ${formatRemaining(item.expiration, nowMs)}`);
    }
    lines.push('');
  }
  lines.push(
    'Para revisarlos localmente:',
    '```powershell',
    'npm run pull-avisos -- --key private-key.pem',
    '```',
  );
  return lines.join('\n');
}

export async function publishToForgejoIssue(
  keys,
  {
    nowMs = Date.now(),
    urgentDays = DEFAULT_URGENT_DAYS,
    activeKid = null,
    notifyIfEmpty = false,
    forgejoUrl = process.env.FORGEJO_URL || '',
    forgejoToken = process.env.FORGEJO_TOKEN || '',
    forgejoRepo = process.env.FORGEJO_REPO || '',
  } = {},
) {
  const baseUrl = forgejoUrl.replace(/\/+$/, '');
  if (!baseUrl || !forgejoToken || !forgejoRepo) {
    throw new Error('Faltan FORGEJO_URL, FORGEJO_TOKEN o FORGEJO_REPO para --publish-forgejo');
  }

  const apiBase = `${baseUrl}/api/v1/repos/${forgejoRepo}`;
  const headers = {
    Authorization: `token ${forgejoToken}`,
    Accept: 'application/json',
    'User-Agent': USER_AGENT,
    'Content-Type': 'application/json',
  };

  // Obtener o crear etiqueta "avisos"
  let labelId = null;
  const labelsRes = await fetch(`${apiBase}/labels`, { headers });
  if (labelsRes.ok) {
    const labels = await labelsRes.json();
    const found = labels.find((l) => (l.name || '').toLowerCase() === ISSUE_LABEL);
    if (found) labelId = found.id;
  }
  if (labelId === null) {
    const createLblRes = await fetch(`${apiBase}/labels`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: ISSUE_LABEL,
        color: '#d93f0b',
        description: 'Resumen diario de avisos cifrados pendientes en AVISOS_KV',
      }),
    });
    if (createLblRes.ok) {
      const createdLbl = await createLblRes.json();
      labelId = createdLbl.id;
    }
  }

  const labelParam = labelId !== null ? `&labels=${encodeURIComponent(String(labelId))}` : '';
  const listRes = await fetch(
    `${apiBase}/issues?state=open&type=issues${labelParam}&limit=20`,
    { headers },
  );
  if (!listRes.ok) {
    const errTxt = await listRes.text();
    throw new Error(`Forgejo list issues HTTP ${listRes.status}: ${errTxt.slice(0, 200)}`);
  }
  const issues = await listRes.json();
  const existing = issues.find((i) => !i.pull_request && i.title === ISSUE_TITLE) || null;

  const { markdown, urgentKeys } = buildDigestMarkdown(keys, { nowMs, urgentDays, activeKid });

  if (keys.length === 0) {
    if (!existing && !notifyIfEmpty) {
      return { action: 'noop', number: null, url: null, newKeys: [], newlyUrgentKeys: [] };
    }
    if (existing && !notifyIfEmpty) {
      const closeRes = await fetch(`${apiBase}/issues/${existing.number}`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ title: ISSUE_TITLE, body: markdown, state: 'closed' }),
      });
      if (!closeRes.ok) {
        const errTxt = await closeRes.text();
        throw new Error(`Forgejo close issue HTTP ${closeRes.status}: ${errTxt.slice(0, 200)}`);
      }
      const closed = await closeRes.json();
      return { action: 'closed', number: closed.number, url: closed.html_url, newKeys: [], newlyUrgentKeys: [] };
    }
  }

  if (existing) {
    const prev = parsePreviousDigestState(existing.body);
    const prevKeySet = new Set(prev.keys);
    const prevUrgentSet = new Set(prev.urgent);

    const newKeys = keys.filter((k) => !prevKeySet.has(k.name));
    const newlyUrgentKeys = urgentKeys.filter((k) => !prevUrgentSet.has(k.name));

    const updRes = await fetch(`${apiBase}/issues/${existing.number}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ title: ISSUE_TITLE, body: markdown }),
    });
    if (!updRes.ok) {
      const errTxt = await updRes.text();
      throw new Error(`Forgejo update issue HTTP ${updRes.status}: ${errTxt.slice(0, 200)}`);
    }
    const updated = await updRes.json();

    let commented = false;
    if (newKeys.length > 0 || newlyUrgentKeys.length > 0) {
      const commentBody = buildUpdateComment(newKeys, newlyUrgentKeys, { nowMs, urgentDays });
      const cmtRes = await fetch(`${apiBase}/issues/${existing.number}/comments`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ body: commentBody }),
      });
      if (!cmtRes.ok) {
        const errTxt = await cmtRes.text();
        throw new Error(`Forgejo comment issue HTTP ${cmtRes.status}: ${errTxt.slice(0, 200)}`);
      }
      commented = true;
    }

    return {
      action: commented ? 'updated+commented' : 'updated',
      number: updated.number,
      url: updated.html_url,
      newKeys: newKeys.map((k) => k.name),
      newlyUrgentKeys: newlyUrgentKeys.map((k) => k.name),
    };
  }

  const createPayload = { title: ISSUE_TITLE, body: markdown };
  if (labelId !== null) createPayload.labels = [labelId];
  const createRes = await fetch(`${apiBase}/issues`, {
    method: 'POST',
    headers,
    body: JSON.stringify(createPayload),
  });
  if (!createRes.ok) {
    const errTxt = await createRes.text();
    throw new Error(`Forgejo create issue HTTP ${createRes.status}: ${errTxt.slice(0, 200)}`);
  }
  const created = await createRes.json();
  return {
    action: 'created',
    number: created.number,
    url: created.html_url,
    newKeys: keys.map((k) => k.name),
    newlyUrgentKeys: urgentKeys.map((k) => k.name),
  };
}

function parseArgs(argv) {
  const opts = {
    publishForgejo: false,
    notifyIfEmpty: false,
    urgentDays: DEFAULT_URGENT_DAYS,
    jsonStdout: false,
    quiet: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--publish-forgejo') {
      opts.publishForgejo = true;
    } else if (arg === '--notify-if-empty') {
      opts.notifyIfEmpty = true;
    } else if (arg === '--urgent-days' && argv[i + 1]) {
      const n = Number(argv[++i]);
      if (Number.isFinite(n) && n >= 1 && n <= 30) opts.urgentDays = Math.round(n);
    } else if (arg === '--json') {
      opts.jsonStdout = true;
    } else if (arg === '--quiet') {
      opts.quiet = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(`Radar Brechas — Digest diario del buzón cifrado (AVISOS_KV)

Uso:
  node scripts/avisos-digest.mjs [opciones]

Opciones:
  --publish-forgejo    Crea/actualiza/cierra el Issue privado en Forgejo (requiere FORGEJO_URL, FORGEJO_TOKEN y FORGEJO_REPO)
  --notify-if-empty    Crea o actualiza el Issue incluso cuando hay 0 avisos pendientes (útil para probar)
  --urgent-days <N>    Umbral de días restantes para alerta urgente (1-30, defecto: 5)
  --json               Imprime el resultado estructurado en JSON por stdout
  --quiet              Reduce la salida en consola

Variables de entorno de Cloudflare:
  CLOUDFLARE_ACCOUNT_ID       ID de cuenta de Cloudflare (obligatorio)
  CLOUDFLARE_KV_API_TOKEN     Token con permiso Workers KV Storage: Read (opcional; si falta usa CLOUDFLARE_API_TOKEN)
  AVISOS_KV_NAMESPACE_ID      Opcional (por defecto se lee desde worker/wrangler.toml)
`);
      process.exit(0);
    }
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const nowMs = Date.now();
  const namespaceId = resolveKvNamespaceId();
  const { accountId, apiToken, apiBase } = getCloudflareApiConfig();
  const activeKid = loadActiveKeyKid();

  const keys = await listAvisoKeysApi({
    accountId,
    apiToken,
    namespaceId,
    apiBase,
  });
  const urgentKeys = keys.filter((k) => isUrgentKey(k, nowMs, opts.urgentDays));

  let forgejoResult = null;
  if (opts.publishForgejo) {
    forgejoResult = await publishToForgejoIssue(keys, {
      nowMs,
      urgentDays: opts.urgentDays,
      activeKid,
      notifyIfEmpty: opts.notifyIfEmpty,
    });
  }

  const summary = {
    checkedAt: new Date(nowMs).toISOString(),
    namespaceId,
    activeKid,
    pendingCount: keys.length,
    urgentCount: urgentKeys.length,
    keys,
    forgejo: forgejoResult,
  };

  if (opts.jsonStdout) {
    process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
    return;
  }

  if (!opts.quiet) {
    console.log(
      `Buzón cifrado — ${formatUtcTimestamp(nowMs)} | Pendientes: ${keys.length} | Urgentes (≤${opts.urgentDays}d): ${urgentKeys.length}`,
    );
    for (const item of keys) {
      const flag = isUrgentKey(item, nowMs, opts.urgentDays) ? ' [URGENTE]' : '';
      console.log(`  - ${item.name} (vence en ${formatRemaining(item.expiration, nowMs)})${flag}`);
    }
    if (forgejoResult) {
      if (forgejoResult.action === 'noop') {
        console.log('Forgejo: sin avisos pendientes y sin issue abierto; no se realizaron cambios.');
      } else {
        console.log(
          `Forgejo Issue #${forgejoResult.number} (${forgejoResult.action}): ${forgejoResult.url}`,
        );
      }
    }
  }
}

if (
  import.meta.url === `file://${path.resolve(process.argv[1] || '').replace(/\\/g, '/')}` ||
  process.argv[1]?.endsWith('avisos-digest.mjs')
) {
  main().catch((err) => {
    console.error(`ERROR: ${err.message}`);
    process.exit(1);
  });
}
