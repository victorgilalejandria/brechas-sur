/**
 * Cloudflare Worker opcional para Radar Brechas:
 * - Sirve los archivos estáticos compilados de Astro (ASSETS) con cabeceras de seguridad
 * - Expone POST /mcp (Model Context Protocol sobre HTTP) para consultar el registro
 * - Expone POST /api/aviso para almacenar avisos cifrados de tamaño fijo en KV con TTL de 30 días
 */

import tipPublicKey from '../src/data/tip-public-key.json';

interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  AVISOS_KV?: {
    put(key: string, value: ArrayBuffer | string, opts?: { expirationTtl?: number }): Promise<void>;
    get(key: string): Promise<string | null>;
  };
}

interface BreachDatasetItem {
  id: string;
  entity: string;
  entitySlug: string;
  entityType: string;
  country: string;
  affectedCountries?: string[];
  sector: string;
  risk: string;
  incidentDate: string;
  disclosureDate: string;
  vector: string;
  supplyChainProvider?: string;
  threatActor?: string;
  affectedCountLabel: string;
  affectedRecordsApprox?: number;
  exposedData: string[];
  summary: string;
  details: string;
  officialResponse: string;
  recommendations: string[];
  status: string;
  updates?: Array<{
    date: string;
    title: string;
    summary: string;
    sources?: Array<{ title: string; publisher: string; url: string; date: string }>;
  }>;
  sources: Array<{ title: string; publisher: string; url: string; date: string }>;
}

interface BreachDataset {
  url?: string;
  stats: Record<string, unknown>;
  breaches: BreachDatasetItem[];
}

const MCP_MAX_BODY_BYTES = 16_384;
const TIP_EXACT_BYTES = 12_842; // 14B BSAV header + 512B RSA-4096 + 12B IV + 12288B padded frame + 16B GCM tag
const TIP_MAX_BODY_BYTES = 16_384;
const TIP_POW_BITS = 16;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_PER_WINDOW = 5;
const MAX_RATE_BUCKETS = 2048;
const MAX_RECENT_HASHES = 2048;

const ACTIVE_KEY_KID = tipPublicKey.kid;

const SECURITY_HEADERS: Record<string, string> = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

const MCP_CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id',
  'Cross-Origin-Resource-Policy': 'cross-origin',
};

const PUBLIC_FEED_PATHS = new Set([
  '/datos/brechas.csv',
  '/datos/brechas.json',
  '/rss.xml',
  '/sitemap.xml',
]);

let cachedDataset: BreachDataset | null = null;

// Sal efímera en memoria por isolate (inicializada en el primer request: workerd prohíbe CSPRNG en ámbito global)
let isolateSalt: Uint8Array | null = null;
function getIsolateSalt(): Uint8Array {
  if (!isolateSalt) {
    isolateSalt = crypto.getRandomValues(new Uint8Array(16));
  }
  return isolateSalt;
}
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
const recentTipHashes = new Set<string>();

const MCP_TOOLS = [
  {
    name: 'search_breaches',
    description:
      'Busca brechas de seguridad en Argentina y Sudamérica por texto, país (AR, BR, CL, CO, PE, UY, PY, EC, BO, VE, REG), riesgo (critico, alto, medio, bajo), sector o tipo de dato expuesto.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Texto libre (entidad, proveedor, actor o resumen)' },
        country: { type: 'string', description: 'Código ISO de país (AR, BR, CL, CO, PE, UY, PY, EC, BO, VE, REG)' },
        risk: { type: 'string', enum: ['critico', 'alto', 'medio', 'bajo'] },
        sector: {
          type: 'string',
          enum: [
            'estado',
            'salud',
            'finanzas',
            'telecomunicaciones',
            'retail',
            'tecnologia',
            'educacion',
            'energia',
            'seguridad',
            'turismo',
          ],
          description: 'Sector de la entidad afectada',
        },
        dataType: { type: 'string', description: 'Tipo de dato expuesto (identidad, salud, bancarios, credenciales, etc.)' },
        limit: { type: 'number', description: 'Máximo de resultados (por defecto 10, máx 25)' },
      },
    },
  },
  {
    name: 'get_breach',
    description: 'Devuelve la ficha completa, recomendaciones y fuentes verificadas de una brecha por su id.',
    inputSchema: {
      type: 'object',
      required: ['id'],
      properties: {
        id: { type: 'string', description: 'Identificador de la ficha (ej. ar-sudamericadata-2025)' },
      },
    },
  },
  {
    name: 'get_regional_stats',
    description: 'Devuelve estadísticas agregadas por país, año, sector, vector de ataque y nivel de riesgo.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function normalizeSearch(value: string): string {
  return value
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '');
}

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunkSize = 0x4000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(bin);
}

function hasLeadingZeroBits(bytes: Uint8Array, bits: number): boolean {
  const full = bits >>> 3;
  for (let i = 0; i < full; i++) {
    if (bytes[i] !== 0) return false;
  }
  const rem = bits & 7;
  if (rem > 0) {
    const mask = (0xff << (8 - rem)) & 0xff;
    if ((bytes[full] & mask) !== 0) return false;
  }
  return true;
}

class PayloadTooLargeError extends Error {}

async function readBodyWithLimit(request: Request, maxBytes: number): Promise<Uint8Array<ArrayBuffer>> {
  const cl = request.headers.get('content-length');
  if (cl !== null) {
    const declared = Number(cl);
    if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) {
      throw new PayloadTooLargeError();
    }
  }
  if (!request.body) return new Uint8Array(0);

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function withSecurityHeaders(response: Response, pathname: string): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  if (pathname === '/datos/brechas.csv' && !headers.has('Content-Disposition')) {
    headers.set('Content-Disposition', 'attachment; filename="radar-brechas.csv"');
  }
  if (!headers.has('Cross-Origin-Resource-Policy')) {
    headers.set(
      'Cross-Origin-Resource-Policy',
      PUBLIC_FEED_PATHS.has(pathname) ? 'cross-origin' : 'same-origin',
    );
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function loadDataset(env: Env, requestUrl: string): Promise<BreachDataset> {
  if (cachedDataset) return cachedDataset;
  const origin = new URL(requestUrl).origin;
  const res = await env.ASSETS.fetch(new Request(`${origin}/datos/brechas.json`));
  if (!res.ok) throw new Error('No se pudo cargar /datos/brechas.json');
  cachedDataset = (await res.json()) as BreachDataset;
  return cachedDataset;
}

function jsonRpc(id: string | number | null, result: unknown): Response {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id, result }), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS,
      ...MCP_CORS_HEADERS,
    },
  });
}

function jsonRpcError(id: string | number | null, code: number, message: string, status = 400): Response {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS,
      ...MCP_CORS_HEADERS,
    },
  });
}

async function handleMcp(request: Request, env: Env): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        ...SECURITY_HEADERS,
        ...MCP_CORS_HEADERS,
      },
    });
  }
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', {
      status: 405,
      headers: {
        Allow: 'POST, OPTIONS',
        ...SECURITY_HEADERS,
        ...MCP_CORS_HEADERS,
      },
    });
  }

  let rawBytes: Uint8Array<ArrayBuffer>;
  try {
    rawBytes = await readBodyWithLimit(request, MCP_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return jsonRpcError(null, -32600, 'Cuerpo de solicitud demasiado grande', 413);
    }
    return jsonRpcError(null, -32700, 'No se pudo leer la solicitud');
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(new TextDecoder().decode(rawBytes));
  } catch {
    return jsonRpcError(null, -32700, 'JSON inválido');
  }

  if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
    return jsonRpcError(null, -32600, 'Solicitud JSON-RPC inválida');
  }

  const body = parsedBody as Record<string, unknown>;
  const hasId = Object.prototype.hasOwnProperty.call(body, 'id');
  let reqId: string | number | null = null;
  if (hasId) {
    if (body.id === null || typeof body.id === 'string' || (typeof body.id === 'number' && Number.isFinite(body.id))) {
      reqId = body.id;
    } else {
      return jsonRpcError(null, -32600, 'Identificador JSON-RPC inválido');
    }
  }

  if (body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
    return jsonRpcError(reqId, -32600, 'Solicitud JSON-RPC 2.0 inválida');
  }

  // Notificaciones JSON-RPC (sin campo id o prefijo notifications/)
  if (!hasId || body.method.startsWith('notifications/')) {
    return new Response(null, {
      status: 202,
      headers: {
        ...SECURITY_HEADERS,
        ...MCP_CORS_HEADERS,
      },
    });
  }

  if (body.method === 'initialize') {
    return jsonRpc(reqId, {
      protocolVersion: '2025-03-26',
      capabilities: { tools: {} },
      serverInfo: { name: 'radar-brechas', version: '1.0.0' },
    });
  }

  if (body.method === 'ping') {
    return jsonRpc(reqId, {});
  }

  if (body.method === 'tools/list') {
    return jsonRpc(reqId, { tools: MCP_TOOLS });
  }

  if (body.method === 'tools/call') {
    if (body.params !== undefined && (!body.params || typeof body.params !== 'object' || Array.isArray(body.params))) {
      return jsonRpcError(reqId, -32602, 'Parámetros inválidos');
    }
    const params = (body.params || {}) as Record<string, unknown>;
    if (typeof params.name !== 'string' || !params.name.trim()) {
      return jsonRpcError(reqId, -32602, 'Nombre de herramienta requerido');
    }
    const name = params.name.trim();

    if (
      params.arguments !== undefined &&
      (!params.arguments || typeof params.arguments !== 'object' || Array.isArray(params.arguments))
    ) {
      return jsonRpcError(reqId, -32602, 'El campo arguments debe ser un objeto');
    }
    const args = (params.arguments || {}) as Record<string, unknown>;

    if (name !== 'get_regional_stats' && name !== 'get_breach' && name !== 'search_breaches') {
      return jsonRpcError(reqId, -32601, `Herramienta desconocida: ${name}`);
    }

    let dataset: BreachDataset;
    try {
      dataset = await loadDataset(env, request.url);
    } catch {
      return jsonRpcError(reqId, -32603, 'Error interno al cargar el registro de brechas', 500);
    }
    const canonicalBase = (dataset.url || new URL(request.url).origin).replace(/\/$/, '');

    if (name === 'get_regional_stats') {
      return jsonRpc(reqId, {
        content: [{ type: 'text', text: JSON.stringify(dataset.stats, null, 2) }],
      });
    }

    if (name === 'get_breach') {
      if (typeof args.id !== 'string' || !args.id.trim()) {
        return jsonRpcError(reqId, -32602, 'El parámetro "id" debe ser una cadena no vacía');
      }
      const id = args.id.trim();
      const found = dataset.breaches.find((b) => b.id === id);
      if (!found) {
        return jsonRpc(reqId, {
          isError: true,
          content: [{ type: 'text', text: `No se encontró ninguna ficha con id "${id}".` }],
        });
      }
      return jsonRpc(reqId, {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ ...found, url: `${canonicalBase}/brecha/${found.id}/` }, null, 2),
          },
        ],
      });
    }

    // search_breaches
    for (const strKey of ['query', 'country', 'risk', 'sector', 'dataType'] as const) {
      if (args[strKey] !== undefined && typeof args[strKey] !== 'string') {
        return jsonRpcError(reqId, -32602, `El parámetro "${strKey}" debe ser texto`);
      }
    }
    let limit = 10;
    if (args.limit !== undefined) {
      if (typeof args.limit !== 'number' || !Number.isFinite(args.limit) || args.limit < 1) {
        return jsonRpcError(reqId, -32602, 'El parámetro "limit" debe ser un número mayor o igual a 1');
      }
      limit = Math.min(Math.trunc(args.limit), 25);
    }

    const qTerms = normalizeSearch(((args.query as string | undefined) || '').trim())
      .split(/\s+/)
      .filter(Boolean);
    const country = ((args.country as string | undefined) || '').trim().toUpperCase();
    const risk = ((args.risk as string | undefined) || '').trim().toLowerCase();
    const sector = ((args.sector as string | undefined) || '').trim().toLowerCase();
    const dataType = ((args.dataType as string | undefined) || '').trim().toLowerCase();

    const matches = dataset.breaches
      .filter((b) => {
        if (country && b.country !== country && !(b.affectedCountries || []).includes(country)) {
          return false;
        }
        if (risk && b.risk !== risk) return false;
        if (sector && b.sector !== sector) return false;
        if (dataType && !b.exposedData.includes(dataType)) return false;
        if (qTerms.length > 0) {
          const updatesText = (b.updates || [])
            .map((u) => `${u.title} ${u.summary}`)
            .join(' ');
          const hay = normalizeSearch(
            `${b.id} ${b.entity} ${b.country} ${(b.affectedCountries || []).join(' ')} ${b.supplyChainProvider || ''} ${b.threatActor || ''} ${b.exposedData.join(' ')} ${b.summary} ${b.details} ${updatesText} ${b.sector} ${b.vector}`,
          );
          if (!qTerms.every((term) => hay.includes(term))) return false;
        }
        return true;
      })
      .slice(0, limit)
      .map((b) => ({
        id: b.id,
        entity: b.entity,
        country: b.country,
        sector: b.sector,
        risk: b.risk,
        disclosureDate: b.disclosureDate,
        latestUpdateDate:
          b.updates && b.updates.length > 0
            ? b.updates.reduce((max, u) => (u.date > max ? u.date : max), b.updates[0].date)
            : undefined,
        updatesCount: b.updates ? b.updates.length : 0,
        supplyChainProvider: b.supplyChainProvider,
        threatActor: b.threatActor,
        exposedData: b.exposedData,
        summary: b.summary,
        url: `${canonicalBase}/brecha/${b.id}/`,
      }));

    return jsonRpc(reqId, {
      content: [{ type: 'text', text: JSON.stringify({ count: matches.length, results: matches }, null, 2) }],
    });
  }

  return jsonRpcError(reqId, -32601, `Método no soportado: ${body.method}`);
}

function evictRateBucketIfFull(now: number): void {
  while (rateBuckets.size >= MAX_RATE_BUCKETS) {
    const oldestKey = rateBuckets.keys().next().value;
    if (oldestKey === undefined) break;
    rateBuckets.delete(oldestKey);
    const nextKey = rateBuckets.keys().next().value;
    if (nextKey !== undefined) {
      const nextEntry = rateBuckets.get(nextKey);
      if (nextEntry && nextEntry.resetAt <= now) {
        rateBuckets.delete(nextKey);
      }
    }
  }
}

async function checkRateLimit(request: Request): Promise<boolean> {
  const now = Date.now();
  const ip = request.headers.get('cf-connecting-ip') || 'anon';
  const ipBytes = new TextEncoder().encode(ip);
  const salt = getIsolateSalt();
  const salted = new Uint8Array(salt.byteLength + ipBytes.byteLength);
  salted.set(salt, 0);
  salted.set(ipBytes, salt.byteLength);
  const bucketHash = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', salted))).slice(0, 24);

  const entry = rateBuckets.get(bucketHash);
  if (!entry || entry.resetAt <= now) {
    rateBuckets.delete(bucketHash);
    evictRateBucketIfFull(now);
    rateBuckets.set(bucketHash, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true;
  }
  if (entry.count >= RATE_MAX_PER_WINDOW) {
    return false;
  }
  entry.count += 1;
  return true;
}

async function verifyTipProofOfWork(powHeader: string | null, cipherHashHex: string): Promise<boolean> {
  if (!powHeader) return false;
  const match = /^(\d{5,10}):(\d{1,12})$/.exec(powHeader.trim());
  if (!match) return false;

  const clientHour = Number(match[1]);
  const nonce = match[2];
  const currentHour = Math.floor(Date.now() / 3_600_000);
  if (Math.abs(clientHour - currentHour) > 1) return false;

  const preimage = new TextEncoder().encode(`brechas-sur-aviso:${clientHour}:${cipherHashHex}:${nonce}`);
  const powDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', preimage));
  return hasLeadingZeroBits(powDigest, TIP_POW_BITS);
}

async function handleTip(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'POST') {
    return withSecurityHeaders(
      new Response('Method Not Allowed', { status: 405, headers: { Allow: 'POST' } }),
      '/api/aviso',
    );
  }
  if (!env.AVISOS_KV) {
    return withSecurityHeaders(new Response('KV no configurado en esta instancia', { status: 503 }), '/api/aviso');
  }

  // Bloquear envíos cross-site simples exigiendo cabecera personalizada + mismo origen
  if (request.headers.get('x-brechas-aviso') !== 'v2') {
    return withSecurityHeaders(new Response('Cabecera de protocolo faltante', { status: 400 }), '/api/aviso');
  }
  const reqOrigin = request.headers.get('origin');
  const expectedOrigin = new URL(request.url).origin;
  if (reqOrigin && reqOrigin !== expectedOrigin) {
    return withSecurityHeaders(new Response('Origen no permitido', { status: 403 }), '/api/aviso');
  }
  const fetchSite = request.headers.get('sec-fetch-site');
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    return withSecurityHeaders(new Response('Solicitud cross-site rechazada', { status: 403 }), '/api/aviso');
  }

  // Rechazar anticipadamente Content-Length inválido antes de tocar el limitador de tasa
  const declaredLen = request.headers.get('content-length');
  if (declaredLen !== null) {
    const n = Number(declaredLen);
    if (!Number.isFinite(n) || n > TIP_MAX_BODY_BYTES) {
      return withSecurityHeaders(new Response('Paquete demasiado grande', { status: 413 }), '/api/aviso');
    }
    if (n !== TIP_EXACT_BYTES) {
      return withSecurityHeaders(new Response('Tamaño de paquete inválido', { status: 400 }), '/api/aviso');
    }
  }

  if (!(await checkRateLimit(request))) {
    return withSecurityHeaders(
      new Response('Demasiados envíos recientes; intentá nuevamente en un minuto', {
        status: 429,
        headers: { 'Retry-After': '60' },
      }),
      '/api/aviso',
    );
  }

  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = await readBodyWithLimit(request, TIP_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return withSecurityHeaders(new Response('Paquete demasiado grande', { status: 413 }), '/api/aviso');
    }
    return withSecurityHeaders(new Response('Lectura interrumpida', { status: 400 }), '/api/aviso');
  }

  // Validar tamaño fijo exacto y cabecera mágica "BSAV" versión 0x02
  if (
    bytes.byteLength !== TIP_EXACT_BYTES ||
    bytes[0] !== 0x42 ||
    bytes[1] !== 0x53 ||
    bytes[2] !== 0x41 ||
    bytes[3] !== 0x56 ||
    bytes[4] !== 0x02 ||
    bytes[5] !== 0x00
  ) {
    return withSecurityHeaders(new Response('Formato o tamaño de paquete inválido', { status: 400 }), '/api/aviso');
  }

  // Verificar que el paquete haya sido cifrado con la clave pública activa (kid)
  const packetKid = toHex(bytes.subarray(6, 14));
  if (packetKid !== ACTIVE_KEY_KID) {
    return withSecurityHeaders(
      new Response('Clave pública desactualizada; recargá la página e intentá nuevamente', { status: 409 }),
      '/api/aviso',
    );
  }

  const hashBuf = await crypto.subtle.digest('SHA-256', bytes);
  const hashHex = toHex(new Uint8Array(hashBuf));

  const powOk = await verifyTipProofOfWork(request.headers.get('x-brechas-pow'), hashHex);
  if (!powOk) {
    return withSecurityHeaders(new Response('Prueba anti-spam inválida o expirada', { status: 400 }), '/api/aviso');
  }

  // Clave opaca sin fecha en claro y almacenamiento Base64 ASCII (compatible con KV UI y PowerShell)
  const key = `aviso:${hashHex.slice(0, 32)}`;
  if (!recentTipHashes.has(hashHex)) {
    while (recentTipHashes.size >= MAX_RECENT_HASHES) {
      const oldest = recentTipHashes.values().next().value;
      if (oldest === undefined) break;
      recentTipHashes.delete(oldest);
    }
    recentTipHashes.add(hashHex);

    const existing = await env.AVISOS_KV.get(key);
    if (existing === null) {
      await env.AVISOS_KV.put(key, bytesToBase64(bytes), { expirationTtl: 60 * 60 * 24 * 30 });
    }
  }

  return withSecurityHeaders(new Response(null, { status: 201 }), '/api/aviso');
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const cleanPath = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, '') : url.pathname;
    if (cleanPath === '/mcp') {
      return handleMcp(request, env);
    }
    if (cleanPath === '/api/aviso') {
      return handleTip(request, env);
    }
    if (cleanPath === '/api' || cleanPath.startsWith('/api/')) {
      return withSecurityHeaders(new Response('Not Found', { status: 404 }), url.pathname);
    }
    const assetResponse = await env.ASSETS.fetch(request);
    return withSecurityHeaders(assetResponse, url.pathname);
  },
};
