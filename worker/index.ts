/**
 * Cloudflare Worker opcional para Brechas Sur:
 * - Sirve los archivos estáticos compilados de Astro (ASSETS)
 * - Expone POST /mcp (Model Context Protocol sobre HTTP) para consultar el registro
 * - Expone POST /api/aviso para almacenar avisos cifrados en KV con TTL de 30 días
 */

interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  AVISOS_KV?: {
    put(key: string, value: ArrayBuffer | string, opts?: { expirationTtl?: number }): Promise<void>;
    get(key: string): Promise<string | null>;
  };
}

interface BreachDataset {
  stats: Record<string, unknown>;
  breaches: Array<{
    id: string;
    entity: string;
    country: string;
    affectedCountries?: string[];
    sector: string;
    risk: string;
    disclosureDate: string;
    vector: string;
    exposedData: string[];
    summary: string;
    details: string;
    recommendations: string[];
    sources: Array<{ title: string; publisher: string; url: string; date: string }>;
  }>;
}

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

async function loadDataset(env: Env, origin: string): Promise<BreachDataset> {
  const res = await env.ASSETS.fetch(new Request(`${origin}/datos/brechas.json`));
  if (!res.ok) throw new Error('No se pudo cargar /datos/brechas.json');
  return (await res.json()) as BreachDataset;
}

function jsonRpc(id: unknown, result: unknown): Response {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id, result }), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

function jsonRpcError(id: unknown, code: number, message: string): Response {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }), {
    status: 400,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

async function handleMcp(request: Request, env: Env): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      },
    });
  }
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  let body: { id?: unknown; method?: string; params?: Record<string, unknown> };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return jsonRpcError(null, -32700, 'JSON inválido');
  }

  const origin = new URL(request.url).origin;

  if (body.method === 'initialize') {
    return jsonRpc(body.id ?? null, {
      protocolVersion: '2025-03-26',
      capabilities: { tools: {} },
      serverInfo: { name: 'brechas-sur', version: '1.0.0' },
    });
  }

  if (body.method === 'tools/list') {
    return jsonRpc(body.id ?? null, { tools: MCP_TOOLS });
  }

  if (body.method === 'tools/call') {
    const params = body.params || {};
    const name = String(params.name || '');
    const args = (params.arguments || {}) as Record<string, unknown>;
    const dataset = await loadDataset(env, origin);

    if (name === 'get_regional_stats') {
      return jsonRpc(body.id ?? null, {
        content: [{ type: 'text', text: JSON.stringify(dataset.stats, null, 2) }],
      });
    }

    if (name === 'get_breach') {
      const id = String(args.id || '');
      const found = dataset.breaches.find((b) => b.id === id);
      if (!found) {
        return jsonRpc(body.id ?? null, {
          isError: true,
          content: [{ type: 'text', text: `No se encontró ninguna ficha con id "${id}".` }],
        });
      }
      return jsonRpc(body.id ?? null, {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ ...found, url: `${origin}/brecha/${found.id}/` }, null, 2),
          },
        ],
      });
    }

    if (name === 'search_breaches') {
      const q = String(args.query || '').trim().toLowerCase();
      const country = String(args.country || '').trim().toUpperCase();
      const risk = String(args.risk || '').trim().toLowerCase();
      const dataType = String(args.dataType || '').trim().toLowerCase();
      const limit = Math.min(Math.max(Number(args.limit) || 10, 1), 25);

      const matches = dataset.breaches
        .filter((b) => {
          if (country && b.country !== country && !(b.affectedCountries || []).includes(country)) {
            return false;
          }
          if (risk && b.risk !== risk) return false;
          if (dataType && !b.exposedData.includes(dataType)) return false;
          if (q) {
            const hay = `${b.entity} ${b.summary} ${b.details} ${b.sector} ${b.vector}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        })
        .slice(0, limit)
        .map((b) => ({
          id: b.id,
          entity: b.entity,
          country: b.country,
          risk: b.risk,
          disclosureDate: b.disclosureDate,
          exposedData: b.exposedData,
          summary: b.summary,
          url: `${origin}/brecha/${b.id}/`,
        }));

      return jsonRpc(body.id ?? null, {
        content: [{ type: 'text', text: JSON.stringify({ count: matches.length, results: matches }, null, 2) }],
      });
    }

    return jsonRpcError(body.id ?? null, -32601, `Herramienta desconocida: ${name}`);
  }

  return jsonRpcError(body.id ?? null, -32601, `Método no soportado: ${body.method}`);
}

async function handleTip(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }
  if (!env.AVISOS_KV) {
    return new Response('KV no configurado en esta instancia', { status: 503 });
  }

  const buf = await request.arrayBuffer();
  // RSA-4096 wrapped key (512 bytes) + 12 bytes IV + encrypted payload; límite 16 KB
  if (buf.byteLength < 540 || buf.byteLength > 16384) {
    return new Response('Tamaño de paquete inválido', { status: 400 });
  }

  const hashBuf = await crypto.subtle.digest('SHA-256', buf);
  const hashHex = Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const key = `aviso:${new Date().toISOString().slice(0, 10)}:${hashHex.slice(0, 24)}`;
  const existing = await env.AVISOS_KV.get(key);
  if (existing !== null) {
    return new Response(null, { status: 409 });
  }

  await env.AVISOS_KV.put(key, buf, { expirationTtl: 60 * 60 * 24 * 30 });
  return new Response(null, { status: 201 });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/mcp') {
      return handleMcp(request, env);
    }
    if (url.pathname === '/api/aviso') {
      return handleTip(request, env);
    }
    return env.ASSETS.fetch(request);
  },
};
