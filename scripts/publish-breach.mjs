#!/usr/bin/env node
/**
 * Brechas Sur — Generador y actualizador automatizado de fichas desde inputs estructurados
 * (pensado para el formulario web de Forgejo Actions o uso por CLI).
 *
 * Lee los parámetros desde variables de entorno (BREACH_*) o argumentos CLI,
 * obtiene automáticamente título, medio y fecha de cada URL pública HTTPS verificada,
 * genera recomendaciones ciudadanas por tipo de dato expuesto y escribe data/brechas/<id>.json.
 */

import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = path.resolve(process.cwd(), 'data', 'brechas');
const USER_AGENT = 'Mozilla/5.0 (compatible; BrechasSurPublisher/1.0; +https://brechassur.org)';
const FETCH_TIMEOUT_MS = 10000;
const FORBIDDEN_HOST_RE = /(\.onion$|t\.me\/|telegram\.me\/|mega\.nz\/|anonfiles|breachforums|news\.google\.com)/i;

const VALID_COUNTRIES = new Set(['AR', 'BR', 'CL', 'CO', 'PE', 'UY', 'PY', 'EC', 'BO', 'VE', 'REG']);
const VALID_ENTITY_TYPES = new Set(['publico', 'privado', 'proveedor']);
const VALID_SECTORS = new Set([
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
]);
const VALID_RISKS = new Set(['critico', 'alto', 'medio', 'bajo']);
const VALID_VECTORS = new Set([
  'ransomware',
  'cadena-suministro',
  'credenciales',
  'acceso-interno',
  'configuracion',
  'acceso-no-autorizado',
  'defacement',
]);
const VALID_STATUS = new Set(['confirmado', 'en-investigacion', 'reivindicado']);
const VALID_DATA_TYPES = new Set([
  'identidad',
  'biometricos',
  'salud',
  'bancarios',
  'fiscales',
  'credenciales',
  'contacto',
  'laborales',
  'documentos',
]);

const DEFAULT_RECOMMENDATIONS = {
  identidad:
    'Revisá periódicamente tu informe crediticio y activá alertas ante altas no solicitadas de cuentas, tarjetas o líneas telefónicas.',
  biometricos:
    'Activá segundo factor de autenticación mediante app (TOTP) o passkeys en bancos y billeteras para no depender únicamente de validación facial remota.',
  salud:
    'Desconfiá de llamadas o mensajes de WhatsApp sobre turnos, recetas o reintegros que pidan claves bancarias o transferencias; verificá siempre por canales oficiales.',
  bancarios:
    'Revisá los últimos movimientos de tus cuentas y tarjetas, activá alertas push y desconocé de inmediato cualquier consumo no autorizado.',
  fiscales:
    'No abras adjuntos ni enlaces de supuestas intimaciones fiscales por correo o WhatsApp; ingresá siempre tipeando el portal oficial del organismo tributario.',
  credenciales:
    'Cambiá de inmediato tu contraseña en el servicio afectado y en cualquier otro sitio donde la hayas reutilizado, y activá verificación en dos pasos (2FA).',
  contacto:
    'Extremá la cautela frente a correos, SMS o mensajes de WhatsApp que mencionen a la entidad afectada para inducir pagos o robos de credenciales.',
  laborales:
    'Verificá por canales internos alternativos cualquier correo urgente de supuesta área de RR. HH. o finanzas que solicite cambios de cuenta o descarga de planillas.',
  documentos:
    'Desconfiá de comunicaciones que citen números de expediente, contratos o trámites reales para exigir pagos urgentes o abrir archivos adjuntos.',
};

function slugify(str) {
  return (str || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

function decodeEntities(str) {
  if (!str) return '';
  return str
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function todayIso() {
  return new Date().toISOString().slice(0, 10);
}

function extractIsoDate(raw) {
  if (!raw) return null;
  const isoMatch = String(raw).match(/\b(20\d{2}-\d{2}-\d{2})\b/);
  if (isoMatch) return isoMatch[1];
  const d = new Date(raw);
  if (!Number.isNaN(d.getTime()) && d.getUTCFullYear() >= 2020 && d.getUTCFullYear() <= 2035) {
    return d.toISOString().slice(0, 10);
  }
  return null;
}

function extractDateFromUrl(urlStr) {
  const m = urlStr.match(/\/(20\d{2})\/(\d{2})\/(\d{2})\b/) || urlStr.match(/\b(20\d{2}-\d{2}-\d{2})\b/);
  if (!m) return null;
  if (m.length === 4) return `${m[1]}-${m[2]}-${m[3]}`;
  return m[1];
}

function fallbackTitleFromUrl(urlObj) {
  const seg = urlObj.pathname
    .split('/')
    .filter(Boolean)
    .pop() || 'Nota periodística';
  const cleaned = decodeURIComponent(seg)
    .replace(/\.(html?|php|aspx?|ghtml|shtml)$/i, '')
    .replace(/[-_]+/g, ' ')
    .trim();
  if (cleaned.length < 4) return `Cobertura en ${urlObj.hostname.replace(/^www\./, '')}`;
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

function fallbackPublisherFromHost(hostname) {
  const bare = hostname.replace(/^www\./i, '');
  const parts = bare.split('.');
  const core = parts.length >= 2 ? parts[0] : bare;
  return core.charAt(0).toUpperCase() + core.slice(1);
}

function getMetaContent(html, attrName, attrVal) {
  const escaped = attrVal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re1 = new RegExp(
    `<meta[^>]*\\b${attrName}=["']${escaped}["'][^>]*\\bcontent=["']([^"']+)["'][^>]*>`,
    'i'
  );
  const re2 = new RegExp(
    `<meta[^>]*\\bcontent=["']([^"']+)["'][^>]*\\b${attrName}=["']${escaped}["'][^>]*>`,
    'i'
  );
  const m = html.match(re1) || html.match(re2);
  return m ? decodeEntities(m[1]) : '';
}

async function fetchSourceMetadata(urlStr, fallbackDate) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new Error(`URL inválida: ${urlStr}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Las fuentes deben usar HTTPS: ${urlStr}`);
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  if (!cleanPath || /^\/(es|en|pt)$/i.test(cleanPath)) {
    throw new Error(`La URL debe apuntar a un artículo o comunicado específico, no a la raíz: ${urlStr}`);
  }
  if (FORBIDDEN_HOST_RE.test(parsed.hostname + parsed.pathname)) {
    throw new Error(`URL rechazada por política editorial (o enlace intermedio de Google News): ${urlStr}`);
  }

  let title = '';
  let publisher = '';
  let date = extractDateFromUrl(urlStr);

  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
    const res = await fetch(urlStr, {
      signal: ctrl.signal,
      redirect: 'follow',
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
      },
    });
    clearTimeout(timer);

    if (res.ok) {
      const html = (await res.text()).slice(0, 120000);
      title =
        getMetaContent(html, 'property', 'og:title') ||
        getMetaContent(html, 'name', 'twitter:title') ||
        decodeEntities((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '');

      publisher =
        getMetaContent(html, 'property', 'og:site_name') ||
        getMetaContent(html, 'name', 'application-name') ||
        getMetaContent(html, 'name', 'publisher');

      if (!date) {
        const metaDate =
          getMetaContent(html, 'property', 'article:published_time') ||
          getMetaContent(html, 'name', 'pubdate') ||
          getMetaContent(html, 'name', 'publishdate') ||
          getMetaContent(html, 'itemprop', 'datePublished') ||
          (html.match(/"datePublished"\s*:\s*"([^"]+)"/i) || [])[1] ||
          '';
        date = extractIsoDate(metaDate);
      }
    }
  } catch (err) {
    console.warn(`Aviso: no se pudo leer metadata de ${urlStr} (${err.message}); se usarán valores por defecto.`);
  }

  // Limpiar sufijos " | Nombre del medio" o " - Nombre del medio"
  if (title && publisher) {
    const escPub = publisher.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    title = title.replace(new RegExp(`\\s*[|\\-–—]\\s*${escPub}\\s*$`, 'i'), '').trim();
  }

  return {
    title: title && title.length >= 4 ? title.slice(0, 220) : fallbackTitleFromUrl(parsed),
    publisher: publisher && publisher.length >= 2 ? publisher.slice(0, 80) : fallbackPublisherFromHost(parsed.hostname),
    url: urlStr,
    date: date || fallbackDate || todayIso(),
  };
}

function parseExtras(raw) {
  const map = {};
  if (!raw || !raw.trim()) return map;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim().toLowerCase();
    const v = part.slice(idx + 1).trim();
    if (k && v) map[k] = v;
  }
  return map;
}

function parseUrls(raw) {
  return (raw || '')
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseClassification(raw) {
  const parts = (raw || '')
    .split('|')
    .map((s) => s.trim().toLowerCase());
  if (parts.length !== 5) {
    throw new Error(
      `classification debe tener 5 valores separados por "|": entityType | sector | risk | vector | status (recibido: "${raw}")`
    );
  }
  const [entityType, sector, risk, vector, status] = parts;
  if (!VALID_ENTITY_TYPES.has(entityType)) {
    throw new Error(`entityType inválido ("${entityType}"). Válidos: ${[...VALID_ENTITY_TYPES].join(', ')}`);
  }
  if (!VALID_SECTORS.has(sector)) {
    throw new Error(`sector inválido ("${sector}"). Válidos: ${[...VALID_SECTORS].join(', ')}`);
  }
  if (!VALID_RISKS.has(risk)) {
    throw new Error(`risk inválido ("${risk}"). Válidos: ${[...VALID_RISKS].join(', ')}`);
  }
  if (!VALID_VECTORS.has(vector)) {
    throw new Error(`vector inválido ("${vector}"). Válidos: ${[...VALID_VECTORS].join(', ')}`);
  }
  if (!VALID_STATUS.has(status)) {
    throw new Error(`status inválido ("${status}"). Válidos: ${[...VALID_STATUS].join(', ')}`);
  }
  return { entityType, sector, risk, vector, status };
}

function parseExposedData(raw) {
  const list = (raw || '')
    .split(/[,|]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (list.length === 0) {
    throw new Error(`exposed_data debe incluir al menos un tipo de dato. Válidos: ${[...VALID_DATA_TYPES].join(', ')}`);
  }
  for (const dt of list) {
    if (!VALID_DATA_TYPES.has(dt)) {
      throw new Error(`Tipo de dato inválido ("${dt}"). Válidos: ${[...VALID_DATA_TYPES].join(', ')}`);
    }
  }
  return [...new Set(list)];
}

function buildRecommendations(exposedData, customRecs) {
  if (customRecs) {
    const parsed = customRecs
      .split('||')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsed.length > 0) return parsed;
  }
  const recs = [];
  for (const dt of exposedData) {
    if (DEFAULT_RECOMMENDATIONS[dt] && recs.length < 3) {
      recs.push(DEFAULT_RECOMMENDATIONS[dt]);
    }
  }
  if (recs.length === 0) {
    recs.push(DEFAULT_RECOMMENDATIONS.contacto);
  }
  return recs;
}

async function main() {
  const rawEntity = (process.env.BREACH_ENTITY || '').trim();
  const rawCountry = (process.env.BREACH_COUNTRY || '').trim().toUpperCase();
  const rawUrls = (process.env.BREACH_SOURCE_URLS || '').trim();
  const rawClassification = (process.env.BREACH_CLASSIFICATION || '').trim();
  const rawExposedData = (process.env.BREACH_EXPOSED_DATA || '').trim();
  const rawSummary = (process.env.BREACH_SUMMARY || '').trim();
  const rawDetails = (process.env.BREACH_DETAILS || '').trim();
  const rawOfficialResponse = (process.env.BREACH_OFFICIAL_RESPONSE || '').trim();
  const extras = parseExtras(process.env.BREACH_EXTRAS || '');

  if (!rawEntity) {
    throw new Error('El campo "entity" es obligatorio (nombre de entidad o "update:<id>" para actualizar una ficha existente).');
  }

  const urls = parseUrls(rawUrls);
  if (urls.length === 0) {
    throw new Error('El campo "source_urls" debe incluir al menos una URL pública HTTPS directa.');
  }

  const isUpdate = rawEntity.toLowerCase().startsWith('update:');
  const fallbackDate = extras.disclosuredate || todayIso();

  console.log(`Consultando metadata de ${urls.length} fuente(s)...`);
  const fetchedSources = [];
  for (const u of urls) {
    fetchedSources.push(await fetchSourceMetadata(u, fallbackDate));
  }

  let record;
  let targetFile;
  let action;

  if (isUpdate) {
    const existingId = rawEntity.slice('update:'.length).trim().toLowerCase();
    targetFile = path.join(DATA_DIR, `${existingId}.json`);
    if (!fs.existsSync(targetFile)) {
      throw new Error(`No existe la ficha a actualizar: data/brechas/${existingId}.json`);
    }
    record = JSON.parse(fs.readFileSync(targetFile, 'utf-8'));
    action = 'updated';

    if (rawClassification) {
      const cls = parseClassification(rawClassification);
      record.entityType = cls.entityType;
      record.sector = cls.sector;
      record.risk = cls.risk;
      record.vector = cls.vector;
      record.status = cls.status;
    }
    if (rawExposedData) {
      record.exposedData = parseExposedData(rawExposedData);
    }
    if (rawSummary) record.summary = rawSummary;
    if (rawDetails) record.details = rawDetails;
    if (rawOfficialResponse) record.officialResponse = rawOfficialResponse;
    if (extras.affected) record.affectedCountLabel = extras.affected;
    if (extras.records && Number.isFinite(Number(extras.records))) {
      record.affectedRecordsApprox = Math.round(Number(extras.records));
    }
    if (extras.actor) record.threatActor = extras.actor;
    if (extras.provider) record.supplyChainProvider = extras.provider;
    if (extras.recommendations) {
      record.recommendations = buildRecommendations(record.exposedData, extras.recommendations);
    }

    const existingUrlSet = new Set(record.sources.map((s) => s.url.replace(/\/+$/, '').toLowerCase()));
    for (const src of fetchedSources) {
      const norm = src.url.replace(/\/+$/, '').toLowerCase();
      if (!existingUrlSet.has(norm)) {
        record.sources.push(src);
        existingUrlSet.add(norm);
      }
    }
  } else {
    if (!VALID_COUNTRIES.has(rawCountry)) {
      throw new Error(`country inválido ("${rawCountry}"). Válidos: ${[...VALID_COUNTRIES].join(', ')}`);
    }
    if (!rawSummary || rawSummary.length < 10) {
      throw new Error('El campo "summary" es obligatorio para crear una nueva ficha.');
    }

    if (!rawClassification) {
      throw new Error(
        'El campo "classification" es obligatorio para nuevas fichas: entityType | sector | risk | vector | status (ej: privado | finanzas | alto | acceso-no-autorizado | confirmado)'
      );
    }
    if (!rawExposedData) {
      throw new Error(
        `El campo "exposed_data" es obligatorio para nuevas fichas. Válidos: ${[...VALID_DATA_TYPES].join(', ')}`
      );
    }

    const cls = parseClassification(rawClassification);
    const exposedData = parseExposedData(rawExposedData);

    const disclosureDate =
      extractIsoDate(extras.disclosuredate) ||
      fetchedSources.map((s) => s.date).sort()[0] ||
      todayIso();
    const incidentDate =
      extras.incidentdate && /^\d{4}(-\d{2})?(-\d{2})?$/.test(extras.incidentdate)
        ? extras.incidentdate
        : disclosureDate.slice(0, 7);

    const year = disclosureDate.slice(0, 4);
    const entitySlug = extras.slug ? slugify(extras.slug) : slugify(rawEntity);
    const id = extras.id ? slugify(extras.id) : `${rawCountry.toLowerCase()}-${entitySlug}-${year}`;
    targetFile = path.join(DATA_DIR, `${id}.json`);
    if (fs.existsSync(targetFile)) {
      throw new Error(
        `Ya existe data/brechas/${id}.json. Si querés actualizarla, usá entity="update:${id}", o indicá otro id en extras (ej: id=${id}-2).`
      );
    }

    record = {
      id,
      entity: rawEntity,
      entitySlug,
      entityType: cls.entityType,
      country: rawCountry,
      ...(extras.countries
        ? {
            affectedCountries: extras.countries
              .split(',')
              .map((c) => c.trim().toUpperCase())
              .filter((c) => VALID_COUNTRIES.has(c)),
          }
        : {}),
      sector: cls.sector,
      incidentDate,
      disclosureDate,
      risk: cls.risk,
      vector: cls.vector,
      ...(extras.provider ? { supplyChainProvider: extras.provider } : {}),
      ...(extras.actor ? { threatActor: extras.actor } : {}),
      affectedCountLabel: extras.affected || 'Alcance bajo evaluación pública',
      ...(extras.records && Number.isFinite(Number(extras.records))
        ? { affectedRecordsApprox: Math.round(Number(extras.records)) }
        : {}),
      exposedData,
      summary: rawSummary,
      details: rawDetails || rawSummary,
      officialResponse:
        rawOfficialResponse ||
        'Sin comunicado oficial detallado al momento de publicación; se actualizará cuando la entidad o el regulador publiquen nueva información.',
      recommendations: buildRecommendations(exposedData, extras.recommendations),
      status: cls.status,
      sources: fetchedSources,
    };
    action = 'created';
  }

  fs.writeFileSync(targetFile, JSON.stringify(record, null, 2) + '\n', 'utf-8');

  // Exportar outputs para Forgejo/GitHub Actions si GITHUB_OUTPUT está presente
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `breach_id=${record.id}\nbreach_file=data/brechas/${record.id}.json\nbreach_action=${action}\nbreach_entity=${record.entity.replace(/\r?\n/g, ' ')}\nbreach_country=${record.country}\n`
    );
  }

  console.log(`\nOK (${action}): data/brechas/${record.id}.json`);
  console.log(JSON.stringify(record, null, 2));
}

main().catch((err) => {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
});
