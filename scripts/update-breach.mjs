#!/usr/bin/env node
/**
 * Radar Brechas — Actualizador dedicado de fichas existentes en data/brechas/<id>.json.
 *
 * Permite corregir o enriquecer cualquier campo de una brecha ya publicada sin necesidad
 * de aportar una nueva URL, o bien agregar nuevas fuentes verificadas (con enriquecimiento
 * opcional mediante Gemini o heurística conservadora).
 *
 * Uso vía variables de entorno (Forgejo / GitHub Actions):
 *   BREACH_ID                 (obligatorio) ID, archivo .json o URL /brecha/<id>/
 *   BREACH_SOURCE_URLS        (opcional)    Nueva(s) URL(s) HTTPS directas a agregar
 *   BREACH_STATUS             (opcional)    KEEP | confirmado | en-investigacion | reivindicado
 *   BREACH_RISK               (opcional)    KEEP | critico | alto | medio | bajo
 *   BREACH_OFFICIAL_RESPONSE  (opcional)    Reemplaza respuesta oficial (prefijo "+ " para anexar)
 *   BREACH_SUMMARY            (opcional)    Reemplaza resumen breve
 *   BREACH_DETAILS            (opcional)    Reemplaza detalle (prefijo "+ " para anexar)
 *   BREACH_EXPOSED_DATA       (opcional)    Reemplaza lista o ajusta con "+tipo, -tipo"
 *   BREACH_FIELDS             (opcional)    Pares clave=valor separados por ";"
 *   BREACH_DRY_RUN            (opcional)    "true" para previsualizar sin escribir archivos
 *
 * También admite flags CLI equivalentes:
 *   node scripts/update-breach.mjs --id <id> --status confirmado --fields "sector=turismo; entity=Doppelmayr" [--dry-run]
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  DATA_DIR,
  VALID_COUNTRIES,
  VALID_ENTITY_TYPES,
  VALID_SECTORS,
  VALID_RISKS,
  VALID_VECTORS,
  VALID_STATUS,
  VALID_DATA_TYPES,
  normalizeAscii,
  slugify,
  todayIso,
  extractIsoDate,
  fetchSourcePage,
  inferFromHeuristics,
  parseUrls,
  parseExposedData,
  buildRecommendations,
} from './publish-breach.mjs';

const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const PLACEHOLDER_OFFICIAL_RE = /^Sin comunicado oficial detallado al momento de publicación/i;
const PLACEHOLDER_AFFECTED_RE = /^Alcance bajo evaluación pública$/i;

const FIELD_KEY_ALIASES = {
  entity: 'entity',
  slug: 'entitySlug',
  entityslug: 'entitySlug',
  country: 'country',
  countries: 'affectedCountries',
  affectedcountries: 'affectedCountries',
  entitytype: 'entityType',
  sector: 'sector',
  vector: 'vector',
  status: 'status',
  risk: 'risk',
  incidentdate: 'incidentDate',
  disclosuredate: 'disclosureDate',
  affected: 'affectedCountLabel',
  affectedcountlabel: 'affectedCountLabel',
  records: 'affectedRecordsApprox',
  affectedrecordsapprox: 'affectedRecordsApprox',
  actor: 'threatActor',
  threatactor: 'threatActor',
  provider: 'supplyChainProvider',
  supplychainprovider: 'supplyChainProvider',
  recommendations: 'recommendations',
  removesource: 'removeSources',
  removesources: 'removeSources',
  clear: 'clear',
  newid: 'newId',
  id: 'newId',
  autoenrich: 'autoEnrich',
};

const CLEARABLE_FIELDS = {
  actor: 'threatActor',
  threatactor: 'threatActor',
  provider: 'supplyChainProvider',
  supplychainprovider: 'supplyChainProvider',
  records: 'affectedRecordsApprox',
  affectedrecordsapprox: 'affectedRecordsApprox',
  countries: 'affectedCountries',
  affectedcountries: 'affectedCountries',
};

function sanitizeSingleLine(str) {
  return String(str || '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeUrlKey(urlStr) {
  try {
    const u = new URL(urlStr.trim());
    u.hostname = u.hostname.toLowerCase();
    const cleanPath = u.pathname.replace(/\/+$/, '');
    return `${u.protocol}//${u.hostname}${cleanPath}${u.search}`.toLowerCase();
  } catch {
    return String(urlStr || '')
      .trim()
      .replace(/\/+$/, '')
      .toLowerCase();
  }
}

function normalizeBreachIdInput(raw) {
  let value = String(raw || '').trim();
  if (!value) return '';

  // Permitir URLs tipo https://radarbrechas.com.ar/brecha/<id>/ o /brecha/<id>/
  const urlMatch = value.match(/\/brecha\/([^/?#]+)/i);
  if (urlMatch) {
    value = urlMatch[1];
  }

  value = value
    .replace(/^update:/i, '')
    .replace(/^data[\\/]+brechas[\\/]+/i, '')
    .replace(/\.json$/i, '')
    .replace(/^\/+|\/+$/g, '')
    .trim()
    .toLowerCase();

  return value;
}

function findMatchingIds(query) {
  if (!fs.existsSync(DATA_DIR)) return [];
  const normQuery = normalizeAscii(query);
  const files = fs
    .readdirSync(DATA_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort();
  const matches = [];
  for (const file of files) {
    const id = file.replace(/\.json$/, '');
    try {
      const rec = JSON.parse(fs.readFileSync(path.join(DATA_DIR, file), 'utf-8'));
      const haystack = normalizeAscii(`${id} ${rec.entitySlug || ''} ${rec.entity || ''}`);
      if (haystack.includes(normQuery)) {
        matches.push(`${id} (${rec.entity})`);
      }
    } catch {
      if (id.includes(normQuery)) matches.push(id);
    }
    if (matches.length >= 8) break;
  }
  return matches;
}

function listOtherFilesWithSlug(entitySlug, excludeId) {
  const files = fs
    .readdirSync(DATA_DIR)
    .filter((f) => f.endsWith('.json') && f !== `${excludeId}.json`);
  const matches = [];
  for (const file of files) {
    try {
      const rec = JSON.parse(fs.readFileSync(path.join(DATA_DIR, file), 'utf-8'));
      if (rec.entitySlug === entitySlug) {
        matches.push({ file, record: rec });
      }
    } catch {
      // ignore malformed unrelated files; verify-data.mjs catches them
    }
  }
  return matches;
}

function parseFields(raw) {
  const result = {};
  if (!raw || !raw.trim()) return result;

  for (const rawPart of raw.split(';')) {
    const part = rawPart.trim();
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      throw new Error(
        `Entrada inválida en "fields": "${part}". Usá formato clave=valor separado por ";".`
      );
    }
    const rawKey = part.slice(0, eqIdx).trim().toLowerCase();
    const value = part.slice(eqIdx + 1).trim();
    const canonical = FIELD_KEY_ALIASES[rawKey];
    if (!canonical) {
      const validList = [
        'entity',
        'slug',
        'country',
        'countries',
        'entityType',
        'sector',
        'vector',
        'status',
        'risk',
        'incidentDate',
        'disclosureDate',
        'affected',
        'records',
        'actor',
        'provider',
        'recommendations',
        'removeSource',
        'clear',
        'newId',
        'autoEnrich',
      ].join(', ');
      throw new Error(`Campo desconocido en "fields": "${rawKey}". Claves válidas: ${validList}`);
    }
    if (!value) {
      throw new Error(
        `El campo "${rawKey}" en "fields" está vacío. Para eliminar un campo opcional usá clear=${rawKey}.`
      );
    }
    result[canonical] = value;
  }

  return result;
}

function applyExposedDataUpdate(existingList, rawInput) {
  const tokens = rawInput
    .split(/[,|]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (tokens.length === 0) return existingList;

  const hasIncremental = tokens.some((t) => t.startsWith('+') || t.startsWith('-'));
  if (!hasIncremental) {
    return parseExposedData(rawInput);
  }

  if (tokens.some((t) => !t.startsWith('+') && !t.startsWith('-'))) {
    throw new Error(
      'En "exposed_data", si usás modo incremental (+ / -), todos los elementos deben empezar con "+" o "-" (ej: "+laborales, -bancarios").'
    );
  }

  const next = new Set(existingList);
  for (const tok of tokens) {
    const op = tok[0];
    const dt = tok.slice(1).trim();
    if (!VALID_DATA_TYPES.has(dt)) {
      throw new Error(
        `Tipo de dato inválido ("${dt}"). Válidos: ${[...VALID_DATA_TYPES].join(', ')}`
      );
    }
    if (op === '+') next.add(dt);
    else next.delete(dt);
  }

  const arr = [...next];
  if (arr.length === 0) {
    throw new Error('La ficha debe conservar al menos un tipo de dato en exposedData.');
  }
  return arr;
}

function applyAppendOrReplace(existingText, rawInput, { replacePlaceholder = false } = {}) {
  const trimmed = rawInput.trim();
  if (!trimmed) return existingText;
  if (trimmed.startsWith('+')) {
    const addition = trimmed.slice(1).trim();
    if (!addition) return existingText;
    if (replacePlaceholder && PLACEHOLDER_OFFICIAL_RE.test(existingText || '')) {
      return addition;
    }
    return `${String(existingText || '').trimEnd()} ${addition}`.trim();
  }
  return trimmed;
}

function isTruthyFlag(val) {
  return /^(1|true|si|sí|yes|on)$/i.test(String(val || '').trim());
}

async function tryGeminiUpdateMerge(existingRecord, fetchedPages) {
  const apiKey = process.env.GEMINI_API_KEY || '';
  if (!apiKey || fetchedPages.length === 0) return null;

  const articlesContext = fetchedPages
    .map(
      (p, i) =>
        `Nueva fuente ${i + 1}: ${p.source.publisher} (${p.source.date})\nTítulo: ${p.source.title}\nDescripción: ${p.description}\nExtracto: ${p.paragraphs.slice(0, 6).join(' ').slice(0, 2200)}`
    )
    .join('\n\n');

  const prompt = `Sos editor de Radar Brechas, un registro ciudadano en español (rioplatense neutro) de brechas de seguridad en Sudamérica.
Tenés una ficha JSON YA EXISTENTE y una o más NUEVAS FUENTES públicas sobre el mismo incidente.
Tu tarea es actualizar SOLO los campos que reciban información nueva o confirmada en las nuevas fuentes, conservando los datos ya verificados de la ficha existente sin perder contexto.

Devolvé un objeto JSON válido con los campos actualizados (podés omitir o repetir sin cambios los campos que no cambien):
{
  "status": "confirmado|en-investigacion|reivindicado",
  "risk": "critico|alto|medio|bajo",
  "vector": "ransomware|cadena-suministro|credenciales|acceso-interno|configuracion|acceso-no-autorizado|defacement",
  "threatActor": "string o null",
  "supplyChainProvider": "string o null",
  "affectedCountLabel": "Frase breve en español describiendo el alcance",
  "affectedRecordsApprox": numero entero o null,
  "exposedData": ["identidad","biometricos","salud","bancarios","fiscales","credenciales","contacto","laborales","documentos"],
  "summary": "Resumen claro en español de 1-2 oraciones",
  "details": "Detalle objetivo actualizado en español (2-5 oraciones) integrando hechos previos y novedades",
  "officialResponse": "Respuesta oficial actualizada de la entidad o regulador en español",
  "recommendations": ["2-3 recomendaciones prácticas en español para personas afectadas"]
}

Reglas:
- Escribí siempre en español claro aunque la fuente esté en inglés o portugués.
- No inventes cifras ni afirmaciones ausentes en las fuentes.
- No borres información verificada existente salvo que una fuente oficial más reciente la corrija explícitamente.

FICHA EXISTENTE:
${JSON.stringify(existingRecord, null, 2)}

NUEVAS FUENTES:
${articlesContext}`;

  try {
    const model = process.env.GEMINI_MODEL || 'gemini-2.5-flash';
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 20000);
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            temperature: 0.1,
            responseMimeType: 'application/json',
          },
        }),
      }
    );
    clearTimeout(timer);
    if (!res.ok) {
      console.warn(`Aviso: Gemini API devolvió HTTP ${res.status}; se usará enriquecimiento local.`);
      return null;
    }
    const data = await res.json();
    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    const parsed = JSON.parse(rawText);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch (err) {
    console.warn(`Aviso: no se pudo enriquecer con Gemini (${err.message}); se usará enriquecimiento local.`);
    return null;
  }
}

function applyConservativeEnrichment(record, fetchedPages, aiMerged) {
  if (aiMerged) {
    console.log('Enriquecimiento automático: Gemini (fusión con ficha existente)');
    if (VALID_STATUS.has(aiMerged.status)) record.status = aiMerged.status;
    if (VALID_RISKS.has(aiMerged.risk)) record.risk = aiMerged.risk;
    if (VALID_VECTORS.has(aiMerged.vector)) record.vector = aiMerged.vector;
    if (typeof aiMerged.threatActor === 'string' && aiMerged.threatActor.trim().length >= 2) {
      record.threatActor = sanitizeSingleLine(aiMerged.threatActor);
    }
    if (
      typeof aiMerged.supplyChainProvider === 'string' &&
      aiMerged.supplyChainProvider.trim().length >= 2
    ) {
      record.supplyChainProvider = sanitizeSingleLine(aiMerged.supplyChainProvider);
    }
    if (
      typeof aiMerged.affectedCountLabel === 'string' &&
      aiMerged.affectedCountLabel.trim().length >= 3
    ) {
      record.affectedCountLabel = sanitizeSingleLine(aiMerged.affectedCountLabel);
    }
    if (
      Number.isFinite(Number(aiMerged.affectedRecordsApprox)) &&
      Number(aiMerged.affectedRecordsApprox) > 0
    ) {
      record.affectedRecordsApprox = Math.round(Number(aiMerged.affectedRecordsApprox));
    }
    if (Array.isArray(aiMerged.exposedData)) {
      const safe = [...new Set(aiMerged.exposedData.filter((d) => VALID_DATA_TYPES.has(d)))];
      if (safe.length > 0) record.exposedData = safe;
    }
    if (typeof aiMerged.summary === 'string' && aiMerged.summary.trim().length >= 15) {
      record.summary = sanitizeSingleLine(aiMerged.summary);
    }
    if (typeof aiMerged.details === 'string' && aiMerged.details.trim().length >= 15) {
      record.details = aiMerged.details.trim();
    }
    if (
      typeof aiMerged.officialResponse === 'string' &&
      aiMerged.officialResponse.trim().length >= 10
    ) {
      record.officialResponse = aiMerged.officialResponse.trim();
    }
    if (Array.isArray(aiMerged.recommendations)) {
      const recs = aiMerged.recommendations
        .map((r) => String(r).trim())
        .filter((r) => r.length >= 5)
        .slice(0, 4);
      if (recs.length > 0) record.recommendations = recs;
    }
    return;
  }

  console.log('Enriquecimiento automático: heurística local conservadora (sin GEMINI_API_KEY)');
  const heuristic = inferFromHeuristics(fetchedPages);

  if (
    PLACEHOLDER_OFFICIAL_RE.test(record.officialResponse || '') &&
    heuristic.officialResponse &&
    !PLACEHOLDER_OFFICIAL_RE.test(heuristic.officialResponse)
  ) {
    record.officialResponse = heuristic.officialResponse;
  }
  if (
    PLACEHOLDER_AFFECTED_RE.test(record.affectedCountLabel || '') &&
    heuristic.affectedCountLabel &&
    !PLACEHOLDER_AFFECTED_RE.test(heuristic.affectedCountLabel)
  ) {
    record.affectedCountLabel = sanitizeSingleLine(heuristic.affectedCountLabel);
  }
  if (!record.affectedRecordsApprox && heuristic.affectedRecordsApprox) {
    record.affectedRecordsApprox = heuristic.affectedRecordsApprox;
  }
  if (!record.threatActor && heuristic.threatActor) {
    record.threatActor = sanitizeSingleLine(heuristic.threatActor);
  }
  if (Array.isArray(heuristic.exposedData) && heuristic.exposedData.length > 0) {
    const mergedData = new Set(record.exposedData);
    for (const dt of heuristic.exposedData) {
      if (VALID_DATA_TYPES.has(dt)) mergedData.add(dt);
    }
    record.exposedData = [...mergedData];
  }
}

function canonicalizeRecord(record) {
  const ordered = {
    id: record.id,
    entity: record.entity,
    entitySlug: record.entitySlug,
    entityType: record.entityType,
    country: record.country,
  };
  if (Array.isArray(record.affectedCountries) && record.affectedCountries.length > 0) {
    ordered.affectedCountries = record.affectedCountries;
  }
  ordered.sector = record.sector;
  ordered.incidentDate = record.incidentDate;
  ordered.disclosureDate = record.disclosureDate;
  ordered.risk = record.risk;
  ordered.vector = record.vector;
  if (record.supplyChainProvider) ordered.supplyChainProvider = record.supplyChainProvider;
  if (record.threatActor) ordered.threatActor = record.threatActor;
  ordered.affectedCountLabel = record.affectedCountLabel;
  if (record.affectedRecordsApprox !== undefined) {
    ordered.affectedRecordsApprox = record.affectedRecordsApprox;
  }
  ordered.exposedData = record.exposedData;
  ordered.summary = record.summary;
  ordered.details = record.details;
  ordered.officialResponse = record.officialResponse;
  ordered.recommendations = record.recommendations;
  ordered.status = record.status;
  if (Array.isArray(record.updates) && record.updates.length > 0) {
    ordered.updates = record.updates;
  }
  ordered.sources = record.sources;
  return ordered;
}

function computeChangedFields(before, after) {
  const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
  const changed = [];
  for (const key of keys) {
    if (JSON.stringify(before[key]) !== JSON.stringify(after[key])) {
      changed.push(key);
    }
  }
  return changed;
}

function parseCliArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--dry-run') {
      args.dryRun = true;
      continue;
    }
    const next = argv[i + 1];
    if (token === '--id' && next !== undefined) {
      args.id = next;
      i++;
    } else if ((token === '--urls' || token === '--source-urls') && next !== undefined) {
      args.sourceUrls = next;
      i++;
    } else if (token === '--status' && next !== undefined) {
      args.status = next;
      i++;
    } else if (token === '--risk' && next !== undefined) {
      args.risk = next;
      i++;
    } else if (token === '--official-response' && next !== undefined) {
      args.officialResponse = next;
      i++;
    } else if (token === '--summary' && next !== undefined) {
      args.summary = next;
      i++;
    } else if (token === '--details' && next !== undefined) {
      args.details = next;
      i++;
    } else if (token === '--exposed-data' && next !== undefined) {
      args.exposedData = next;
      i++;
    } else if (token === '--fields' && next !== undefined) {
      args.fields = next;
      i++;
    } else if (token === '--update-title' && next !== undefined) {
      args.updateTitle = next;
      i++;
    } else if (token === '--update-summary' && next !== undefined) {
      args.updateSummary = next;
      i++;
    } else if (token === '--update-date' && next !== undefined) {
      args.updateDate = next;
      i++;
    } else if (token === '--help' || token === '-h') {
      console.log(`Uso:
  node scripts/update-breach.mjs --id <breach-id> [opciones]

Opciones:
  --id <id>                  ID de la ficha (obligatorio si no se define BREACH_ID)
  --source-urls <urls>       Nueva(s) URL(s) HTTPS directa(s) separadas por espacio o coma
  --status <estado>          confirmado | en-investigacion | reivindicado
  --risk <riesgo>            critico | alto | medio | bajo
  --official-response <txt>  Reemplaza respuesta oficial (prefijo "+ " para anexar)
  --summary <txt>            Reemplaza resumen breve
  --details <txt>            Reemplaza detalle (prefijo "+ " para anexar)
  --exposed-data <lista>     Reemplaza lista o ajusta con "+tipo, -tipo"
  --fields <k=v; ...>        entity, slug, country, countries, entityType, sector, vector,
                             incidentDate, disclosureDate, affected, records, actor, provider,
                             recommendations, removeSource, clear, newId, autoEnrich=true
  --dry-run                  Previsualiza cambios sin modificar archivos`);
      process.exit(0);
    } else {
      throw new Error(`Argumento no reconocido: "${token}". Usá --help para ver opciones.`);
    }
  }
  return args;
}

async function main() {
  const cli = parseCliArgs(process.argv.slice(2));

  const rawId = cli.id ?? process.env.BREACH_ID ?? '';
  const rawUrls = (cli.sourceUrls ?? process.env.BREACH_SOURCE_URLS ?? '').trim();
  const rawStatus = (cli.status ?? process.env.BREACH_STATUS ?? '').trim().toLowerCase();
  const rawRisk = (cli.risk ?? process.env.BREACH_RISK ?? '').trim().toLowerCase();
  const rawOfficialResponse = (
    cli.officialResponse ??
    process.env.BREACH_OFFICIAL_RESPONSE ??
    ''
  ).trim();
  const rawSummary = (cli.summary ?? process.env.BREACH_SUMMARY ?? '').trim();
  const rawDetails = (cli.details ?? process.env.BREACH_DETAILS ?? '').trim();
  const rawExposedData = (cli.exposedData ?? process.env.BREACH_EXPOSED_DATA ?? '').trim();
  const rawFields = (cli.fields ?? process.env.BREACH_FIELDS ?? '').trim();
  const rawUpdateTitle = (cli.updateTitle ?? process.env.BREACH_UPDATE_TITLE ?? '').trim();
  const rawUpdateSummary = (cli.updateSummary ?? process.env.BREACH_UPDATE_SUMMARY ?? '').trim();
  const rawUpdateDate = (cli.updateDate ?? process.env.BREACH_UPDATE_DATE ?? '').trim();
  const dryRun = cli.dryRun || isTruthyFlag(process.env.BREACH_DRY_RUN);

  const originalId = normalizeBreachIdInput(rawId);
  if (!originalId || !SLUG_RE.test(originalId)) {
    throw new Error(
      `El campo "breach_id" es obligatorio y debe ser un slug válido (recibido: "${rawId}").`
    );
  }

  const originalFile = path.join(DATA_DIR, `${originalId}.json`);
  if (!fs.existsSync(originalFile)) {
    const suggestions = findMatchingIds(originalId);
    const hint =
      suggestions.length > 0
        ? `\nFichas similares encontradas:\n  - ${suggestions.join('\n  - ')}`
        : '';
    throw new Error(`No existe la ficha data/brechas/${originalId}.json.${hint}`);
  }

  const fields = parseFields(rawFields);
  const before = JSON.parse(fs.readFileSync(originalFile, 'utf-8'));
  const record = structuredClone(before);

  // 1. Descargar nuevas fuentes (si se indicaron)
  const urls = parseUrls(rawUrls);
  const fetchedPages = [];
  if (urls.length > 0) {
    console.log(`Descargando y analizando ${urls.length} fuente(s) nueva(s)...`);
    const fallbackDate = todayIso();
    for (const u of urls) {
      fetchedPages.push(await fetchSourcePage(u, fallbackDate));
    }
  }

  // 2. Enriquecimiento automático opcional a partir de las nuevas fuentes
  if (isTruthyFlag(fields.autoEnrich)) {
    if (fetchedPages.length === 0) {
      console.warn('Aviso: autoEnrich=true requiere indicar al menos una URL en source_urls.');
    } else {
      const aiMerged = await tryGeminiUpdateMerge(record, fetchedPages);
      applyConservativeEnrichment(record, fetchedPages, aiMerged);
    }
  }

  // 3. Limpiar campos opcionales solicitados (antes de aplicar reemplazos explícitos)
  if (fields.clear) {
    const toClear = fields.clear
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    for (const item of toClear) {
      const targetKey = CLEARABLE_FIELDS[item];
      if (!targetKey) {
        throw new Error(
          `No se puede limpiar "${item}" con clear=. Campos opcionales limpiables: actor, provider, records, countries.`
        );
      }
      delete record[targetKey];
    }
  }

  // 4. Aplicar campos de "fields" (metadatos, fechas, conteos, recomendaciones, fuentes)
  const oldSlug = record.entitySlug;
  const sharedSlugOthers = listOtherFilesWithSlug(oldSlug, originalId);

  if (fields.entity) {
    const nextEntity = sanitizeSingleLine(fields.entity);
    if (nextEntity.length < 2) {
      throw new Error('entity debe tener al menos 2 caracteres.');
    }
    record.entity = nextEntity;
    // Si no se pasó slug explícito y ninguna otra ficha usa el entitySlug anterior, actualizarlo automáticamente
    if (!fields.entitySlug && sharedSlugOthers.length === 0) {
      const candidateSlug = slugify(nextEntity);
      if (candidateSlug && SLUG_RE.test(candidateSlug)) {
        const colliding = listOtherFilesWithSlug(candidateSlug, originalId);
        if (colliding.length === 0) {
          record.entitySlug = candidateSlug;
        }
      }
    }
  }

  if (fields.entitySlug) {
    const nextSlug = slugify(fields.entitySlug);
    if (!SLUG_RE.test(nextSlug)) {
      throw new Error(`entitySlug inválido ("${fields.entitySlug}").`);
    }
    record.entitySlug = nextSlug;
  }

  if (fields.country) {
    const c = fields.country.toUpperCase();
    if (!VALID_COUNTRIES.has(c)) {
      throw new Error(`country inválido ("${fields.country}"). Válidos: ${[...VALID_COUNTRIES].join(', ')}`);
    }
    record.country = c;
  }

  if (fields.affectedCountries) {
    const list = [
      ...new Set(
        fields.affectedCountries
          .split(',')
          .map((c) => c.trim().toUpperCase())
          .filter(Boolean)
      ),
    ];
    if (list.length === 0 || list.some((c) => !VALID_COUNTRIES.has(c) || c === 'REG')) {
      throw new Error(
        `countries inválido ("${fields.affectedCountries}"). Usá códigos ISO separados por coma (sin REG).`
      );
    }
    record.affectedCountries = list;
  }

  if (fields.entityType) {
    const et = fields.entityType.toLowerCase();
    if (!VALID_ENTITY_TYPES.has(et)) {
      throw new Error(
        `entityType inválido ("${fields.entityType}"). Válidos: ${[...VALID_ENTITY_TYPES].join(', ')}`
      );
    }
    record.entityType = et;
  }

  if (fields.sector) {
    const sec = fields.sector.toLowerCase();
    if (!VALID_SECTORS.has(sec)) {
      throw new Error(`sector inválido ("${fields.sector}"). Válidos: ${[...VALID_SECTORS].join(', ')}`);
    }
    record.sector = sec;
  }

  if (fields.vector) {
    const vec = fields.vector.toLowerCase();
    if (!VALID_VECTORS.has(vec)) {
      throw new Error(`vector inválido ("${fields.vector}"). Válidos: ${[...VALID_VECTORS].join(', ')}`);
    }
    record.vector = vec;
  }

  if (fields.status) {
    const st = fields.status.toLowerCase();
    if (!VALID_STATUS.has(st)) {
      throw new Error(`status inválido ("${fields.status}"). Válidos: ${[...VALID_STATUS].join(', ')}`);
    }
    record.status = st;
  }

  if (fields.risk) {
    const rk = fields.risk.toLowerCase();
    if (!VALID_RISKS.has(rk)) {
      throw new Error(`risk inválido ("${fields.risk}"). Válidos: ${[...VALID_RISKS].join(', ')}`);
    }
    record.risk = rk;
  }

  if (fields.incidentDate) {
    if (!/^\d{4}(-\d{2})?(-\d{2})?$/.test(fields.incidentDate)) {
      throw new Error(
        `incidentDate inválido ("${fields.incidentDate}"). Usá YYYY, YYYY-MM o YYYY-MM-DD.`
      );
    }
    record.incidentDate = fields.incidentDate;
  }

  if (fields.disclosureDate) {
    const iso = extractIsoDate(fields.disclosureDate);
    if (!iso || iso !== fields.disclosureDate) {
      throw new Error(`disclosureDate inválido ("${fields.disclosureDate}"). Usá YYYY-MM-DD.`);
    }
    record.disclosureDate = iso;
  }

  if (fields.affectedCountLabel) {
    record.affectedCountLabel = sanitizeSingleLine(fields.affectedCountLabel);
  }

  if (fields.affectedRecordsApprox) {
    const num = Number(fields.affectedRecordsApprox.replace(/[._,\s]/g, ''));
    if (!Number.isInteger(num) || num <= 0) {
      throw new Error(
        `records debe ser un entero positivo (recibido: "${fields.affectedRecordsApprox}").`
      );
    }
    record.affectedRecordsApprox = num;
  }

  if (fields.threatActor) {
    record.threatActor = sanitizeSingleLine(fields.threatActor);
  }

  if (fields.supplyChainProvider) {
    record.supplyChainProvider = sanitizeSingleLine(fields.supplyChainProvider);
  }

  // 5. Aplicar inputs directos del formulario (tienen prioridad máxima)
  if (rawStatus && rawStatus !== 'keep') {
    if (!VALID_STATUS.has(rawStatus)) {
      throw new Error(`status inválido ("${rawStatus}"). Válidos: ${[...VALID_STATUS].join(', ')}`);
    }
    record.status = rawStatus;
  }

  if (rawRisk && rawRisk !== 'keep') {
    if (!VALID_RISKS.has(rawRisk)) {
      throw new Error(`risk inválido ("${rawRisk}"). Válidos: ${[...VALID_RISKS].join(', ')}`);
    }
    record.risk = rawRisk;
  }

  if (rawExposedData) {
    record.exposedData = applyExposedDataUpdate(record.exposedData, rawExposedData);
  }

  if (rawSummary) {
    record.summary = sanitizeSingleLine(rawSummary);
  }

  if (rawDetails) {
    record.details = applyAppendOrReplace(record.details, rawDetails);
  }

  if (rawOfficialResponse) {
    record.officialResponse = applyAppendOrReplace(record.officialResponse, rawOfficialResponse, {
      replacePlaceholder: true,
    });
  }

  if (fields.recommendations) {
    if (fields.recommendations.toLowerCase() === 'auto') {
      record.recommendations = buildRecommendations(record.exposedData, '', null);
    } else {
      record.recommendations = buildRecommendations(record.exposedData, fields.recommendations, null);
    }
  }

  // 6. Actualizar fuentes (agregar nuevas y/o quitar las indicadas en removeSource)
  if (fetchedPages.length > 0) {
    const existingUrlSet = new Set(record.sources.map((s) => normalizeUrlKey(s.url)));
    for (const page of fetchedPages) {
      const key = normalizeUrlKey(page.source.url);
      if (!existingUrlSet.has(key)) {
        record.sources.push(page.source);
        existingUrlSet.add(key);
      } else {
        console.log(`Fuente ya presente (omitida): ${page.source.url}`);
      }
    }
  }

  // 6b. Agregar entrada cronológica en "updates" si se indicó título o resumen de actualización
  if (rawUpdateTitle || rawUpdateSummary) {
    if (!rawUpdateTitle || rawUpdateTitle.length < 3) {
      throw new Error('Para registrar una entrada en "updates" debés indicar update_title (>= 3 caracteres).');
    }
    if (!rawUpdateSummary || rawUpdateSummary.length < 10) {
      throw new Error('Para registrar una entrada en "updates" debés indicar update_summary (>= 10 caracteres).');
    }
    const latestFetchedDate = fetchedPages
      .map((p) => p.source.date)
      .filter(Boolean)
      .sort()
      .pop();
    const updDate = rawUpdateDate || latestFetchedDate || todayIso();
    const isoUpd = extractIsoDate(updDate);
    if (!isoUpd || isoUpd !== updDate) {
      throw new Error(`updateDate inválido ("${updDate}"). Usá YYYY-MM-DD.`);
    }
    const entry = {
      date: isoUpd,
      title: sanitizeSingleLine(rawUpdateTitle),
      summary: rawUpdateSummary.trim(),
    };
    if (fetchedPages.length > 0) {
      entry.sources = fetchedPages.map((p) => p.source);
    }
    const list = Array.isArray(record.updates) ? [...record.updates] : [];
    list.push(entry);
    list.sort((a, b) => b.date.localeCompare(a.date));
    record.updates = list;
  }

  if (fields.removeSources) {
    const toRemove = new Set(
      parseUrls(fields.removeSources).map((u) => normalizeUrlKey(u))
    );
    const beforeCount = record.sources.length;
    record.sources = record.sources.filter((s) => !toRemove.has(normalizeUrlKey(s.url)));
    if (record.sources.length === 0) {
      throw new Error(
        'No se pueden eliminar todas las fuentes: toda ficha debe conservar al menos una fuente pública verificable.'
      );
    }
    if (record.sources.length === beforeCount) {
      console.warn(`Aviso: ninguna fuente coincidió con removeSource="${fields.removeSources}".`);
    }
  }

  // 7. Renombrado opcional de ID (newId)
  let targetId = originalId;
  if (fields.newId) {
    const candidateId = normalizeBreachIdInput(fields.newId);
    if (!candidateId || !SLUG_RE.test(candidateId)) {
      throw new Error(`newId inválido ("${fields.newId}"). Debe ser un slug ASCII en minúsculas.`);
    }
    if (candidateId !== originalId) {
      const candidateFile = path.join(DATA_DIR, `${candidateId}.json`);
      if (fs.existsSync(candidateFile)) {
        throw new Error(`No se puede renombrar: ya existe data/brechas/${candidateId}.json.`);
      }
      targetId = candidateId;
      record.id = targetId;
    }
  }

  // Aviso proactivo si se editaron metadatos de una entidad cuyo entitySlug está compartido
  if (
    sharedSlugOthers.length > 0 &&
    record.entitySlug === oldSlug &&
    (record.entity !== before.entity ||
      record.country !== before.country ||
      record.sector !== before.sector ||
      record.entityType !== before.entityType)
  ) {
    const otherNames = sharedSlugOthers.map((x) => x.file).join(', ');
    console.warn(
      `Aviso: entitySlug "${oldSlug}" también se usa en ${otherNames}. verify-data.mjs exigirá que entity/country/sector/entityType coincidan entre fichas con el mismo entitySlug.`
    );
  }

  const finalRecord = canonicalizeRecord(record);
  const changedFields = computeChangedFields(before, finalRecord);
  const renamed = targetId !== originalId;
  const targetFile = path.join(DATA_DIR, `${targetId}.json`);

  if (changedFields.length === 0 && !renamed) {
    console.log(`Sin cambios efectivos en data/brechas/${originalId}.json.`);
  } else if (dryRun) {
    console.log(`[DRY-RUN] Campos modificados: ${changedFields.join(', ')}`);
    if (renamed) {
      console.log(`[DRY-RUN] Renombrado: data/brechas/${originalId}.json -> data/brechas/${targetId}.json`);
    }
    console.log(JSON.stringify(finalRecord, null, 2));
  } else {
    fs.writeFileSync(targetFile, JSON.stringify(finalRecord, null, 2) + '\n', 'utf-8');
    if (renamed) {
      if (fs.existsSync(originalFile)) {
        fs.unlinkSync(originalFile);
      }
      const redirectsPath = path.resolve(process.cwd(), 'public', '_redirects');
      const existingRedirects = fs.existsSync(redirectsPath)
        ? fs.readFileSync(redirectsPath, 'utf-8')
        : '# Redirecciones permanentes de fichas renombradas\n';
      const ruleNoSlash = `/brecha/${originalId} /brecha/${targetId}/ 301`;
      const ruleSlash = `/brecha/${originalId}/ /brecha/${targetId}/ 301`;
      const missingRules = [ruleNoSlash, ruleSlash].filter(
        (r) => !existingRedirects.split(/\r?\n/).some((line) => line.trim() === r)
      );
      if (missingRules.length > 0) {
        const prefix = existingRedirects.endsWith('\n') ? existingRedirects : `${existingRedirects}\n`;
        fs.writeFileSync(redirectsPath, `${prefix}${missingRules.join('\n')}\n`, 'utf-8');
      }
    }
    console.log(
      `\nOK (${renamed ? 'renamed+updated' : 'updated'}): data/brechas/${targetId}.json`
    );
    console.log(`Campos modificados: ${changedFields.join(', ')}`);
    console.log(JSON.stringify(finalRecord, null, 2));
  }

  if (process.env.GITHUB_OUTPUT) {
    const lines = [
      `breach_id=${finalRecord.id}`,
      `old_breach_id=${originalId}`,
      `breach_file=data/brechas/${finalRecord.id}.json`,
      `old_breach_file=${renamed ? `data/brechas/${originalId}.json` : ''}`,
      `breach_entity=${sanitizeSingleLine(finalRecord.entity)}`,
      `breach_country=${finalRecord.country}`,
      `changed_fields=${changedFields.join(', ')}`,
      `has_changes=${changedFields.length > 0 || renamed ? 'true' : 'false'}`,
    ];
    fs.appendFileSync(process.env.GITHUB_OUTPUT, lines.join('\n') + '\n');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`ERROR: ${err.message}`);
    process.exit(1);
  });
}
