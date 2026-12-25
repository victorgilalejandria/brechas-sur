import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = path.resolve(process.cwd(), 'data', 'brechas');

const VALID_COUNTRIES = new Set(['AR', 'BR', 'CL', 'CO', 'PE', 'UY', 'PY', 'EC', 'BO', 'VE', 'REG']);
const VALID_RISKS = new Set(['critico', 'alto', 'medio', 'bajo']);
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

const DATE_FULL = /^\d{4}-\d{2}-\d{2}$/;
const DATE_PARTIAL = /^\d{4}(-\d{2})?(-\d{2})?$/;
const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const FORBIDDEN_HOST_RE = /(\.onion$|t\.me\/|telegram\.me\/|mega\.nz\/|anonfiles|breachforums)/i;

if (!fs.existsSync(DATA_DIR)) {
  console.error(`ERROR: No existe el directorio de datos ${DATA_DIR}`);
  process.exit(1);
}

const files = fs.readdirSync(DATA_DIR).filter((f) => f.endsWith('.json')).sort();
if (files.length === 0) {
  console.error('ERROR: No hay fichas JSON en data/brechas/');
  process.exit(1);
}

const seenIds = new Set();
const errors = [];

for (const file of files) {
  const fullPath = path.join(DATA_DIR, file);
  let data;
  try {
    data = JSON.parse(fs.readFileSync(fullPath, 'utf-8'));
  } catch (err) {
    errors.push(`${file}: JSON inválido (${err.message})`);
    continue;
  }

  const prefix = `${file}`;
  const expectedId = file.replace(/\.json$/, '');

  if (typeof data.id !== 'string' || !SLUG_RE.test(data.id)) {
    errors.push(`${prefix}: id inválido ("${data.id}")`);
  } else if (data.id !== expectedId) {
    errors.push(`${prefix}: id ("${data.id}") debe coincidir con el nombre de archivo ("${expectedId}")`);
  } else if (seenIds.has(data.id)) {
    errors.push(`${prefix}: id duplicado ("${data.id}")`);
  } else {
    seenIds.add(data.id);
  }

  for (const field of ['entity', 'entitySlug', 'affectedCountLabel', 'summary', 'details', 'officialResponse']) {
    if (typeof data[field] !== 'string' || data[field].trim().length < 2) {
      errors.push(`${prefix}: campo requerido "${field}" vacío o inválido`);
    }
  }

  if (typeof data.entitySlug === 'string' && !SLUG_RE.test(data.entitySlug)) {
    errors.push(`${prefix}: entitySlug inválido ("${data.entitySlug}")`);
  }
  if (!VALID_COUNTRIES.has(data.country)) {
    errors.push(`${prefix}: country inválido ("${data.country}")`);
  }
  if (data.affectedCountries) {
    if (!Array.isArray(data.affectedCountries) || data.affectedCountries.some((c) => !VALID_COUNTRIES.has(c))) {
      errors.push(`${prefix}: affectedCountries contiene códigos inválidos`);
    }
  }
  if (!VALID_RISKS.has(data.risk)) {
    errors.push(`${prefix}: risk inválido ("${data.risk}")`);
  }
  if (!VALID_ENTITY_TYPES.has(data.entityType)) {
    errors.push(`${prefix}: entityType inválido ("${data.entityType}")`);
  }
  if (!VALID_SECTORS.has(data.sector)) {
    errors.push(`${prefix}: sector inválido ("${data.sector}")`);
  }
  if (!VALID_VECTORS.has(data.vector)) {
    errors.push(`${prefix}: vector inválido ("${data.vector}")`);
  }
  if (!VALID_STATUS.has(data.status)) {
    errors.push(`${prefix}: status inválido ("${data.status}")`);
  }
  if (typeof data.incidentDate !== 'string' || !DATE_PARTIAL.test(data.incidentDate)) {
    errors.push(`${prefix}: incidentDate inválido ("${data.incidentDate}")`);
  }
  if (typeof data.disclosureDate !== 'string' || !DATE_FULL.test(data.disclosureDate)) {
    errors.push(`${prefix}: disclosureDate debe tener formato YYYY-MM-DD ("${data.disclosureDate}")`);
  }
  if (!Array.isArray(data.exposedData) || data.exposedData.length === 0) {
    errors.push(`${prefix}: exposedData debe tener al menos un tipo de dato`);
  } else {
    for (const dt of data.exposedData) {
      if (!VALID_DATA_TYPES.has(dt)) {
        errors.push(`${prefix}: exposedData inválido ("${dt}")`);
      }
    }
  }
  if (!Array.isArray(data.recommendations) || data.recommendations.length === 0) {
    errors.push(`${prefix}: recommendations debe incluir al menos una acción ciudadana`);
  }
  if (!Array.isArray(data.sources) || data.sources.length === 0) {
    errors.push(`${prefix}: toda ficha debe citar al menos una fuente pública verificable`);
  } else {
    for (const src of data.sources) {
      if (!src.title || !src.publisher || !src.url || !DATE_FULL.test(src.date || '')) {
        errors.push(`${prefix}: fuente incompleta (${JSON.stringify(src)})`);
        continue;
      }
      try {
        const parsed = new URL(src.url);
        if (parsed.protocol !== 'https:') {
          errors.push(`${prefix}: las fuentes deben usar HTTPS (${src.url})`);
        }
        const cleanPath = parsed.pathname.replace(/\/+$/, '');
        if (!cleanPath || /^\/(es|en|pt)$/i.test(cleanPath)) {
          errors.push(`${prefix}: la fuente debe apuntar a la URL completa del artículo o comunicado, no a la raíz del sitio (${src.url})`);
        }
        if (FORBIDDEN_HOST_RE.test(parsed.hostname + parsed.pathname)) {
          errors.push(`${prefix}: prohibido enlazar repositorios de filtraciones o redes clandestinas (${src.url})`);
        }
      } catch {
        errors.push(`${prefix}: URL de fuente inválida (${src.url})`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error(`Verificación fallida (${errors.length} errores):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`OK: ${files.length} fichas verificadas correctamente en data/brechas/.`);
