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

const ALLOWED_TOP_KEYS = new Set([
  'id',
  'entity',
  'entitySlug',
  'entityType',
  'country',
  'affectedCountries',
  'sector',
  'incidentDate',
  'disclosureDate',
  'risk',
  'vector',
  'supplyChainProvider',
  'threatActor',
  'affectedCountLabel',
  'affectedRecordsApprox',
  'exposedData',
  'summary',
  'details',
  'officialResponse',
  'recommendations',
  'status',
  'updates',
  'sources',
]);

const ALLOWED_SOURCE_KEYS = new Set(['title', 'publisher', 'url', 'date']);
const ALLOWED_UPDATE_KEYS = new Set(['date', 'title', 'summary', 'sources']);

const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const CONTROL_OR_BIDI_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/;
const NEWLINE_RE = /[\r\n]/;

const FORBIDDEN_DOMAINS = [
  't.me',
  'telegram.me',
  'telegram.org',
  'mega.nz',
  'mega.co.nz',
  'anonfiles.com',
  'breached.vc',
  'breached.to',
  'raidforums.com',
  'gofile.io',
  'pixeldrain.com',
  'mediafire.com',
  'pastebin.com',
  'ghostbin.com',
  'rentry.co',
  'rentry.org',
  'catbox.moe',
  'files.fm',
  'sendspace.com',
  '4shared.com',
  '1fichier.com',
  'workupload.com',
  'cyberdrop.me',
  'doxbin.com',
  'doxbin.org',
];

const FORBIDDEN_HOST_KEYWORDS_RE = /(?:^|\.)(?:breachforums|anonfiles|raidforums|doxbin)(?:\.|$)/i;

const SHORTENER_OR_REDIRECT_DOMAINS = [
  'news.google.com',
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'rebrand.ly',
  'lnkd.in',
  'l.facebook.com',
  'lm.facebook.com',
  'out.reddit.com',
  'href.li',
  'away.vk.com',
];

const RESERVED_OR_REBIND_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.example',
  '.invalid',
  '.test',
  '.home.arpa',
  '.lan',
  '.corp',
  '.nip.io',
  '.sslip.io',
  '.localtest.me',
  '.lvh.me',
];

function hostMatchesDomain(hostname, domain) {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

function isIpOrLocalHost(hostname) {
  const h = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    h === 'localhost' ||
    h === 'nip.io' ||
    h === 'sslip.io' ||
    h === 'localtest.me' ||
    h === 'lvh.me' ||
    RESERVED_OR_REBIND_SUFFIXES.some((s) => h.endsWith(s))
  ) {
    return true;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return true;
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(h)) return true;
  if (h.includes(':')) return true; // IPv6 literal
  return false;
}

function isValidCalendarDate(year, month, day) {
  if (!Number.isInteger(year) || year < 1990 || year > 2100) return false;
  if (!Number.isInteger(month) || month < 1 || month > 12) return false;
  if (!Number.isInteger(day) || day < 1 || day > 31) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

function isValidFullDate(str) {
  if (typeof str !== 'string') return false;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(str);
  if (!m) return false;
  return isValidCalendarDate(Number(m[1]), Number(m[2]), Number(m[3]));
}

function isValidPartialOrFullDate(str) {
  if (typeof str !== 'string') return false;
  const mYear = /^(\d{4})$/.exec(str);
  if (mYear) {
    const y = Number(mYear[1]);
    return y >= 1990 && y <= 2100;
  }
  const mMonth = /^(\d{4})-(\d{2})$/.exec(str);
  if (mMonth) {
    const y = Number(mMonth[1]);
    const mo = Number(mMonth[2]);
    return y >= 1990 && y <= 2100 && mo >= 1 && mo <= 12;
  }
  return isValidFullDate(str);
}

function hasFormulaPrefix(str) {
  return typeof str === 'string' && /^\s*[=+\-@]/.test(str);
}

function checkTextHygiene(str, { singleLine = false } = {}) {
  if (CONTROL_OR_BIDI_RE.test(str)) {
    return 'contiene caracteres de control o direccionalidad Unicode no permitidos';
  }
  if (singleLine && NEWLINE_RE.test(str)) {
    return 'no debe contener saltos de línea';
  }
  if (hasFormulaPrefix(str)) {
    return 'no puede comenzar con "=", "+", "-" ni "@"';
  }
  return null;
}

function validateSourceUrl(rawUrl, depth = 0) {
  if (depth > 2) {
    return `URL con demasiados niveles de redirección anidada (${rawUrl})`;
  }
  if (CONTROL_OR_BIDI_RE.test(rawUrl) || /\s/.test(rawUrl)) {
    return `URL contiene espacios o caracteres de control (${rawUrl})`;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return `URL de fuente inválida (${rawUrl})`;
  }

  if (parsed.protocol !== 'https:') {
    return `las fuentes deben usar HTTPS (${rawUrl})`;
  }
  if (parsed.username || parsed.password || parsed.port) {
    return `la URL de fuente no debe incluir credenciales ni puertos no estándar (${rawUrl})`;
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host || isIpOrLocalHost(host)) {
    return `host de fuente inválido, reservado o local (${rawUrl})`;
  }
  if (host === 'onion' || host.endsWith('.onion') || host.includes('.onion.')) {
    return `prohibido enlazar servicios .onion (${rawUrl})`;
  }
  if (
    FORBIDDEN_DOMAINS.some((d) => hostMatchesDomain(host, d)) ||
    FORBIDDEN_HOST_KEYWORDS_RE.test(host)
  ) {
    return `prohibido enlazar repositorios de filtraciones o redes clandestinas (${rawUrl})`;
  }
  if (SHORTENER_OR_REDIRECT_DOMAINS.some((d) => hostMatchesDomain(host, d))) {
    return `prohibido usar acortadores o redireccionadores intermedios; usá la URL directa del artículo (${rawUrl})`;
  }
  if ((host === 'google.com' || host.endsWith('.google.com') || host.includes('.google.')) && /^\/url\b/i.test(parsed.pathname)) {
    return `prohibido usar redireccionadores /url de buscadores (${rawUrl})`;
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  if (!cleanPath || /^\/([a-z]{2}(?:-[a-z0-9]{2,3})?|index\.html?|home|inicio)$/i.test(cleanPath)) {
    return `la fuente debe apuntar a la URL completa del artículo o comunicado, no a la raíz del sitio (${rawUrl})`;
  }

  // Inspeccionar URLs anidadas (ej. instantáneas de Internet Archive web.archive.org/web/.../https://...)
  const rawTail = `${parsed.pathname.slice(1)}${parsed.search}`;
  let decodedTail = rawTail;
  try {
    decodedTail = decodeURIComponent(rawTail);
  } catch {
    // Conservar cadena cruda si incluye escapes heredados no UTF-8 (ej. Latin-1 en portales antiguos)
  }
  decodedTail = decodedTail.replace(/\\\//g, '/');
  for (const nestedMatch of decodedTail.matchAll(/https?:\/\/[^\s"'<>&]+/gi)) {
    const nestedUrl = nestedMatch[0];
    const nestedHttps = nestedUrl.replace(/^http:\/\//i, 'https://');
    const nestedErr = validateSourceUrl(nestedHttps, depth + 1);
    if (nestedErr) {
      return `URL anidada prohibida o inválida dentro de ${rawUrl}: ${nestedErr}`;
    }
  }

  return null;
}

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
const seenEntities = new Map();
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

  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    errors.push(`${file}: el contenido raíz debe ser un objeto JSON`);
    continue;
  }

  const prefix = `${file}`;
  const expectedId = file.replace(/\.json$/, '');

  for (const key of Object.keys(data)) {
    if (!ALLOWED_TOP_KEYS.has(key)) {
      errors.push(`${prefix}: propiedad desconocida o no permitida ("${key}")`);
    }
  }

  if (typeof data.id !== 'string' || !SLUG_RE.test(data.id)) {
    errors.push(`${prefix}: id inválido ("${data.id}")`);
  } else if (data.id !== expectedId) {
    errors.push(`${prefix}: id ("${data.id}") debe coincidir con el nombre de archivo ("${expectedId}")`);
  } else if (seenIds.has(data.id)) {
    errors.push(`${prefix}: id duplicado ("${data.id}")`);
  } else {
    seenIds.add(data.id);
  }

  const singleLineFields = new Set(['entity', 'entitySlug', 'affectedCountLabel', 'summary']);
  for (const field of ['entity', 'entitySlug', 'affectedCountLabel', 'summary', 'details', 'officialResponse']) {
    if (typeof data[field] !== 'string' || data[field].trim().length < 2) {
      errors.push(`${prefix}: campo requerido "${field}" vacío o inválido`);
    } else {
      const hygieneErr = checkTextHygiene(data[field], { singleLine: singleLineFields.has(field) });
      if (hygieneErr) errors.push(`${prefix}: campo "${field}" ${hygieneErr}`);
    }
  }

  for (const optStr of ['supplyChainProvider', 'threatActor']) {
    if (data[optStr] !== undefined) {
      if (typeof data[optStr] !== 'string' || data[optStr].trim().length < 2) {
        errors.push(`${prefix}: campo opcional "${optStr}" debe ser texto no vacío si se incluye`);
      } else {
        const hygieneErr = checkTextHygiene(data[optStr], { singleLine: true });
        if (hygieneErr) errors.push(`${prefix}: campo "${optStr}" ${hygieneErr}`);
      }
    }
  }

  if (data.affectedRecordsApprox !== undefined) {
    if (!Number.isInteger(data.affectedRecordsApprox) || data.affectedRecordsApprox <= 0) {
      errors.push(`${prefix}: affectedRecordsApprox debe ser un entero positivo`);
    }
  }

  if (typeof data.entitySlug === 'string' && !SLUG_RE.test(data.entitySlug)) {
    errors.push(`${prefix}: entitySlug inválido ("${data.entitySlug}")`);
  }

  if (!VALID_COUNTRIES.has(data.country)) {
    errors.push(`${prefix}: country inválido ("${data.country}")`);
  }

  if (data.affectedCountries !== undefined) {
    if (
      !Array.isArray(data.affectedCountries) ||
      data.affectedCountries.length === 0 ||
      data.affectedCountries.some((c) => !VALID_COUNTRIES.has(c) || c === 'REG')
    ) {
      errors.push(`${prefix}: affectedCountries debe contener códigos ISO válidos (sin "REG")`);
    } else if (new Set(data.affectedCountries).size !== data.affectedCountries.length) {
      errors.push(`${prefix}: affectedCountries contiene códigos duplicados`);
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

  if (typeof data.entitySlug === 'string' && SLUG_RE.test(data.entitySlug)) {
    const prev = seenEntities.get(data.entitySlug);
    if (!prev) {
      seenEntities.set(data.entitySlug, {
        file,
        entity: data.entity,
        country: data.country,
        sector: data.sector,
        entityType: data.entityType,
      });
    } else if (
      prev.entity !== data.entity ||
      prev.country !== data.country ||
      prev.sector !== data.sector ||
      prev.entityType !== data.entityType
    ) {
      errors.push(
        `${prefix}: entitySlug "${data.entitySlug}" tiene metadatos inconsistentes respecto de ${prev.file}`,
      );
    }
  }

  const incidentDateOk = isValidPartialOrFullDate(data.incidentDate);
  const disclosureDateOk = isValidFullDate(data.disclosureDate);
  if (!incidentDateOk) {
    errors.push(`${prefix}: incidentDate inválido; usá YYYY, YYYY-MM o YYYY-MM-DD real ("${data.incidentDate}")`);
  }
  if (!disclosureDateOk) {
    errors.push(`${prefix}: disclosureDate debe ser una fecha calendario válida YYYY-MM-DD ("${data.disclosureDate}")`);
  }
  if (incidentDateOk && disclosureDateOk) {
    const comparableDisclosure = data.disclosureDate.slice(0, data.incidentDate.length);
    if (data.incidentDate > comparableDisclosure) {
      errors.push(
        `${prefix}: incidentDate ("${data.incidentDate}") no puede ser posterior a disclosureDate ("${data.disclosureDate}")`,
      );
    }
  }

  if (!Array.isArray(data.exposedData) || data.exposedData.length === 0) {
    errors.push(`${prefix}: exposedData debe tener al menos un tipo de dato`);
  } else {
    for (const dt of data.exposedData) {
      if (!VALID_DATA_TYPES.has(dt)) {
        errors.push(`${prefix}: exposedData inválido ("${dt}")`);
      }
    }
    if (new Set(data.exposedData).size !== data.exposedData.length) {
      errors.push(`${prefix}: exposedData contiene elementos duplicados`);
    }
  }

  if (!Array.isArray(data.recommendations) || data.recommendations.length === 0) {
    errors.push(`${prefix}: recommendations debe incluir al menos una acción ciudadana`);
  } else {
    for (const rec of data.recommendations) {
      if (typeof rec !== 'string' || rec.trim().length < 5) {
        errors.push(`${prefix}: cada elemento de recommendations debe ser texto descriptivo`);
      } else {
        const hygieneErr = checkTextHygiene(rec, { singleLine: false });
        if (hygieneErr) errors.push(`${prefix}: recommendations ${hygieneErr}`);
      }
    }
  }

  if (data.updates !== undefined) {
    if (!Array.isArray(data.updates) || data.updates.length === 0) {
      errors.push(`${prefix}: updates debe ser un arreglo no vacío si se incluye`);
    } else {
      for (const [uIdx, upd] of data.updates.entries()) {
        if (!upd || typeof upd !== 'object' || Array.isArray(upd)) {
          errors.push(`${prefix}: updates[${uIdx}] malformado`);
          continue;
        }
        for (const k of Object.keys(upd)) {
          if (!ALLOWED_UPDATE_KEYS.has(k)) {
            errors.push(`${prefix}: propiedad desconocida en updates[${uIdx}] ("${k}")`);
          }
        }
        if (!isValidFullDate(upd.date)) {
          errors.push(`${prefix}: updates[${uIdx}].date debe ser YYYY-MM-DD válido ("${upd.date}")`);
        } else if (incidentDateOk) {
          const comparableUpd = upd.date.slice(0, data.incidentDate.length);
          if (data.incidentDate > comparableUpd) {
            errors.push(
              `${prefix}: updates[${uIdx}].date ("${upd.date}") no puede ser anterior a incidentDate ("${data.incidentDate}")`,
            );
          }
        }
        if (typeof upd.title !== 'string' || upd.title.trim().length < 3) {
          errors.push(`${prefix}: updates[${uIdx}].title requerido y descriptivo`);
        } else {
          const tErr = checkTextHygiene(upd.title, { singleLine: true });
          if (tErr) errors.push(`${prefix}: updates[${uIdx}].title ${tErr}`);
        }
        if (typeof upd.summary !== 'string' || upd.summary.trim().length < 10) {
          errors.push(`${prefix}: updates[${uIdx}].summary requerido y descriptivo`);
        } else {
          const sErr = checkTextHygiene(upd.summary, { singleLine: false });
          if (sErr) errors.push(`${prefix}: updates[${uIdx}].summary ${sErr}`);
        }
        if (upd.sources !== undefined) {
          if (!Array.isArray(upd.sources) || upd.sources.length === 0) {
            errors.push(`${prefix}: updates[${uIdx}].sources debe ser un arreglo no vacío si se incluye`);
          } else {
            const seenUpdUrls = new Set();
            for (const src of upd.sources) {
              if (!src || typeof src !== 'object' || Array.isArray(src)) {
                errors.push(`${prefix}: fuente malformada en updates[${uIdx}]`);
                continue;
              }
              for (const k of Object.keys(src)) {
                if (!ALLOWED_SOURCE_KEYS.has(k)) {
                  errors.push(`${prefix}: propiedad desconocida en fuente de updates[${uIdx}] ("${k}")`);
                }
              }
              if (
                typeof src.title !== 'string' ||
                src.title.trim().length < 3 ||
                typeof src.publisher !== 'string' ||
                src.publisher.trim().length < 2 ||
                typeof src.url !== 'string' ||
                !isValidFullDate(src.date)
              ) {
                errors.push(`${prefix}: fuente incompleta o fecha inválida en updates[${uIdx}]`);
                continue;
              }
              const titleErr = checkTextHygiene(src.title, { singleLine: true });
              if (titleErr) errors.push(`${prefix}: título de fuente en updates[${uIdx}] ${titleErr}`);
              const pubErr = checkTextHygiene(src.publisher, { singleLine: true });
              if (pubErr) errors.push(`${prefix}: editorial de fuente en updates[${uIdx}] ${pubErr}`);
              let urlErr = null;
              try {
                urlErr = validateSourceUrl(src.url);
              } catch {
                urlErr = `URL de fuente malformada (${src.url})`;
              }
              if (urlErr) {
                errors.push(`${prefix}: updates[${uIdx}] ${urlErr}`);
              } else if (seenUpdUrls.has(src.url)) {
                errors.push(`${prefix}: URL duplicada en updates[${uIdx}] (${src.url})`);
              } else {
                seenUpdUrls.add(src.url);
              }
            }
          }
        }
      }
    }
  }

  if (!Array.isArray(data.sources) || data.sources.length === 0) {
    errors.push(`${prefix}: toda ficha debe citar al menos una fuente pública verificable`);
  } else {
    const seenUrls = new Set();
    for (const src of data.sources) {
      if (!src || typeof src !== 'object' || Array.isArray(src)) {
        errors.push(`${prefix}: fuente malformada`);
        continue;
      }
      for (const k of Object.keys(src)) {
        if (!ALLOWED_SOURCE_KEYS.has(k)) {
          errors.push(`${prefix}: propiedad desconocida en fuente ("${k}")`);
        }
      }
      if (
        typeof src.title !== 'string' ||
        src.title.trim().length < 3 ||
        typeof src.publisher !== 'string' ||
        src.publisher.trim().length < 2 ||
        typeof src.url !== 'string' ||
        !isValidFullDate(src.date)
      ) {
        errors.push(`${prefix}: fuente incompleta o con fecha inválida (${JSON.stringify(src)})`);
        continue;
      }
      const titleErr = checkTextHygiene(src.title, { singleLine: true });
      if (titleErr) errors.push(`${prefix}: título de fuente ${titleErr}`);
      const pubErr = checkTextHygiene(src.publisher, { singleLine: true });
      if (pubErr) errors.push(`${prefix}: editorial de fuente ${pubErr}`);

      let urlErr = null;
      try {
        urlErr = validateSourceUrl(src.url);
      } catch {
        urlErr = `URL de fuente malformada (${src.url})`;
      }
      if (urlErr) {
        errors.push(`${prefix}: ${urlErr}`);
      } else if (seenUrls.has(src.url)) {
        errors.push(`${prefix}: URL de fuente duplicada en la misma ficha (${src.url})`);
      } else {
        seenUrls.add(src.url);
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
