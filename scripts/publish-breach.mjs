#!/usr/bin/env node
/**
 * Radar Brechas — Generador y actualizador automatizado de fichas a partir de URLs verificadas.
 *
 * Permite publicar pasando únicamente BREACH_SOURCE_URLS (una o más URLs HTTPS directas):
 * - Descarga cada artículo y extrae título, medio, fecha, descripción y primeros párrafos.
 * - Si GEMINI_API_KEY está configurada, utiliza Gemini para redactar/traducir la ficha en español
 *   con alta precisión editorial; si no, usa extracción heurística local sin dependencias.
 * - Cualquier campo que se pase manualmente (BREACH_ENTITY, BREACH_COUNTRY, BREACH_SUMMARY, etc.)
 *   tiene prioridad sobre los valores inferidos automáticamente.
 * - Soporta modo actualización usando BREACH_ENTITY="update:<id>".
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const DATA_DIR = path.resolve(process.cwd(), 'data', 'brechas');
const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const FETCH_TIMEOUT_MS = 12000;
const FORBIDDEN_HOST_RE =
  /(\.onion$|t\.me\/|telegram\.me\/|mega\.nz\/|anonfiles|breachforums|news\.google\.com)/i;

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

const TLD_COUNTRY = [
  [/\.ar$/i, 'AR'],
  [/\.br$/i, 'BR'],
  [/\.cl$/i, 'CL'],
  [/\.co$/i, 'CO'],
  [/\.pe$/i, 'PE'],
  [/\.uy$/i, 'UY'],
  [/\.py$/i, 'PY'],
  [/\.ec$/i, 'EC'],
  [/\.bo$/i, 'BO'],
  [/\.ve$/i, 'VE'],
];

const COUNTRY_SIGNALS = [
  ['AR', /\b(argentin[ao]s?|buenos aires|caba|cordoba|rosario|mendoza|formosa|chaco|catamarca|san juan|aaip|bcra|afip|arca|renaper|pami|anses|cnrt|utn|coto)\b/i],
  ['BR', /\b(brasil\w*|brazil\w*|sao paulo|rio de janeiro|brasilia|parana|anpd|lgpd|pix|cpf|banco central do brasil|caixa|estapar|serasa|gov\.br)\b/i],
  ['CL', /\b(chilen[ao]s?|chile|santiago de chile|valparaiso|tarapaca|anci|csirt|claveunica|fonasa|isapre|rut)\b/i],
  ['CO', /\b(colombi[ao]n?[ao]?s?|bogota|medellin|cali|barranquilla|colcert|dian|superintendencia de industria|eps|sena)\b/i],
  ['PE', /\b(peru\w*|lima|arequipa|pecert|interbank|reniec|sunat|sbs|bcrp|indecopi|pagalo\.pe|essalud)\b/i],
  ['UY', /\b(uruguay[ao]?s?|montevideo|certuy|urcdp|agesic|antel|bcu|bps|midinero|brou|carmelo)\b/i],
  ['PY', /\b(paraguay[ao]?s?|asuncion|cert-?py|mitic)\b/i],
  ['EC', /\b(ecuador|ecuatorian[ao]s?|quito|guayaquil|ecucert|spdp|lopdp)\b/i],
  ['BO', /\b(bolivi[ao]n?[ao]?s?|la paz|cochabamba|santa cruz|agetic|cgii|att|senarecom|nuevatel)\b/i],
  ['VE', /\b(venezuel\w*|venezolan[ao]s?|caracas|suscerte|vencert|saime|intt|mincyt|ve sin filtro)\b/i],
];

const SECTOR_SIGNALS = [
  ['salud', /\b(hospital|clinica|salud|saude|obra social|prepaga|isapre|fonasa|eps|farmacia|medic[oa]|paciente|laboratorio|pami|plan de salud)\b/i],
  ['finanzas', /\b(banco|bank|fintech|billetera|carteiras? digitais|cripto\w*|bitcoin|blockchain|exchange|corretora|tarjeta|cartao|cartoes|pix|credito|seguro|seguridade|aseguradora|cooperativa|bolsa|financiera|cbu|bcra|bcu|sbs|pagamentos|pagos)\b/i],
  ['educacion', /\b(universidad|universidade|facultad|utn|escuela|colegio|educacion|educacao|jardin\w* infantil|rectorado|alumnos|estudiantes)\b/i],
  ['telecomunicaciones', /\b(telecom|telefonica|operadora|telefonia|isp|imei|usim|antel|claro|movistar|personal|vivo|tim|entel|tigo|viva|nuevatel|cnt)\b/i],
  ['turismo', /\b(aerolinea|linha aerea|linhas aereas|vuelos|voos|viajes|turismo|hotel|pasajeros|passageiros|despegar|\bgol\b)\b/i],
  ['retail', /\b(supermercado|retail|comercio|tienda|loja|ecommerce|estacionamiento|estacionamentos|estapar|coto|anonima|falabella)\b/i],
  ['energia', /\b(energia|electrica|electrico|fotovoltaic|planta solar|parque solar|petrolera|minera|refsa|ypf|petrobras|ecopetrol|codelco)\b/i],
  ['seguridad', /\b(policia|ejercito|defensa|fuerzas armadas|inteligencia|dirin|gendarmeria)\b/i],
  ['estado', /\b(gobierno|governo|ministerio|secretaria|municipalidad|municipio|alcaldia|prefeitura|legislatura|congreso|diputados|senado|camara|cancilleria|poder judicial|fiscalia|tribunal|aduana|tributari|dian|afip|arca|sunat|renaper|reniec|saime|intt|cnrt|estatal|organismo publico)\b/i],
  ['tecnologia', /\b(proveedor|software|nube|cloud|hosting|datacenter|saas|consultora|tecnologia|plataforma digital|app|aplicacion)\b/i],
];

const VECTOR_SIGNALS = [
  ['ransomware', /\b(ransomware|secuestro de datos|sequestro de dados|rescate|resgate|cifro|cifraron|cifrado de archivos|doble extorsion|dupla extorsao|extorsion)\b/i],
  ['cadena-suministro', /\b(proveedor tercero|proveedor externo|terceirizad|cadena de suministro|supply chain|psti|software de terceros|fornecedor)\b/i],
  ['configuracion', /\b(mala configuracion|sin autenticacion|sin contrasena|endpoint\w* abierto|servidor expuesto|bucket expuesto|base de datos abierta|misconfigured)\b/i],
  ['credenciales', /\b(credencial\w* valida|credenciales institucionales|robo de credenciales|credenciales comprometidas|uso indebido de una credencial|uso inadequado de uma credencial|infostealer)\b/i],
  ['acceso-interno', /\b(exempleado|ex-funcionario|insider|acceso interno indebido|empleado filtro)\b/i],
  ['defacement', /\b(defacement|desfiguracion|desfiguraron|desfiguro|sitio intervenido)\b/i],
];

const DATA_TYPE_SIGNALS = [
  ['biometricos', /\b(biometric\w*|huella\w* dactilar|reconocimiento facial|rostro|selfie)\b/i],
  ['salud', /\b(historia\w* clinica|registro\w* medico|datos de salud|plan de salud|discapacidad|cud|incucai|paciente\w*|diagnostico)\b/i],
  ['bancarios', /\b(tarjeta\w* de credito|cartao|cartoes|cvv|cbu|pix|chave\w* pix|numero de cuenta|numero da conta|datos bancarios|datos financieros|pagos|saldos|transferencias)\b/i],
  ['credenciales', /\b(contrasena\w*|senha\w*|clave\w* de acceso|credencial\w*|token\w*|llave\w* criptografica|firma electronica)\b/i],
  ['fiscales', /\b(tributari\w*|fiscal\w*|impuesto\w*|cuit|cuil|contribuyente\w*|facturacion|ingresos)\b/i],
  ['laborales', /\b(empleado\w*|trabajador\w*|funcionario\w*|remuneracion\w*|sueldo\w*|legajo\w*|nomina\w*|recursos humanos|rr\.?\s*hh\.?)\b/i],
  ['identidad', /\b(dni|cpf|cnpj|rut|cedula\w*|pasaporte\w*|documento\w* de identidad|fecha de nacimiento|data de nascimento|datos personales|dados pessoais|dados cadastrais|datos cadastrales|nombre completo)\b/i],
  ['contacto', /\b(correo\w* electronico|e-?mail\w*|telefono\w*|telefone\w*|celular\w*|domicilio\w*|direccion\w*|endereco\w*|datos de contacto|whatsapp)\b/i],
  ['documentos', /\b(expediente\w*|documento\w* interno|contrato\w*|archivo\w* confidencial|certificado\w*|localizador|reserva\w* de vuelo|passaporte)\b/i],
];

const KNOWN_ACTORS = [
  'BlackHex Brotherhood',
  'The Gentlemen',
  'LockBit',
  'DeadLock',
  'WallStreet',
  'NightSpire',
  'SafePay',
  'Qilin',
  'Akira',
  'Medusa',
  'Rhysida',
  'DragonForce',
  'RansomHub',
  'INC Ransom',
  'Hunters International',
  'CL0P',
  'Play',
  'BlackCat',
  'ALPHV',
  'EsqueleSquad',
  'CyberTeam',
  'Lapsus$',
  'Artex',
  'MortemTeam',
];

function normalizeAscii(str) {
  return (str || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

function slugify(str) {
  return normalizeAscii(str)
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
    .replace(/&ldquo;|&rdquo;/gi, '"')
    .replace(/&lsquo;|&rsquo;/gi, "'")
    .replace(/&mdash;|&ndash;/gi, '-')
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
  const m =
    urlStr.match(/\/(20\d{2})\/(\d{2})\/(\d{2})\b/) || urlStr.match(/\b(20\d{2}-\d{2}-\d{2})\b/);
  if (!m) return null;
  if (m.length === 4) return `${m[1]}-${m[2]}-${m[3]}`;
  return m[1];
}

function fallbackTitleFromUrl(urlObj) {
  const seg = urlObj.pathname.split('/').filter(Boolean).pop() || 'Nota periodística';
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

function extractReadableParagraphs(html) {
  const articleBlocks = [...html.matchAll(/<article\b[^>]*>([\s\S]*?)<\/article>/gi)]
    .map((m) => m[1])
    .sort((a, b) => b.length - a.length);
  const longestArticle = articleBlocks.find((b) => b.length >= 400);
  const articleBlock =
    longestArticle ||
    (html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i) || [])[1] ||
    articleBlocks[0] ||
    html;

  const cleaned = articleBlock
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<nav[\s\S]*?<\/nav>/gi, ' ')
    .replace(/<header[\s\S]*?<\/header>/gi, ' ')
    .replace(/<footer[\s\S]*?<\/footer>/gi, ' ')
    .replace(/<aside[\s\S]*?<\/aside>/gi, ' ');

  const noiseRe =
    /cookies|suscrib|iniciar sesion|derechos reservados|copyright|newsletter|publicidad|seguinos en|actives javascript|enable javascript|habilitar javascript/i;

  const punctuated = [];
  const fallback = [];
  for (const m of cleaned.matchAll(/<p\b[^>]*>([\s\S]*?)<\/p>/gi)) {
    const inner = m[1].trim();
    const txt = decodeEntities(inner.replace(/<[^>]+>/g, ' '));
    if (txt.length < 60 || noiseRe.test(normalizeAscii(txt))) continue;

    // Ignorar tarjetas/tickers cuyo <p> es íntegramente un enlace a otra noticia
    const withoutAnchors = decodeEntities(
      inner.replace(/<a\b[^>]*>[\s\S]*?<\/a>/gi, ' ').replace(/<[^>]+>/g, ' ')
    );
    if (withoutAnchors.length < Math.floor(txt.length * 0.25)) continue;

    if (/[.!?»”"]\s*$/.test(txt)) {
      punctuated.push(txt);
      if (punctuated.length >= 8) break;
    } else if (fallback.length < 8) {
      fallback.push(txt);
    }
  }
  return punctuated.length > 0 ? punctuated : fallback;
}

async function fetchSourcePage(urlStr, fallbackDate) {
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
    throw new Error(
      `La URL debe apuntar a un artículo o comunicado específico, no a la raíz: ${urlStr}`
    );
  }
  if (FORBIDDEN_HOST_RE.test(parsed.hostname + parsed.pathname)) {
    throw new Error(
      `URL rechazada por política editorial (o enlace intermedio de Google News): ${urlStr}`
    );
  }

  let title = '';
  let publisher = '';
  let description = '';
  let paragraphs = [];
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
        'Accept-Language': 'es-AR,es;q=0.9,pt-BR;q=0.8,en;q=0.7',
      },
    });
    clearTimeout(timer);

    if (res.ok) {
      const html = (await res.text()).slice(0, 220000);
      title =
        getMetaContent(html, 'property', 'og:title') ||
        getMetaContent(html, 'name', 'twitter:title') ||
        decodeEntities((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '');

      publisher =
        getMetaContent(html, 'property', 'og:site_name') ||
        getMetaContent(html, 'name', 'application-name') ||
        getMetaContent(html, 'name', 'publisher');

      description =
        getMetaContent(html, 'property', 'og:description') ||
        getMetaContent(html, 'name', 'description') ||
        getMetaContent(html, 'name', 'twitter:description');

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

      paragraphs = extractReadableParagraphs(html);
    }
  } catch (err) {
    console.warn(
      `Aviso: no se pudo descargar el contenido de ${urlStr} (${err.message}); se inferirá desde la URL.`
    );
  }

  if (title && publisher) {
    const escPub = publisher.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    title = title.replace(new RegExp(`\\s*[|\\-–—]\\s*${escPub}\\s*$`, 'i'), '').trim();
  }

  return {
    source: {
      title: title && title.length >= 4 ? title.slice(0, 220) : fallbackTitleFromUrl(parsed),
      publisher:
        publisher && publisher.length >= 2
          ? publisher.slice(0, 80)
          : fallbackPublisherFromHost(parsed.hostname),
      url: urlStr,
      date: date || fallbackDate || todayIso(),
    },
    hostname: parsed.hostname,
    description,
    paragraphs,
  };
}

function inferCountry(pages) {
  const scores = new Map();
  const add = (code, pts) => scores.set(code, (scores.get(code) || 0) + pts);

  for (const p of pages) {
    for (const [re, code] of TLD_COUNTRY) {
      if (re.test(p.hostname)) add(code, 3);
    }
    const titleNorm = normalizeAscii(p.source.title);
    const bodyNorm = normalizeAscii(`${p.description} ${p.paragraphs.slice(0, 4).join(' ')}`);
    for (const [code, re] of COUNTRY_SIGNALS) {
      if (re.test(titleNorm)) add(code, 5);
      else if (re.test(bodyNorm)) add(code, 2);
    }
  }

  const ranked = [...scores.entries()].sort((a, b) => b[1] - a[1]);
  if (ranked.length === 0) return 'REG';
  return ranked[0][0];
}

function cleanSnippet(str, maxLen) {
  const spaced = (str || '')
    .replace(/([a-záéíóúñ])\.([A-ZÁÉÍÓÚÑ])/g, '$1. $2')
    .replace(/\s+/g, ' ')
    .trim();
  if (spaced.length <= maxLen) return spaced;
  const cut = spaced.slice(0, maxLen);
  const lastPeriod = cut.lastIndexOf('. ');
  if (lastPeriod >= Math.floor(maxLen * 0.55)) return cut.slice(0, lastPeriod + 1);
  const lastSpace = cut.lastIndexOf(' ');
  return (lastSpace > 0 ? cut.slice(0, lastSpace) : cut).replace(/[,;:\-]+$/, '') + '…';
}

function cleanEntityCandidate(raw) {
  return (raw || '')
    .replace(/^(?:la|el|los|las|un|una|o|a)\s+/i, '')
    .replace(
      /^(?:(?:corretora|exchange|plataforma|empresa|compañ[ií]a|companhia|firma|operadora|cadena)(?:\s+(?:de|da|do)\s+[a-záéíóúñãõç]+)?|fabricante\s+de\s+[a-záéíóúñãõç]+)\s+(?=[A-ZÁÉÍÓÚÑ])/,
      ''
    )
    .replace(
      /\s+(?:en|de|del|da|do)\s+(?:Argentina|Brasil|Chile|Colombia|Per[uú]|Uruguay|Paraguay|Ecuador|Bolivia|Venezuela)$/i,
      ''
    )
    .trim();
}

function isValidEntityCandidate(candidate) {
  if (!candidate || candidate.length < 2 || candidate.length > 70) return false;
  // Exigir mayúscula inicial real (evita capturar frases como "horas de Año Nuevo" por flag /i)
  if (!/^[A-ZÁÉÍÓÚÑ]/.test(candidate)) return false;
  const norm = normalizeAscii(candidate);
  const badExact = new Set([
    'ransomware',
    'malware',
    'phishing',
    'ciberataque',
    'hackeo',
    'datos',
    'dados',
    'alerta',
    'urgente',
  ]);
  if (badExact.has(norm)) return false;
  if (
    /^(?:horas|dias|semanas|meses|visperas|fines|principios|mediados|raiz|traves|pesar|partir)\s+de\b/.test(
      norm
    )
  ) {
    return false;
  }
  if (/^(?:importante|conocida|reconocida|gran|otra)\s+(?:cadena|empresa|firma|entidad|compania)\b/.test(norm)) {
    return false;
  }
  return true;
}

function inferEntityFromTitle(title, bodyText = '') {
  const clean = (title || '').replace(/[“”"'‘’]/g, '').trim();
  const actionVerbs =
    '(?:sufri[oó]|sufren?|sofreu|sofrem?|confirm[aó]|confirmou|admite|admiti[oó]|admitiu|reporta|report[oó]|reportou|denuncia|denunci[oó]|denunciou|comunica|comunic[oó]|comunicou|alerta|alert[oó]|alertou|informa|inform[oó]|informou|anuncia|anunci[oó]|anunciou|revela|revel[oó]|revelou|descarta|descart[oó]|descartou|desmiente|desminti[oó]|niega|neg[oó]|nega|negou|restablece|restableci[oó]|restaura|restaur[oó]|apag[aó]|suspende|suspenden|suspendi[oó]|suspendeu|interrumpe|interrumpi[oó]|interrompe|interrompeu|paraliza|paralisou|paralisa|bloquea|bloque[oó]|bloqueou|cierra|cerr[oó]|fecha|fechou|reconoce|reconoci[oó]|reconhece|reconheceu|detecta|detect[oó]|detectou|identifica|identific[oó]|identificou|registra|registr[oó]|registrou|enfrenta|enfrent[oó]|enfrentou|fue\\s+blanco|volvi[oó]\\s+a\\s+ser\\s+blanco)';
  const patterns = [
    // "Ransomware Ammit reclama robo de 59,6 GB a Workmate SpA e ITV SpA..."
    /^(?:el\s+|la\s+)?(?:ransomware|grupo(?:\s+de\s+ransomware)?|hackers?|atacantes?)\s+[^:,;–—-]{1,40}?\s+(?:reclama|reivindica|afirma|asegura|atribuye|se\s+atribuye|alega)\b[^:;–—.?!]*?\b(?:a\s+la\s+|al\s+|a\s+|contra\s+la\s+|contra\s+el\s+|contra\s+|en\s+la\s+|en\s+el\s+|en\s+)([A-ZÁÉÍÓÚÑ][^:,;–—.?!(]{2,55}?)(?:[.,:;?!]|$)/i,
    // "La UTN sufrió un ciberataque..." / "Brasil Bitcoin suspende acesso..." / "GOL confirma ataque..."
    new RegExp(`^(?:la |el |los |las |o |a )?([A-ZÁÉÍÓÚÑ][^:,;–—-]{1,55}?)\\s+${actionVerbs}(?=\\s|$|[.,:;?!])`, 'i'),
    // "Ciberataque a Banco Caja Social y Colmena..." / "Ataque hacker à Caixa..."
    /\b(?:ciberataque|ataque cibern[eé]tico|ataque hacker|hackeo|filtraci[oó]n de datos|brecha de (?:datos|seguridad)|vazamento de dados|incidente de segur(?:idad|an[cç]a))\s+(?:a la |al |a |contra la |contra el |contra |en la |en el |en |de la |del |de |à |ao |da |do |na |no )([A-ZÁÉÍÓÚÑ][^:,;–—.?!(]{2,55}?)(?:\s+(?:expuso|exp[oõ]e|oblig[oó]|dej[oó]|alcanz[oó]|afect[oó]|demorou|activa|genera|mantiene|revela|provoc[oó]|y |en |por |tras |ap[oó]s )|[.,:;?!]|$)/i,
    // "BC comunica vazamento de dados de ... da Neon Pagamentos"
    /\b(?:clientes|usu[aá]rios|chaves pix|dados|datos)\s+(?:da |do |de la |del |de )([A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚÑáéíóúñ0-9 .&-]{2,45}?)(?:[.,:;?!]|$)/i,
  ];

  for (const re of patterns) {
    const m = clean.match(re);
    if (m && m[1]) {
      const candidate = cleanEntityCandidate(m[1]);
      if (isValidEntityCandidate(candidate)) {
        return candidate;
      }
    }
  }

  // Respaldo sobre el cuerpo cuando el titular usa clickbait ("una importante cadena...", "un banco...")
  if (bodyText) {
    const bodyClean = bodyText.replace(/[“”"'‘’]/g, ' ');
    const bodyRe = new RegExp(
      `(?:cadena(?:\\s+de\\s+[a-záéíóúñ]+)?|corretora(?:\\s+de\\s+[a-záéíóúñãõç]+)?|empresa|compañ[ií]a|companhia|plataforma|banco|fintech|organismo)\\s+([A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚÑáéíóúñ0-9.&-]*(?:\\s+[A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚÑáéíóúñ0-9.&-]*){0,3})\\s+${actionVerbs}`,
      'i'
    );
    const bm = bodyClean.match(bodyRe);
    if (bm && bm[1]) {
      const candidate = cleanEntityCandidate(bm[1]);
      if (isValidEntityCandidate(candidate)) {
        return candidate;
      }
    }
  }

  return cleanEntityCandidate(clean.split(/\s+/).slice(0, 5).join(' ').replace(/[:.,;]+$/, ''));
}

function inferAffectedNumbers(text) {
  const norm = normalizeAscii(text);
  const mMillion = norm.match(
    /\b(\d{1,3}(?:[.,]\d{1,2})?)\s*(millones|milhoes|million)\s+de\s+(clientes|usuarios|personas|pessoas|registros|pasaportes|contribuyentes|cuentas|chaves pix)/i
  );
  if (mMillion) {
    const num = Number(mMillion[1].replace(',', '.'));
    if (Number.isFinite(num) && num > 0) {
      return {
        approx: Math.round(num * 1_000_000),
        label: `${mMillion[1]} millones de ${mMillion[3]}`,
      };
    }
  }

  const mThousand = norm.match(
    /\b(\d{1,3}(?:[.,]\d{3})|\d{1,4})\s*(mil)?\s*(chaves pix|claves pix|clientes|usuarios|personas|pessoas|registros|trabajadores|empleados|pasajeros)/i
  );
  if (mThousand) {
    const rawNum = mThousand[1];
    const hasMil = Boolean(mThousand[2]);
    const numeric = hasMil
      ? Math.round(Number(rawNum.replace(',', '.')) * 1000)
      : Number(rawNum.replace(/[.,]/g, ''));
    if (Number.isFinite(numeric) && numeric >= 50) {
      return {
        approx: numeric,
        label: `${new Intl.NumberFormat('es-AR').format(numeric)} ${mThousand[3]}`,
      };
    }
  }
  return { approx: null, label: 'Alcance bajo evaluación pública' };
}

function inferFromHeuristics(pages) {
  const primary = pages[0];
  const combinedTitle = pages.map((p) => p.source.title).join(' ');
  const combinedBody = pages
    .map((p) => `${p.source.title}. ${p.description} ${p.paragraphs.slice(0, 5).join(' ')}`)
    .join('\n');
  const normAll = normalizeAscii(combinedBody);
  const normTitle = normalizeAscii(combinedTitle);

  const country = inferCountry(pages);
  const entity = inferEntityFromTitle(
    primary.source.title,
    `${primary.description || ''} ${primary.paragraphs.slice(0, 3).join(' ')}`
  );

  // Sector
  let sector = 'tecnologia';
  for (const [sec, re] of SECTOR_SIGNALS) {
    if (re.test(normTitle)) {
      sector = sec;
      break;
    }
  }
  if (sector === 'tecnologia') {
    for (const [sec, re] of SECTOR_SIGNALS) {
      if (re.test(normAll)) {
        sector = sec;
        break;
      }
    }
  }

  // Entity type
  let entityType = 'privado';
  if (
    sector === 'estado' ||
    sector === 'seguridad' ||
    /\b(ministerio|secretaria|gobierno|governo|municipalidad|alcaldia|legislatura|congreso|diputados|senado|universidad nacional|universidad tecnologica|banco central|banco de la nacion|banco do brasil|organismo publico|entidad estatal|estatal)\b/i.test(
      normAll
    )
  ) {
    entityType = 'publico';
  } else if (/\b(proveedor|software|cloud|nube|hosting|psti|tercerizada|fornecedor)\b/i.test(normTitle)) {
    entityType = 'proveedor';
  }

  // Vector
  let vector = 'acceso-no-autorizado';
  for (const [vec, re] of VECTOR_SIGNALS) {
    if (re.test(normTitle) || re.test(normAll)) {
      vector = vec;
      break;
    }
  }

  // Exposed data
  const exposedData = [];
  for (const [dt, re] of DATA_TYPE_SIGNALS) {
    if (re.test(normAll)) exposedData.push(dt);
  }
  if (exposedData.length === 0) {
    exposedData.push('identidad', 'contacto');
  }

  // Status
  let status = 'confirmado';
  if (
    /\b(reivindica|se atribuy|atribuiu|presunto|presunta|supuesta|alegan|sin confirmacion oficial|silencio oficial)\b/i.test(
      normTitle
    ) &&
    !/\b(confirm[ao]|confirmou|admiti[oó]|admitiu|comunic[aó]|comunicou|inform[aó]|informou)\b/i.test(
      normTitle
    )
  ) {
    status = /\b(fiscaliza|investiga|indaga)\b/i.test(normTitle) ? 'en-investigacion' : 'reivindicado';
  } else if (/\b(fiscaliza|en investigacion)\b/i.test(normTitle)) {
    status = 'en-investigacion';
  }

  // Threat actor
  let threatActor = null;
  for (const actor of KNOWN_ACTORS) {
    const escaped = actor.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (new RegExp(`\\b${escaped}\\b`, 'i').test(combinedBody)) {
      threatActor = actor;
      break;
    }
  }

  // Affected records
  const affected = inferAffectedNumbers(combinedBody);

  // Risk
  let risk = 'medio';
  const hasCriticalData = exposedData.some((d) => ['biometricos', 'salud', 'bancarios'].includes(d));
  const hasHighData = exposedData.some((d) => ['identidad', 'credenciales', 'fiscales', 'laborales'].includes(d));
  if (
    (hasCriticalData && (affected.approx >= 10000 || vector === 'ransomware' || sector === 'estado' || sector === 'salud')) ||
    (affected.approx && affected.approx >= 500000) ||
    exposedData.includes('biometricos') ||
    sector === 'energia'
  ) {
    risk = 'critico';
  } else if (hasCriticalData || hasHighData || vector === 'ransomware') {
    risk = 'alto';
  }

  // Summary & Details
  const summary = cleanSnippet(
    primary.description && primary.description.length >= 45
      ? primary.description
      : primary.paragraphs[0] || primary.source.title,
    360
  );

  const detailParts = [];
  if (primary.description && primary.description.length >= 45) detailParts.push(primary.description);
  for (const para of primary.paragraphs.slice(0, 3)) {
    if (!detailParts.some((d) => d.includes(para.slice(0, 40)))) {
      detailParts.push(para);
    }
  }
  const details = cleanSnippet(detailParts.join(' ') || summary, 720);

  // Official response sentence if detected
  const officialPara = pages
    .flatMap((p) => p.paragraphs)
    .find((p) =>
      /\b(comunicado|informo que|informou que|aseguro que|garantiu que|afirmo que|afirmou que|protocolos de seguridad|protocolos de seguranca|anpd|aaip|bcu|banco central|notifico|notificou)\b/i.test(
        normalizeAscii(p)
      )
    );
  const officialResponse = officialPara
    ? cleanSnippet(officialPara, 360)
    : 'Sin comunicado oficial detallado al momento de publicación; se actualizará cuando la entidad o el regulador publiquen nueva información.';

  return {
    entity,
    country,
    entityType,
    sector,
    risk,
    vector,
    status,
    exposedData: exposedData.slice(0, 5),
    threatActor,
    affectedCountLabel: affected.label,
    affectedRecordsApprox: affected.approx,
    summary,
    details,
    officialResponse,
  };
}

async function tryGeminiEnrichment(pages, heuristic) {
  const apiKey = process.env.GEMINI_API_KEY || '';
  if (!apiKey) return null;

  const articlesContext = pages
    .map(
      (p, i) =>
        `Fuente ${i + 1}: ${p.source.publisher} (${p.source.date})\nTítulo: ${p.source.title}\nDescripción: ${p.description}\nExtracto: ${p.paragraphs.slice(0, 5).join(' ').slice(0, 2000)}`
    )
    .join('\n\n');

  const prompt = `Sos editor de Radar Brechas, un registro ciudadano en español (rioplatense neutro) de brechas de seguridad en Sudamérica.
Con base EXCLUSIVAMENTE en las fuentes públicas provistas abajo, devolvé un objeto JSON válido con estos campos exactos:
{
  "entity": "Nombre limpio de la entidad afectada",
  "country": "AR|BR|CL|CO|PE|UY|PY|EC|BO|VE|REG",
  "entityType": "publico|privado|proveedor",
  "sector": "estado|salud|finanzas|telecomunicaciones|retail|tecnologia|educacion|energia|seguridad|turismo",
  "risk": "critico|alto|medio|bajo",
  "vector": "ransomware|cadena-suministro|credenciales|acceso-interno|configuracion|acceso-no-autorizado|defacement",
  "status": "confirmado|en-investigacion|reivindicado",
  "incidentDate": "YYYY-MM-DD o YYYY-MM",
  "disclosureDate": "YYYY-MM-DD",
  "threatActor": "string o null",
  "supplyChainProvider": "string o null",
  "affectedCountLabel": "Frase breve en español describiendo el alcance",
  "affectedRecordsApprox": numero entero o null,
  "exposedData": ["identidad","biometricos","salud","bancarios","fiscales","credenciales","contacto","laborales","documentos"],
  "summary": "Resumen claro en español de 1-2 oraciones",
  "details": "Detalle objetivo en español de 2-4 oraciones con cronología y datos expuestos/no expuestos",
  "officialResponse": "Respuesta oficial de la entidad o regulador en español (o silencio oficial si aplica)",
  "recommendations": ["2 recomendaciones prácticas en español para las personas afectadas"]
}
Reglas:
- Si la fuente está en portugués o inglés, redactá TODOS los textos en español claro.
- No inventes cifras ni datos que no figuren en las fuentes.
- Si es un incidente estatal en Venezuela donde el organismo niega filtración sin auditoría independiente, aclaralo explícitamente.

FUENTES:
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
      console.warn(`Aviso: Gemini API devolvió HTTP ${res.status}; se usará extracción local.`);
      return null;
    }
    const data = await res.json();
    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    const parsed = JSON.parse(rawText);

    // Validar y sanitizar respuesta contra el esquema estricto
    const safeExposed = Array.isArray(parsed.exposedData)
      ? [...new Set(parsed.exposedData.filter((d) => VALID_DATA_TYPES.has(d)))]
      : [];

    return {
      entity: typeof parsed.entity === 'string' && parsed.entity.trim().length >= 2 ? parsed.entity.trim() : heuristic.entity,
      country: VALID_COUNTRIES.has(parsed.country) ? parsed.country : heuristic.country,
      entityType: VALID_ENTITY_TYPES.has(parsed.entityType) ? parsed.entityType : heuristic.entityType,
      sector: VALID_SECTORS.has(parsed.sector) ? parsed.sector : heuristic.sector,
      risk: VALID_RISKS.has(parsed.risk) ? parsed.risk : heuristic.risk,
      vector: VALID_VECTORS.has(parsed.vector) ? parsed.vector : heuristic.vector,
      status: VALID_STATUS.has(parsed.status) ? parsed.status : heuristic.status,
      incidentDate:
        typeof parsed.incidentDate === 'string' && /^\d{4}(-\d{2})?(-\d{2})?$/.test(parsed.incidentDate)
          ? parsed.incidentDate
          : null,
      disclosureDate: extractIsoDate(parsed.disclosureDate),
      threatActor: typeof parsed.threatActor === 'string' && parsed.threatActor.trim() ? parsed.threatActor.trim() : heuristic.threatActor,
      supplyChainProvider:
        typeof parsed.supplyChainProvider === 'string' && parsed.supplyChainProvider.trim()
          ? parsed.supplyChainProvider.trim()
          : null,
      affectedCountLabel:
        typeof parsed.affectedCountLabel === 'string' && parsed.affectedCountLabel.trim().length >= 3
          ? parsed.affectedCountLabel.trim()
          : heuristic.affectedCountLabel,
      affectedRecordsApprox:
        Number.isFinite(Number(parsed.affectedRecordsApprox)) && Number(parsed.affectedRecordsApprox) > 0
          ? Math.round(Number(parsed.affectedRecordsApprox))
          : heuristic.affectedRecordsApprox,
      exposedData: safeExposed.length > 0 ? safeExposed : heuristic.exposedData,
      summary: typeof parsed.summary === 'string' && parsed.summary.trim().length >= 15 ? parsed.summary.trim() : heuristic.summary,
      details: typeof parsed.details === 'string' && parsed.details.trim().length >= 15 ? parsed.details.trim() : heuristic.details,
      officialResponse:
        typeof parsed.officialResponse === 'string' && parsed.officialResponse.trim().length >= 10
          ? parsed.officialResponse.trim()
          : heuristic.officialResponse,
      recommendations:
        Array.isArray(parsed.recommendations) && parsed.recommendations.length > 0
          ? parsed.recommendations.map((r) => String(r).trim()).filter(Boolean).slice(0, 4)
          : null,
    };
  } catch (err) {
    console.warn(`Aviso: no se pudo enriquecer con Gemini (${err.message}); se usará extracción local.`);
    return null;
  }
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

function buildRecommendations(exposedData, customRecs, aiRecs) {
  if (customRecs) {
    const parsed = customRecs
      .split('||')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsed.length > 0) return parsed;
  }
  if (Array.isArray(aiRecs) && aiRecs.length > 0) return aiRecs;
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

  const urls = parseUrls(rawUrls);
  if (urls.length === 0) {
    throw new Error('El campo "source_urls" es obligatorio y debe incluir al menos una URL pública HTTPS directa.');
  }

  const isUpdate = rawEntity.toLowerCase().startsWith('update:');
  const fallbackDate = extras.disclosuredate || todayIso();

  console.log(`Descargando y analizando ${urls.length} fuente(s)...`);
  const fetchedPages = [];
  for (const u of urls) {
    fetchedPages.push(await fetchSourcePage(u, fallbackDate));
  }
  const fetchedSources = fetchedPages.map((p) => p.source);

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
      record.recommendations = buildRecommendations(record.exposedData, extras.recommendations, null);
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
    const heuristic = inferFromHeuristics(fetchedPages);
    const ai = await tryGeminiEnrichment(fetchedPages, heuristic);
    const inferred = ai || heuristic;
    console.log(`Modo de extracción: ${ai ? 'Gemini + heurística' : 'heurística local (sin API key)'}`);

    const entity = rawEntity || inferred.entity;
    const country =
      rawCountry && rawCountry !== 'AUTO' && VALID_COUNTRIES.has(rawCountry)
        ? rawCountry
        : inferred.country;

    const cls = rawClassification
      ? parseClassification(rawClassification)
      : {
          entityType: inferred.entityType,
          sector: inferred.sector,
          risk: inferred.risk,
          vector: inferred.vector,
          status: inferred.status,
        };

    const exposedData = rawExposedData ? parseExposedData(rawExposedData) : inferred.exposedData;

    const disclosureDate =
      extractIsoDate(extras.disclosuredate) ||
      inferred.disclosureDate ||
      fetchedSources.map((s) => s.date).sort()[0] ||
      todayIso();
    const incidentDate =
      extras.incidentdate && /^\d{4}(-\d{2})?(-\d{2})?$/.test(extras.incidentdate)
        ? extras.incidentdate
        : inferred.incidentDate || disclosureDate.slice(0, 7);

    const year = disclosureDate.slice(0, 4);
    const entitySlug = extras.slug ? slugify(extras.slug) : slugify(entity);
    const id = extras.id ? slugify(extras.id) : `${country.toLowerCase()}-${entitySlug}-${year}`;
    targetFile = path.join(DATA_DIR, `${id}.json`);
    if (fs.existsSync(targetFile)) {
      throw new Error(
        `Ya existe data/brechas/${id}.json. Si querés actualizarla, usá entity="update:${id}", o indicá otro id en extras (ej: id=${id}-2).`
      );
    }

    const threatActor = extras.actor || inferred.threatActor || null;
    const supplyChainProvider = extras.provider || inferred.supplyChainProvider || null;
    const affectedRecordsApprox =
      extras.records && Number.isFinite(Number(extras.records))
        ? Math.round(Number(extras.records))
        : inferred.affectedRecordsApprox || null;

    record = {
      id,
      entity,
      entitySlug,
      entityType: cls.entityType,
      country,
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
      ...(supplyChainProvider ? { supplyChainProvider } : {}),
      ...(threatActor ? { threatActor } : {}),
      affectedCountLabel: extras.affected || inferred.affectedCountLabel || 'Alcance bajo evaluación pública',
      ...(affectedRecordsApprox ? { affectedRecordsApprox } : {}),
      exposedData,
      summary: rawSummary || inferred.summary,
      details: rawDetails || inferred.details || rawSummary || inferred.summary,
      officialResponse: rawOfficialResponse || inferred.officialResponse,
      recommendations: buildRecommendations(exposedData, extras.recommendations, inferred.recommendations),
      status: cls.status,
      sources: fetchedSources,
    };
    action = 'created';
  }

  fs.writeFileSync(targetFile, JSON.stringify(record, null, 2) + '\n', 'utf-8');

  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `breach_id=${record.id}\nbreach_file=data/brechas/${record.id}.json\nbreach_action=${action}\nbreach_entity=${record.entity.replace(/\r?\n/g, ' ')}\nbreach_country=${record.country}\n`
    );
  }

  console.log(`\nOK (${action}): data/brechas/${record.id}.json`);
  console.log(JSON.stringify(record, null, 2));
}

export {
  DATA_DIR,
  VALID_COUNTRIES,
  VALID_ENTITY_TYPES,
  VALID_SECTORS,
  VALID_RISKS,
  VALID_VECTORS,
  VALID_STATUS,
  VALID_DATA_TYPES,
  DEFAULT_RECOMMENDATIONS,
  normalizeAscii,
  slugify,
  todayIso,
  extractIsoDate,
  fetchSourcePage,
  inferFromHeuristics,
  parseUrls,
  parseExposedData,
  buildRecommendations,
};

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`ERROR: ${err.message}`);
    process.exit(1);
  });
}
