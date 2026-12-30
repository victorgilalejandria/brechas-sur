#!/usr/bin/env node
/**
 * Radar Brechas — Monitor de avisos y noticias de brechas de seguridad en Sudamérica.
 *
 * Recolecta fuentes públicas (Google News RSS por país, medios regionales de ciberseguridad
 * y medios globales filtrados para Sudamérica), elimina ruido, agrupa notas sobre un mismo
 * incidente, cruza contra data/brechas/*.json y genera reportes en monitor/latest.md y monitor/latest.json.
 *
 * Uso:
 *   node scripts/monitor-breaches.mjs
 *   node scripts/monitor-breaches.mjs --days 7 --country AR,BR,CL
 *   node scripts/monitor-breaches.mjs --days 30 --min-score 4 --out monitor
 */

import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const DATA_DIR = path.resolve(process.cwd(), 'data', 'brechas');
const SITE_ORIGIN = process.env.SITE_URL || 'https://radarbrechas.com.ar';
const USER_AGENT = `RadarBrechasMonitor/1.0 (+${SITE_ORIGIN}; public-news-aggregator)`;
const FETCH_TIMEOUT_MS = 12000;
const MAX_FEED_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 3;
const CONCURRENCY = 4;
const GNEWS_DELAY_MS = 400;
const ISSUE_LABEL = 'monitor';
const ISSUE_TITLE_PREFIX = 'Radar de brechas — Sudamérica';
const MAX_STATE_ITEMS_HASHES = 360;
const MAX_STATE_REVIEWED_HASHES = 240;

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

function isAllowedPublicHttpsUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) {
    return false;
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (
    !host ||
    host === 'localhost' ||
    host === 'nip.io' ||
    host === 'sslip.io' ||
    host === 'localtest.me' ||
    host === 'lvh.me' ||
    RESERVED_OR_REBIND_SUFFIXES.some((s) => host.endsWith(s)) ||
    host === 'onion' ||
    host.endsWith('.onion') ||
    host.includes('.onion.') ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ||
    /^(?:0x[0-9a-f]+|\d+)$/i.test(host) ||
    host.includes(':')
  ) {
    return false;
  }
  if (
    FORBIDDEN_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`)) ||
    FORBIDDEN_HOST_KEYWORDS_RE.test(host)
  ) {
    return false;
  }
  return true;
}

const COUNTRY_NAMES = {
  AR: 'Argentina',
  BR: 'Brasil',
  CL: 'Chile',
  CO: 'Colombia',
  PE: 'Perú',
  UY: 'Uruguay',
  PY: 'Paraguay',
  EC: 'Ecuador',
  BO: 'Bolivia',
  VE: 'Venezuela',
  REG: 'Regional / Sudamérica',
};

const COUNTRY_ORDER = ['AR', 'BR', 'CL', 'CO', 'PE', 'UY', 'PY', 'EC', 'BO', 'VE', 'REG'];

const COUNTRY_PATTERNS = {
  AR: [
    /\bargentin[ao]s?\b/i,
    /\bbuenos aires\b/i,
    /\bcaba\b/i,
    /\bcordoba\b/i,
    /\brosario\b/i,
    /\bmendoza\b/i,
    /\btucuman\b/i,
    /\bcatamarca\b/i,
    /\bchaco\b/i,
    /\bneuquen\b/i,
    /\bsan juan\b/i,
    /\bsanta fe\b/i,
    /\bsalta\b/i,
    /\bentre rios\b/i,
    /\brio negro\b/i,
    /\bchubut\b/i,
    /\bmisiones\b/i,
    /\bcorrientes\b/i,
    /\bjujuy\b/i,
    /\bla plata\b/i,
    /\bmar del plata\b/i,
    /\baaip\b/i,
    /\bcert\.?ar\b/i,
    /\brenaper\b/i,
    /\bpami\b/i,
    /\banses\b/i,
    /\bafip\b/i,
    /\barca\b/i,
    /\bbcra\b/i,
    /\bufeci\b/i,
    /\butn\b/i,
    /\bcoto\b/i,
    /\bla anonima\b/i,
    /\bdespegar\b/i,
    /\bmercado libre\b/i,
    /\b\.com\.ar\b/i,
    /\b\.gob\.ar\b/i,
  ],
  BR: [
    /\bbrasil\w*\b/i,
    /\bbrazil\w*\b/i,
    /\bsao paulo\b/i,
    /\brio de janeiro\b/i,
    /\bbrasilia\b/i,
    /\bminas gerais\b/i,
    /\bparana\b/i,
    /\bmppr\b/i,
    /\bcuritiba\b/i,
    /\bporto alegre\b/i,
    /\bbahia\b/i,
    /\banpd\b/i,
    /\bcert\.?br\b/i,
    /\blgpd\b/i,
    /\bpix\b/i,
    /\bbanco central do brasil\b/i,
    /\bcaixa economica\b/i,
    /\bneon pagamentos\b/i,
    /\bgov\.br\b/i,
    /\bcpf\b/i,
    /\b(sistema unico de saude|conecte sus|meu sus)\b/i,
    /\bserasa\b/i,
    /\b\.com\.br\b/i,
  ],
  CL: [
    /\bchilen[ao]s?\b/i,
    /\bchile\b/i,
    /\bsantiago de chile\b/i,
    /\bvalparaiso\b/i,
    /\bconcepcion\b/i,
    /\banci\b/i,
    /\bcsirt\b/i,
    /\bclaveunica\b/i,
    /\bconsalud\b/i,
    /\bfonasa\b/i,
    /\bisapre\b/i,
    /\b\.gob\.cl\b/i,
    /\b\.cl\b/i,
  ],
  CO: [
    /\bcolombi[ao]n?[ao]?s?\b/i,
    /\bbogota\b/i,
    /\bmedellin\b/i,
    /\bcali\b/i,
    /\bbarranquilla\b/i,
    /\bcolcert\b/i,
    /\bdian\b/i,
    /\bsuperintendencia de industria y comercio\b/i,
    /\brnbd\b/i,
    /\beps\b/i,
    /\b\.gov\.co\b/i,
    /\b\.com\.co\b/i,
  ],
  PE: [
    /\bperu\w*\b/i,
    /\blima\b/i,
    /\barequipa\b/i,
    /\bpecert\b/i,
    /\binterbank\b/i,
    /\breniec\b/i,
    /\bsunat\b/i,
    /\bdirin\b/i,
    /\bessalud\b/i,
    /\byape\b/i,
    /\b\.gob\.pe\b/i,
    /\b\.com\.pe\b/i,
  ],
  UY: [
    /\buruguay[ao]?s?\b/i,
    /\bmontevideo\b/i,
    /\bcertuy\b/i,
    /\burcdp\b/i,
    /\bagesic\b/i,
    /\bantel\b/i,
    /\bbrou\b/i,
    /\bmidinero\b/i,
    /\bmi dinero\b/i,
    /\bbcu\b/i,
    /\bbps\b/i,
    /\bgub\.uy\b/i,
    /\b\.com\.uy\b/i,
  ],
  PY: [
    /\bparaguay[ao]?s?\b/i,
    /\basuncion\b/i,
    /\bcert-?py\b/i,
    /\bmitic\b/i,
    /\b\.gov\.py\b/i,
    /\b\.com\.py\b/i,
  ],
  EC: [
    /\becuador\b/i,
    /\becuatorian[ao]s?\b/i,
    /\bquito\b/i,
    /\bguayaquil\b/i,
    /\bcuenca\b/i,
    /\becucert\b/i,
    /\bspdp\b/i,
    /\blopdp\b/i,
    /\bcnt\b/i,
    /\b\.gob\.ec\b/i,
    /\b\.com\.ec\b/i,
  ],
  BO: [
    /\bbolivi[ao]n?[ao]?s?\b/i,
    /\bla paz\b/i,
    /\bsanta cruz de la sierra\b/i,
    /\bcochabamba\b/i,
    /\bagetic\b/i,
    /\bcgii\b/i,
    /\basfi\b/i,
    /\b\.gob\.bo\b/i,
    /\b\.com\.bo\b/i,
  ],
  VE: [
    /\bvenezuel\w*\b/i,
    /\bvenezolan[ao]s?\b/i,
    /\bcaracas\b/i,
    /\bmaracaibo\b/i,
    /\bsuscerte\b/i,
    /\bvencert\b/i,
    /\bconatel\b/i,
    /\bcantv\b/i,
    /\bintt\b/i,
    /\b\.gob\.ve\b/i,
  ],
  REG: [
    /\bsudameric\w*\b/i,
    /\bsurameric\w*\b/i,
    /\bsouth america\w*\b/i,
    /\blatinoameric\w*\b/i,
    /\bamerica latina\b/i,
    /\blatin america\w*\b/i,
    /\blatam\b/i,
    /\bcono sur\b/i,
    /\bmercosur\b/i,
    /\bmercosul\b/i,
    /\bcsirtamericas\b/i,
    /\bredipd\b/i,
  ],
};

// Países o entidades claramente fuera de Sudamérica: si aparecen en el título sin ningún país sudamericano,
// descontamos fuerte para evitar falsos positivos geopolíticos/internacionales.
const FOREIGN_ONLY_RE =
  /\b(reino unido|united kingdom|uk\b|estados unidos|ee\.?uu\.?|united states|rusia|russia|ucrania|ukraine|china|iran|israel|espana|spain|madrid|barcelona|mexico|mexican[ao]|francia|france|alemania|germany|italia|italy|japon|japan|corea del norte|north korea|india|australia|canada|union europea|european union|pentagon[o]?|fbi|cisa|nhs|dgt|endesa|iberia|hm hospitales)\b/i;

const STRONG_INCIDENT_RULES = [
  { re: /\b(filtracion de datos|filtraciones de datos|brecha de datos|brecha de seguridad)\b/i, weight: 5 },
  { re: /\b(vazamento de dados|vazamentos de dados|incidente de seguranca|quebra de seguranca)\b/i, weight: 5 },
  { re: /\b(data breach|data leak|security breach|leaked database|stolen data)\b/i, weight: 5 },
  { re: /\b(ransomware|doble extorsion|dupla extorsao|secuestro de datos|sequestro de dados)\b/i, weight: 5 },
  { re: /\b(sufrio un ciberataque|sufrieron ciberataques|sufrio un ataque|sofreu ataque|sofreu um ciberataque|alvo de ataque|alvo de ciberataque)\b/i, weight: 5 },
  { re: /\b(acceso no autorizado|acesso nao autorizado|intrusion|intrusao)\b/i, weight: 4 },
  { re: /\b(datos expuestos|dados expostos|datos robados|dados roubados|datos filtrados|dados vazados|exfiltracion|exfiltracao)\b/i, weight: 4 },
  { re: /\b(hackearon|hackeado|hackeada|hackeados|invadido|invadida|ciberataques? a |ataque hacker a )\b/i, weight: 4 },
];

const MEDIUM_INCIDENT_RULES = [
  { re: /\b(ciberataque|ciberataques|ataque cibernetico|ataques ciberneticos|ataque hacker|ataques hackers)\b/i, weight: 2 },
  { re: /\b(filtracion|filtraciones|vazamento|vazamentos|brecha|brechas)\b/i, weight: 2 },
  { re: /\b(credenciales|credenciais|contrasenas|senhas|base de datos|banco de dados|padron|padrones|registros medicos|historias clinicas)\b/i, weight: 2 },
  { re: /\b(clientes afectados|usuarios afectados|titulares afetados|notifico a sus usuarios|notificou)\b/i, weight: 2 },
  { re: /\b(webs caidas|sistemas caidos|sistemas paralizados|servicos fora do ar|suspende ventas|suspendio sus ventas)\b/i, weight: 2 },
  { re: /\b(anpd|aaip|anci|urcdp|csirt|cert\.?ar|cert\.?br|certuy|cert-?py|colcert|spdp|pecert)\b/i, weight: 1 },
];

const NOISE_PENALTY_RULES = [
  { re: /\b(como proteger|como evitar|o que fazer se|guia para|consejos para|dicas para|pasos para proteger|que es el ransomware|o que e ransomware)\b/i, weight: -6 },
  { re: /\b(processo seletivo|proceso selectivo|concurso publico|agenda regulatoria|relatorios de transparencia|consulta publica|audiencia publica)\b/i, weight: -7 },
  { re: /\b(webinar|congreso|evento|curso gratuito|capacitacion|capacitacao|taller|bootcamp|becas|premios|ranking|mercado de ciberseguridad)\b/i, weight: -5 },
  { re: /\b(informe anual|reporte anual|estudio revela|pesquisa mostra|encuesta|tendencias 202\d|predicciones 202\d|crecen los ciberataques|aumentan los ciberataques|se disparan los|panorama de ciberataques|cierre de ano en alerta)\b/i, weight: -5 },
  { re: /\b((sube|aumenta|crece|cresce|subiram|aumentaram)\s+\d+%|pueden costar|pode custar|costo promedio|custo medio)\b/i, weight: -5 },
  { re: /\b(cve-20\d{2}-\d+|kernel de linux|openwrt|bitlocker|pentesting|wazuh|actualizacion de seguridad|parche de seguridad|patch tuesday|falla critica en servidores)\b/i, weight: -6 },
  { re: /\b(estafa por whatsapp|phishing bancario|cuidado con el nuevo fraude|alerta por estafas|nueva modalidad de estafa|vira isca para golpe)\b/i, weight: -4 },
  { re: /\b(brecha salarial|brecha cambiaria|brecha digital|brecha de genero|brecha fiscal|brecha energetica)\b/i, weight: -10 },
];

const SECTOR_HINTS = [
  ['salud', /\b(hospital|clinica|salud|saude|obra social|prepaga|isapre|fonasa|eps|farmacia|medic[oa]|paciente|laboratorio|pami|sistema unico de saude)\b/i],
  ['finanzas', /\b(banco|bank|fintech|billetera|midinero|mi dinero|tarjeta|pix|credito|seguro|aseguradora|cooperativa|bolsa|financiera|cbu|bcra|bcu|caixa|pagamentos)\b/i],
  ['estado', /\b(gobierno|governo|ministerio|municipalidad|municipio|prefeitura|legislatura|congreso|senado|poder judicial|fiscalia|tribunal|aduana|tributari|dian|afip|arca|sunat|renaper|reniec|estatal|organismo publico|intt|bps|mppr)\b/i],
  ['educacion', /\b(universidad|universidade|facultad|utn|escuela|colegio|educacion|educacao|rectorado|alumnos|profesores)\b/i],
  ['retail', /\b(supermercado|retail|comercio|tienda|loja|ecommerce|cadena de|coto|anonima|farmacity|falabella|mercado libre)\b/i],
  ['telecomunicaciones', /\b(telecom|telefonica|operadora|telefonia|isp|antel|claro|movistar|personal|vivo|tim|entel|tigo|cnt)\b/i],
  ['turismo', /\b(aerolinea|vuelos|viajes|turismo|hotel|despegar|pasajeros|passageiros|latam airlines|aerolineas|\bgol\b)\b/i],
  ['energia', /\b(energia|electrica|petrolera|minera|ypf|petrobras|ecopetrol|codelco|gas)\b/i],
  ['seguridad', /\b(policia|ejercito|defensa|fuerzas armadas|inteligencia|dirin|gendarmeria)\b/i],
  ['tecnologia', /\b(proveedor|software|nube|cloud|hosting|datacenter|saas|consultora|tecnologia)\b/i],
];

const VECTOR_HINTS = [
  ['ransomware', /\b(ransomware|secuestro de datos|sequestro de dados|rescate|resgate|cifrado de archivos|lockbit|qilin|play|akira|medusa|dragonforce|rhysida|inc ransom|clop|hunters)\b/i],
  ['cadena-suministro', /\b(proveedor|tercero|terceirizad|cadena de suministro|supply chain|psti|software de gestion)\b/i],
  ['configuracion', /\b(mala configuracion|servidor expuesto|bucket|api expuesta|sin contrasena|sin clave|base de datos abierta|misconfigured)\b/i],
  ['credenciales', /\b(robo de credenciales|credenciales filtradas|credential|infostealer|phishing interno|clave comprometida)\b/i],
  ['acceso-interno', /\b(empleado|exempleado|insider|acceso interno|funcionario)\b/i],
  ['defacement', /\b(defacement|desfiguracion|sitio intervenido|pagina hackeada|cambio la portada)\b/i],
];

const STOPWORDS = new Set([
  'para', 'como', 'sobre', 'entre', 'desde', 'hasta', 'tras', 'ante', 'bajo', 'contra', 'hacia',
  'este', 'esta', 'estos', 'estas', 'ese', 'esa', 'esos', 'esas', 'todo', 'toda', 'todos', 'todas',
  'unos', 'unas', 'otro', 'otra', 'otros', 'otras', 'pero', 'sino', 'porque', 'cuando', 'donde',
  'quien', 'cual', 'cuyo', 'como', 'mas', 'menos', 'muy', 'bien', 'mal', 'aqui', 'alli', 'ahora',
  'despues', 'antes', 'durante', 'segun', 'tambien', 'solo', 'puede', 'pueden', 'fueron', 'siendo',
  'sido', 'tiene', 'tienen', 'tenia', 'habia', 'hacer', 'hecho', 'dice', 'dijo', 'afirmo', 'aseguro',
  'nuevo', 'nueva', 'nuevos', 'nuevas', 'dias', 'anos', 'meses', 'horas', 'caso', 'casos', 'datos',
  'dados', 'ciberataque', 'ciberataques', 'ataque', 'ataques', 'filtracion', 'vazamento', 'brecha',
  'ransomware', 'seguridad', 'seguranca', 'ciberseguridad', 'ciberseguranca', 'noticias', 'noticia',
  'argentina', 'brasil', 'chile', 'colombia', 'peru', 'uruguay', 'paraguay', 'ecuador', 'bolivia',
  'venezuela', 'latinoamerica', 'sudamerica', 'pela', 'pelo', 'pelos', 'pelas', 'para', 'com', 'sem',
  'uma', 'uns', 'umas', 'dos', 'das', 'que', 'por', 'con', 'sin', 'del', 'las', 'los', 'una', 'uno',
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'after', 'over', 'into', 'data', 'breach',
  'attack', 'cyberattack', 'hack', 'leak', 'security', 'company', 'empresa', 'empresas', 'sistema',
  'sistemas', 'usuarios', 'clientes', 'personas', 'pais', 'nacional', 'gobierno', 'governo',
  'personales', 'pessoais', 'expuso', 'expone', 'exponer', 'expostos', 'expuestos', 'sufrio',
  'sufrieron', 'sofreu', 'confirma', 'confirmo', 'confirmou', 'alerta', 'alertaron', 'informa',
  'informo', 'informou', 'reporta', 'denuncia', 'comunica', 'comunico', 'comunicou', 'aseguro',
  'asegura', 'parte', 'algunos', 'varios', 'posible', 'presunta', 'cibernetico', 'ciberneticos',
  'hacker', 'hackers', 'digital', 'digitales', 'plataforma', 'servicios', 'servicos', 'afectados',
  'afetados', 'afecto', 'afectara', 'robados', 'roubados', 'filtrados', 'vazados', 'cuenta',
  'cuentas', 'contas', 'incidente', 'fallas', 'esto', 'sabe', 'sobre', 'pero', 'saldos', 'vieron',
  'aclaro', 'dijo', 'segun', 'tras', 'antes', 'previa', 'luego', 'despues', 'mas', 'menos',
]);

// Tokens demasiado genéricos para cruzar contra fichas existentes sin falsos positivos
const GENERIC_ENTITY_TOKENS = new Set([
  'banco', 'hospital', 'clinico', 'clinica', 'gobierno', 'nacional', 'nacion', 'digital', 'argentino',
  'argentina', 'brasil', 'chile', 'colombia', 'peru', 'uruguay', 'paraguay', 'ecuador', 'bolivia',
  'venezuela', 'entidades', 'publicas', 'publico', 'publica', 'portales', 'municipales', 'municipal',
  'ministerio', 'secretaria', 'universidad', 'software', 'networks', 'consultores', 'tercerizadas',
  'cobranza', 'informe', 'medico', 'legislatura', 'cooperativas', 'cyberteam', 'leaks', 'salud',
  'grupo', 'servicios', 'sistemas', 'estado', 'central', 'general', 'federal', 'regional', 'social',
  'registro', 'civil', 'instituto', 'fundacion', 'agencia', 'plataforma', 'constructores', 'alcaldias',
]);

// Siglas genéricas o de reguladores que no deben identificar por sí solas una entidad salvo que sea su propio slug
const NON_ENTITY_ACRONYMS = new Set([
  'pix', 'usd', 'dni', 'cpf', 'cnpj', 'rut', 'cuit', 'cuil', 'srl', 'sas', 'ltda', 'inc', 'llc',
  'psti', 'lgpd', 'lopdp', 'aaip', 'anpd', 'anci', 'csirt', 'cert', 'urcdp', 'spdp', 'mitic',
  'agetic', 'colcert', 'pecert', 'ecucert', 'certuy', 'suscerte', 'vencert', 'bcra', 'bcu', 'bcrp',
  'sbs', 'asfi', 'att', 'indecopi', 'conatel', 'ceo', 'vpn', 'sms', 'url', 'web', 'app', 'api',
  'cve', 'ddos', 'ong', 'pyme', 'pymes', 'eeuu', 'latam', 'fifa', 'cia', 'fbi', 'cisa',
]);

function parseArgs(argv) {
  const opts = {
    days: 14,
    countries: null,
    minScore: 4,
    outDir: path.resolve(process.cwd(), 'monitor'),
    jsonStdout: false,
    quiet: false,
    publishGithub: false,
    publishForgejo: false,
    maxNew: 30,
    maxUpdates: 10,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--days' && argv[i + 1]) {
      const n = Number(argv[++i]);
      if (Number.isFinite(n) && n >= 1 && n <= 90) opts.days = Math.round(n);
    } else if ((arg === '--country' || arg === '--countries') && argv[i + 1]) {
      const list = argv[++i]
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter((c) => COUNTRY_NAMES[c]);
      if (list.length > 0) opts.countries = new Set(list);
    } else if (arg === '--min-score' && argv[i + 1]) {
      const n = Number(argv[++i]);
      if (Number.isFinite(n)) opts.minScore = n;
    } else if (arg === '--out' && argv[i + 1]) {
      opts.outDir = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === '--json') {
      opts.jsonStdout = true;
    } else if (arg === '--quiet') {
      opts.quiet = true;
    } else if (arg === '--publish-github') {
      opts.publishGithub = true;
    } else if (arg === '--publish-forgejo') {
      opts.publishForgejo = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(`Radar Brechas — Monitor de brechas en Sudamérica

Uso:
  node scripts/monitor-breaches.mjs [opciones]

Opciones:
  --days <N>              Ventana de días hacia atrás (1-90, defecto: 14)
  --country <AR,BR,...>   Filtrar países específicos (AR,BR,CL,CO,PE,UY,PY,EC,BO,VE,REG)
  --min-score <N>         Puntaje mínimo de relevancia (defecto: 4)
  --out <carpeta>         Carpeta de salida para latest.md y latest.json (defecto: monitor)
  --publish-github        Actualiza/crea el Issue en GitHub vía REST API (requiere GITHUB_TOKEN y opcional GITHUB_REPO)
  --publish-forgejo       Actualiza/crea el Issue en Forgejo vía REST API (requiere FORGEJO_URL, FORGEJO_TOKEN y FORGEJO_REPO)
  --json                  Imprimir resultado JSON por stdout
  --quiet                 No imprimir resumen en consola
`);
      process.exit(0);
    }
  }
  return opts;
}

function buildSources(days) {
  const w = `when:${days}d`;
  const gn = (query, hl, gl, ceid) =>
    `https://news.google.com/rss/search?q=${encodeURIComponent(`${query} ${w}`)}&hl=${hl}&gl=${gl}&ceid=${ceid}`;

  const esCore = '("filtración de datos" OR "brecha de datos" OR "brecha de seguridad" OR ransomware OR ciberataque OR "ataque cibernético" OR "datos filtrados")';

  return [
    // Tier 1: Google News por país (Sudamérica completa)
    {
      id: 'gnews-ar',
      name: 'Google News — Argentina',
      tier: 'pais',
      defaultCountry: 'AR',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Argentina`, 'es-419', 'AR', 'AR:es-419'),
    },
    {
      id: 'gnews-br',
      name: 'Google News — Brasil',
      tier: 'pais',
      defaultCountry: 'BR',
      requireSouthAmericaMatch: false,
      url: gn(
        '("vazamento de dados" OR "incidente de segurança" OR "ataque hacker" OR ransomware OR ciberataque) Brasil',
        'pt-BR',
        'BR',
        'BR:pt-419'
      ),
    },
    {
      id: 'gnews-br-cisoadvisor',
      name: 'CISO Advisor (vía Google News)',
      tier: 'regional',
      defaultCountry: 'BR',
      requireSouthAmericaMatch: false,
      url: gn('site:cisoadvisor.com.br (vazamento OR ransomware OR ataque OR incidente OR ANPD)', 'pt-BR', 'BR', 'BR:pt-419'),
    },
    {
      id: 'gnews-cl',
      name: 'Google News — Chile',
      tier: 'pais',
      defaultCountry: 'CL',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Chile`, 'es-419', 'CL', 'CL:es-419'),
    },
    {
      id: 'gnews-co',
      name: 'Google News — Colombia',
      tier: 'pais',
      defaultCountry: 'CO',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Colombia`, 'es-419', 'CO', 'CO:es-419'),
    },
    {
      id: 'gnews-pe',
      name: 'Google News — Perú',
      tier: 'pais',
      defaultCountry: 'PE',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Perú`, 'es-419', 'PE', 'PE:es-419'),
    },
    {
      id: 'gnews-uy',
      name: 'Google News — Uruguay',
      tier: 'pais',
      defaultCountry: 'UY',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Uruguay`, 'es-419', 'UY', 'UY:es-419'),
    },
    {
      id: 'gnews-py',
      name: 'Google News — Paraguay',
      tier: 'pais',
      defaultCountry: 'PY',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Paraguay`, 'es-419', 'PY', 'PY:es-419'),
    },
    {
      id: 'gnews-ec',
      name: 'Google News — Ecuador',
      tier: 'pais',
      defaultCountry: 'EC',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Ecuador`, 'es-419', 'EC', 'EC:es-419'),
    },
    {
      id: 'gnews-bo',
      name: 'Google News — Bolivia',
      tier: 'pais',
      defaultCountry: 'BO',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Bolivia`, 'es-419', 'BO', 'BO:es-419'),
    },
    {
      id: 'gnews-ve',
      name: 'Google News — Venezuela',
      tier: 'pais',
      defaultCountry: 'VE',
      requireSouthAmericaMatch: false,
      url: gn(`${esCore} Venezuela`, 'es-419', 'VE', 'VE:es-419'),
    },
    {
      id: 'gnews-reg',
      name: 'Google News — Regional Sudamérica/LATAM',
      tier: 'regional',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: gn(`${esCore} (Sudamérica OR Latinoamérica OR Latam)`, 'es-419', 'AR', 'AR:es-419'),
    },
    {
      id: 'gnews-regulators',
      name: 'Google News — Reguladores y CERTs sudamericanos',
      tier: 'regulador',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: gn(
        '(AAIP OR ANPD OR ANCI OR CSIRT OR URCDP OR CERTuy OR "CERT-PY" OR SPDP OR colCERT OR EcuCERT) ("filtración" OR "brecha" OR "vazamento" OR ransomware OR ciberataque OR "incidente de seguridad" OR "incidente de segurança")',
        'es-419',
        'AR',
        'AR:es-419'
      ),
    },
    {
      id: 'gnews-watchdogs-mentions',
      name: 'Google News — Observatorios y ONG digitales (VE Sin Filtro, Karisma, TEDIC, etc.)',
      tier: 'watchdog',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: false,
      url: gn(
        '("VE Sin Filtro" OR "Derechos Digitales" OR "Fundación Karisma" OR Hiperderecho OR TEDIC OR "Data Privacy Brasil" OR "Internet Bolivia" OR "Vía Libre") (brecha OR filtración OR hackeo OR ciberataque OR ransomware OR vazamento)',
        'es-419',
        'AR',
        'AR:es-419'
      ),
    },
    {
      id: 'gnews-vesinfiltro-site',
      name: 'VE Sin Filtro (vía Google News)',
      tier: 'watchdog',
      defaultCountry: 'VE',
      requireSouthAmericaMatch: false,
      url: gn('site:vesinfiltro.org (ciberseguridad OR hackeo OR filtración OR ransomware OR datos OR brecha)', 'es-419', 'VE', 'VE:es-419'),
    },

    // Tier 1.5: Observatorios y ONG de derechos digitales y ciberseguridad en Sudamérica
    {
      id: 'watchdog-derechosdigitales',
      name: 'Derechos Digitales (CL/LATAM)',
      tier: 'watchdog',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: false,
      url: 'https://www.derechosdigitales.org/feed/',
    },
    {
      id: 'watchdog-karisma',
      name: 'Fundación Karisma (CO)',
      tier: 'watchdog',
      defaultCountry: 'CO',
      requireSouthAmericaMatch: false,
      url: 'https://web.karisma.org.co/feed/',
    },
    {
      id: 'watchdog-hiperderecho',
      name: 'Hiperderecho (PE)',
      tier: 'watchdog',
      defaultCountry: 'PE',
      requireSouthAmericaMatch: false,
      url: 'https://hiperderecho.org/feed/',
    },
    {
      id: 'watchdog-tedic',
      name: 'TEDIC (PY)',
      tier: 'watchdog',
      defaultCountry: 'PY',
      requireSouthAmericaMatch: false,
      url: 'https://www.tedic.org/feed/',
    },
    {
      id: 'watchdog-adc',
      name: 'ADC — Derechos Civiles (AR)',
      tier: 'watchdog',
      defaultCountry: 'AR',
      requireSouthAmericaMatch: false,
      url: 'https://adc.org.ar/feed/',
    },
    {
      id: 'watchdog-vialibre',
      name: 'Fundación Vía Libre (AR)',
      tier: 'watchdog',
      defaultCountry: 'AR',
      requireSouthAmericaMatch: false,
      url: 'https://www.vialibre.org.ar/feed/',
    },
    {
      id: 'watchdog-internetlab',
      name: 'InternetLab (BR)',
      tier: 'watchdog',
      defaultCountry: 'BR',
      requireSouthAmericaMatch: false,
      url: 'https://internetlab.org.br/pt/feed/',
    },
    {
      id: 'watchdog-dataprivacybr',
      name: 'Data Privacy Brasil (BR)',
      tier: 'watchdog',
      defaultCountry: 'BR',
      requireSouthAmericaMatch: false,
      url: 'https://dataprivacybr.org/feed/',
    },
    {
      id: 'watchdog-internetbolivia',
      name: 'Fundación Internet Bolivia (BO)',
      tier: 'watchdog',
      defaultCountry: 'BO',
      requireSouthAmericaMatch: false,
      url: 'https://internetbolivia.org/feed/',
    },

    // Tier 2: Medios regionales / oficiales de ciberseguridad
    {
      id: 'segu-info',
      name: 'Segu-Info (AR/LATAM)',
      tier: 'regional',
      defaultCountry: 'AR',
      requireSouthAmericaMatch: true,
      url: 'https://blog.segu-info.com.ar/feeds/posts/default?alt=rss',
    },
    {
      id: 'canaltech-br',
      name: 'Canaltech Segurança (BR)',
      tier: 'regional',
      defaultCountry: 'BR',
      requireSouthAmericaMatch: true,
      url: 'https://canaltech.com.br/rss/seguranca/',
    },
    {
      id: 'seginfo-br',
      name: 'SegInfo (BR)',
      tier: 'regional',
      defaultCountry: 'BR',
      requireSouthAmericaMatch: true,
      url: 'https://seginfo.com.br/feed/',
    },
    {
      id: 'cert-br',
      name: 'CERT.br (Oficial BR)',
      tier: 'regulador',
      defaultCountry: 'BR',
      requireSouthAmericaMatch: false,
      url: 'https://www.cert.br/rss/certbr-rss.xml',
    },
    {
      id: 'diarioti',
      name: 'DiarioTI (CL/LATAM)',
      tier: 'regional',
      defaultCountry: 'CL',
      requireSouthAmericaMatch: true,
      url: 'https://diarioti.com/feed/',
    },
    {
      id: 'unaaldia',
      name: 'Una al Día / Hispasec',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://unaaldia.hispasec.com/feed',
    },

    // Tier 3: Medios globales de brechas (filtrados estrictamente por mención a Sudamérica)
    {
      id: 'databreaches',
      name: 'DataBreaches.net',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://databreaches.net/feed/',
    },
    {
      id: 'therecord',
      name: 'The Record',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://therecord.media/feed',
    },
    {
      id: 'bleepingcomputer',
      name: 'BleepingComputer',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://www.bleepingcomputer.com/feed/',
    },
    {
      id: 'thehackernews',
      name: 'The Hacker News',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://feeds.feedburner.com/TheHackersNews',
    },
    {
      id: 'securityweek',
      name: 'SecurityWeek',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://www.securityweek.com/feed/',
    },
    {
      id: 'infosecurity',
      name: 'Infosecurity Magazine',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://www.infosecurity-magazine.com/rss/news/',
    },
    {
      id: 'hackread',
      name: 'HackRead',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://hackread.com/feed/',
    },
    {
      id: 'welivesecurity',
      name: 'WeLiveSecurity (ESET)',
      tier: 'global',
      defaultCountry: 'REG',
      requireSouthAmericaMatch: true,
      url: 'https://www.welivesecurity.com/en/rss/feed/',
    },
  ];
}

function safeCodePoint(cp) {
  if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
    return '\uFFFD';
  }
  return String.fromCodePoint(cp);
}

function decodeEntities(str) {
  if (!str) return '';
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#x([0-9a-f]{1,8});/gi, (_, hex) => safeCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d{1,8});/g, (_, dec) => safeCodePoint(parseInt(dec, 10)))
    .replace(/&nbsp;/gi, ' ')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&ldquo;|&rdquo;/gi, '"')
    .replace(/&lsquo;|&rsquo;/gi, "'")
    .replace(/&mdash;|&ndash;/gi, '-')
    .replace(/&amp;/gi, '&');
}

function stripHtml(str) {
  return decodeEntities(str || '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/[<>]/g, ' ')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeAscii(str) {
  return (str || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

function tokenize(str) {
  const norm = normalizeAscii(str)
    .replace(/\bmi dinero\b/g, 'midinero')
    .replace(/[^a-z0-9\s]/g, ' ');
  return norm
    .split(/\s+/)
    .filter((t) => t.length >= 3 && !STOPWORDS.has(t) && !/^\d{4}$/.test(t));
}

function truncateCodePoints(str, maxChars) {
  const arr = Array.from(str || '');
  return arr.length > maxChars ? arr.slice(0, maxChars).join('') : arr.join('');
}

function extractTag(block, tagName) {
  const re = new RegExp(
    `<${tagName}(?:\\s+(?:[^>"'/]|"[^"]*"|'[^']*'|\\/(?!>))*)?>([\\s\\S]*?)<\\/${tagName}>`,
    'i',
  );
  const m = block.match(re);
  return m ? m[1].trim() : '';
}

function extractAtomLink(block) {
  const tags = [...block.matchAll(/<link\b([^>]*)>/gi)].map((m) => m[1] || '');
  let fallbackHref = '';
  for (const attrs of tags) {
    const hrefMatch = attrs.match(/\bhref=["']([^"']+)["']/i);
    if (!hrefMatch) continue;
    const href = decodeEntities(hrefMatch[1]).trim();
    const relMatch = attrs.match(/\brel=["']([^"']+)["']/i);
    const rel = relMatch ? relMatch[1].trim().toLowerCase() : 'alternate';
    if (rel === 'alternate') return href;
    if (!fallbackHref && rel !== 'self' && rel !== 'hub') fallbackHref = href;
  }
  return fallbackHref;
}

function parseFeedXml(xml, source) {
  const items = [];
  const isAtom = /<feed\b/i.test(xml) && !/<rss\b/i.test(xml);

  const blocks = isAtom
    ? [...xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/gi)].map((m) => m[1])
    : [...xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)].map((m) => m[1]);

  for (const block of blocks) {
    let rawTitle = stripHtml(extractTag(block, 'title'));
    let link = '';
    if (isAtom) {
      link = extractAtomLink(block);
    } else {
      link = stripHtml(extractTag(block, 'link'));
      if (!link) {
        const guid = stripHtml(extractTag(block, 'guid'));
        if (/^https?:\/\//i.test(guid)) link = guid;
      }
    }

    const rawDesc =
      extractTag(block, 'description') ||
      extractTag(block, 'summary') ||
      extractTag(block, 'content:encoded') ||
      extractTag(block, 'content');
    const summary = truncateCodePoints(stripHtml(rawDesc), 420);

    const dateStr =
      stripHtml(extractTag(block, 'pubDate')) ||
      stripHtml(extractTag(block, 'published')) ||
      stripHtml(extractTag(block, 'updated')) ||
      stripHtml(extractTag(block, 'dc:date'));
    const parsedDate = dateStr ? new Date(dateStr) : null;
    const timestamp = parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate.getTime() : null;

    let publisher = stripHtml(extractTag(block, 'source')) || source.name;
    // Google News agrega " - Nombre del medio" al final del título
    if (source.id.startsWith('gnews-')) {
      const dashIdx = rawTitle.lastIndexOf(' - ');
      if (dashIdx > 20) {
        const suffix = rawTitle.slice(dashIdx + 3).trim();
        if (!publisher || publisher === source.name) publisher = suffix;
        rawTitle = rawTitle.slice(0, dashIdx).trim();
      }
    }

    if (!rawTitle || !link || !isAllowedPublicHttpsUrl(link)) continue;

    items.push({
      title: rawTitle,
      url: link,
      isGoogleNewsRedirect: /^https:\/\/news\.google\.com\//i.test(link),
      publisher,
      summary,
      dateIso: timestamp ? new Date(timestamp).toISOString().slice(0, 10) : '',
      timestamp,
      sourceId: source.id,
      sourceName: source.name,
      sourceTier: source.tier,
      defaultCountry: source.defaultCountry,
      requireSouthAmericaMatch: source.requireSouthAmericaMatch,
    });
  }

  return items;
}

function detectCountries(titleNorm, fullNorm, item) {
  const titleHits = [];
  const fullHits = [];

  for (const code of COUNTRY_ORDER) {
    const patterns = COUNTRY_PATTERNS[code];
    if (patterns.some((re) => re.test(titleNorm))) {
      titleHits.push(code);
    } else if (patterns.some((re) => re.test(fullNorm))) {
      fullHits.push(code);
    }
  }

  const specificTitle = titleHits.filter((c) => c !== 'REG');
  const specificFull = fullHits.filter((c) => c !== 'REG');
  const allSpecific = [...new Set([...specificTitle, ...specificFull])];
  const anySouthAmericaHit = titleHits.length > 0 || fullHits.length > 0;

  let primaryCountry = item.defaultCountry;
  if (specificTitle.length === 1) {
    primaryCountry = specificTitle[0];
  } else if (specificTitle.length > 1) {
    primaryCountry = specificTitle.includes(item.defaultCountry) ? item.defaultCountry : 'REG';
  } else if (specificFull.length === 1) {
    primaryCountry = specificFull[0];
  } else if (specificFull.length > 1) {
    primaryCountry = specificFull.includes(item.defaultCountry) ? item.defaultCountry : 'REG';
  } else if (titleHits.includes('REG') || fullHits.includes('REG')) {
    primaryCountry = 'REG';
  }

  return {
    primaryCountry,
    mentionedCountries: allSpecific.length > 0 ? allSpecific : primaryCountry ? [primaryCountry] : ['REG'],
    anySouthAmericaHit,
    titleHasSouthAmerica: titleHits.length > 0,
  };
}

function scoreItem(item) {
  const titleNorm = normalizeAscii(item.title);
  const summaryNorm = normalizeAscii(item.summary);
  const fullNorm = `${titleNorm} ${summaryNorm}`;

  const geo = detectCountries(titleNorm, fullNorm, item);

  // Si es un feed global/regional genérico, exigir mención explícita a Sudamérica
  if (item.requireSouthAmericaMatch && !geo.anySouthAmericaHit) {
    return { keep: false, score: -10, geo, reasons: ['sin mención a Sudamérica'] };
  }

  // Si el título menciona únicamente un país extranjero y NO menciona Sudamérica, descartar
  if (FOREIGN_ONLY_RE.test(titleNorm) && !geo.titleHasSouthAmerica) {
    return { keep: false, score: -10, geo, reasons: ['incidente fuera de Sudamérica'] };
  }

  let score = 0;
  const reasons = [];

  for (const rule of STRONG_INCIDENT_RULES) {
    if (rule.re.test(titleNorm)) {
      score += rule.weight;
      reasons.push('título:incidente');
    } else if (rule.re.test(summaryNorm)) {
      score += Math.max(2, rule.weight - 2);
      reasons.push('resumen:incidente');
    }
  }

  for (const rule of MEDIUM_INCIDENT_RULES) {
    if (rule.re.test(titleNorm)) {
      score += rule.weight;
    } else if (rule.re.test(summaryNorm)) {
      score += Math.max(1, rule.weight - 1);
    }
  }

  for (const rule of NOISE_PENALTY_RULES) {
    if (rule.re.test(titleNorm)) {
      score += rule.weight;
      reasons.push('penalización:ruido');
    } else if (rule.re.test(summaryNorm)) {
      score += Math.ceil(rule.weight / 2);
    }
  }

  // Bonus si el país sudamericano aparece explícitamente en el título o fuente oficial/observatorio
  if (geo.titleHasSouthAmerica) score += 2;
  if (item.sourceTier === 'regulador' || item.sourceTier === 'watchdog') score += 1;

  // Sugerencia de sector y vector
  let suggestedSector = null;
  for (const [sector, re] of SECTOR_HINTS) {
    if (re.test(fullNorm)) {
      suggestedSector = sector;
      break;
    }
  }

  let suggestedVector = null;
  for (const [vector, re] of VECTOR_HINTS) {
    if (re.test(fullNorm)) {
      suggestedVector = vector;
      break;
    }
  }

  return {
    keep: score > 0,
    score,
    geo,
    suggestedSector,
    suggestedVector,
    reasons: [...new Set(reasons)],
  };
}

function escapeRegex(str) {
  return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function unescapeMarkdownText(str) {
  return decodeEntities(String(str || ''))
    .replace(/\u200B/g, '')
    .replace(/\\([\\`*_[\]()|!~#])/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

export function normHeadlineKey(str) {
  return normalizeAscii(unescapeMarkdownText(str))
    .replace(/\bmi dinero\b/g, 'midinero')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

export function normTitlePrefixKey(str) {
  const prefix85 = truncateCodePoints(unescapeMarkdownText(str), 85);
  return normalizeAscii(prefix85)
    .replace(/\bmi dinero\b/g, 'midinero')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

export function normUrlKey(rawUrl) {
  if (!rawUrl) return '';
  try {
    const cleaned = String(rawUrl).trim().replace(/^<|>$/g, '');
    const parsed = new URL(cleaned);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
    let pathname;
    try {
      pathname = decodeURIComponent(parsed.pathname);
    } catch {
      pathname = parsed.pathname;
    }
    pathname = pathname.replace(/\/+$/, '') || '/';
    if (host === 'news.google.com') {
      return `https://news.google.com${pathname}`;
    }
    const keptParams = [];
    for (const [k, v] of parsed.searchParams.entries()) {
      const kl = k.toLowerCase();
      if (
        kl.startsWith('utm_') ||
        kl === 'fbclid' ||
        kl === 'gclid' ||
        kl === 'oc' ||
        kl === 'ref' ||
        kl === 'outputtype'
      ) {
        continue;
      }
      keptParams.push([k, v]);
    }
    keptParams.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
    const qs = keptParams.length > 0 ? `?${new URLSearchParams(keptParams).toString()}` : '';
    return `https://${host}${pathname}${qs}`.toLowerCase();
  } catch {
    return '';
  }
}

function shortHash(prefix, value) {
  if (!value) return '';
  const digest = crypto.createHash('sha256').update(value).digest('hex').slice(0, 16);
  return `${prefix}:${digest}`;
}

export function fingerprintsForArticle(article) {
  const out = [];
  if (!article) return out;
  const uKey = normUrlKey(article.url);
  if (uKey) out.push(shortHash('u', uKey));
  const hKey = normHeadlineKey(article.title);
  if (hKey.length >= 12) out.push(shortHash('h', hKey));
  const tKey = normTitlePrefixKey(article.title);
  if (tKey.length >= 18) out.push(shortHash('t', tKey));
  return out;
}

export function fingerprintsForCluster(cluster) {
  const set = new Set();
  if (!cluster) return [];
  const hKey = normHeadlineKey(cluster.headline);
  if (hKey.length >= 12) set.add(shortHash('h', hKey));
  const tKey = normTitlePrefixKey(cluster.headline);
  if (tKey.length >= 18) set.add(shortHash('t', tKey));
  for (const art of cluster.articles || []) {
    for (const fp of fingerprintsForArticle(art)) {
      set.add(fp);
    }
  }
  return [...set];
}

export function isMonitorIssueTitle(title) {
  return typeof title === 'string' && title.trim().startsWith(ISSUE_TITLE_PREFIX);
}

export function loadExistingBreaches(dataDir = DATA_DIR) {
  if (!fs.existsSync(dataDir)) return [];
  const files = fs.readdirSync(dataDir).filter((f) => f.endsWith('.json')).sort();
  const records = [];
  for (const file of files) {
    try {
      const data = JSON.parse(fs.readFileSync(path.join(dataDir, file), 'utf-8'));
      const rawEntity = String(data.entity || '');
      const entityNorm = normalizeAscii(rawEntity)
        .replace(/\bmi dinero\b/g, 'midinero')
        .replace(/\s+/g, ' ')
        .trim();
      const primaryRaw = rawEntity
        .replace(/\s*\([^)]*\)/g, ' ')
        .split(/\s+[—–-]\s+/)[0]
        .trim();
      const primaryEntityNorm = normalizeAscii(primaryRaw)
        .replace(/\bmi dinero\b/g, 'midinero')
        .replace(/[^a-z0-9]+/g, ' ')
        .trim();
      const strippedCountryEntityNorm = primaryEntityNorm
        .replace(
          /\s+(?:del?|do|da|en|no|na)\s+(?:argentina|brasil|chile|colombia|peru|uruguay|paraguay|ecuador|bolivia|venezuela)$/,
          ''
        )
        .trim();

      const rawSlug = String(data.entitySlug || '');
      const slugNorm = normalizeAscii(rawSlug.replace(/-/g, ' '));
      const providerNorm = normalizeAscii(data.supplyChainProvider || '');

      const distinctTokens = [...new Set([...tokenize(entityNorm), ...tokenize(slugNorm)])].filter(
        (t) => t.length >= 4 && !GENERIC_ENTITY_TOKENS.has(t)
      );

      // Extraer siglas explícitas en mayúsculas del nombre de la entidad (ej: UTN, INTT, MPPR, GOL, WOM, CNRT)
      const slugFirst = normalizeAscii(rawSlug.split('-')[0] || '');
      const acronyms = [];
      for (const m of rawEntity.matchAll(/\b[A-ZÁÉÍÓÚÑ0-9]{3,10}\b/g)) {
        const acr = normalizeAscii(m[0]);
        if (
          acr.length >= 3 &&
          !STOPWORDS.has(acr) &&
          !GENERIC_ENTITY_TOKENS.has(acr) &&
          (!NON_ENTITY_ACRONYMS.has(acr) || acr === slugFirst)
        ) {
          acronyms.push(acr);
        }
      }

      const sourceUrls = new Set();
      const sourceTitleKeys = new Set();
      const sourceTitlePrefixes = new Set();
      const allSources = [
        ...(data.sources || []),
        ...((data.updates || []).flatMap((u) => u.sources || [])),
      ];
      for (const s of allSources) {
        const uKey = normUrlKey(s.url);
        if (uKey) sourceUrls.add(uKey);
        if (s.url) sourceUrls.add(String(s.url).replace(/\/+$/, '').toLowerCase());
        const hKey = normHeadlineKey(s.title);
        if (hKey.length >= 15) sourceTitleKeys.add(hKey);
        const tKey = normTitlePrefixKey(s.title);
        if (tKey.length >= 20) sourceTitlePrefixes.add(tKey);
      }

      records.push({
        id: data.id,
        entity: data.entity,
        country: data.country,
        affectedCountries: data.affectedCountries || [],
        disclosureDate: data.disclosureDate,
        entityNorm,
        primaryEntityNorm,
        strippedCountryEntityNorm,
        slugNorm,
        providerNorm,
        distinctTokens,
        acronyms: [...new Set(acronyms)],
        sourceUrls,
        sourceTitleKeys,
        sourceTitlePrefixes,
      });
    } catch {
      // Ignorar JSON malformados; verify-data.mjs se ocupa de validarlos
    }
  }
  return records;
}

export function matchExistingBreach(item, existingBreaches) {
  const cleanUrl = (item.url || '').replace(/\/+$/, '').toLowerCase();
  const urlKey = normUrlKey(item.url);
  const titleKey = normHeadlineKey(item.title);
  const titlePrefix = normTitlePrefixKey(item.title);
  const titleNorm = normalizeAscii(item.title).replace(/\bmi dinero\b/g, 'midinero');
  const fullNorm = `${titleNorm} ${normalizeAscii(item.summary).replace(/\bmi dinero\b/g, 'midinero')}`;
  const titleWordsNorm = titleNorm.replace(/[^a-z0-9]+/g, ' ').trim();
  const titleTokens = new Set(tokenize(item.title));

  // 1. Primero verificar si la URL o el título exacto ya están citados en alguna ficha publicada
  for (const b of existingBreaches) {
    if (
      (urlKey && b.sourceUrls.has(urlKey)) ||
      (cleanUrl && b.sourceUrls.has(cleanUrl)) ||
      (titleKey.length >= 15 && b.sourceTitleKeys.has(titleKey)) ||
      (titlePrefix.length >= 24 && b.sourceTitlePrefixes.has(titlePrefix))
    ) {
      return {
        id: b.id,
        entity: b.entity,
        disclosureDate: b.disclosureDate,
        matchReason: 'fuente ya citada en ficha',
        alreadyCited: true,
      };
    }
  }

  // 2. Cruzar por entidad / siglas / tokens dentro del mismo ámbito geográfico
  for (const b of existingBreaches) {
    const countryMatches =
      b.country === item.country ||
      b.country === 'REG' ||
      item.country === 'REG' ||
      b.affectedCountries.includes(item.country);
    if (!countryMatches) continue;

    if (b.entityNorm.length >= 4 && titleNorm.includes(b.entityNorm)) {
      return { id: b.id, entity: b.entity, disclosureDate: b.disclosureDate, matchReason: 'entidad en título' };
    }

    for (const phrase of [b.primaryEntityNorm, b.strippedCountryEntityNorm]) {
      if (
        phrase &&
        phrase.length >= 4 &&
        !GENERIC_ENTITY_TOKENS.has(phrase) &&
        !STOPWORDS.has(phrase) &&
        new RegExp(`(?:^|\\s)${escapeRegex(phrase)}(?:\\s|$)`).test(titleWordsNorm)
      ) {
        return { id: b.id, entity: b.entity, disclosureDate: b.disclosureDate, matchReason: `entidad (${phrase})` };
      }
    }

    if (b.acronyms && b.acronyms.length > 0) {
      const hitAcr = b.acronyms.find((acr) => titleTokens.has(acr));
      if (hitAcr) {
        return { id: b.id, entity: b.entity, disclosureDate: b.disclosureDate, matchReason: `sigla (${hitAcr.toUpperCase()})` };
      }
    }

    // Coincidencia por tokens distintivos de la entidad en el título
    if (b.distinctTokens.length > 0) {
      const hits = b.distinctTokens.filter((t) => titleTokens.has(t));
      const ratio = hits.length / b.distinctTokens.length;
      if (hits.length >= 2 || (b.distinctTokens.length === 1 && hits.length === 1 && hits[0].length >= 4)) {
        return { id: b.id, entity: b.entity, disclosureDate: b.disclosureDate, matchReason: `coincidencia (${hits.join(', ')})` };
      }
      if (ratio >= 0.5 && hits.length >= 1 && fullNorm.includes(b.entityNorm)) {
        return { id: b.id, entity: b.entity, disclosureDate: b.disclosureDate, matchReason: 'entidad en resumen' };
      }
    }
  }
  return null;
}

function isMostlyUppercase(str) {
  const letters = (str || '').replace(/[^A-Za-zÁÉÍÓÚÑáéíóúñ]/g, '');
  if (letters.length < 8) return false;
  const upper = letters.replace(/[^A-ZÁÉÍÓÚÑ]/g, '');
  return upper.length / letters.length > 0.6;
}

function extractAnchorTokens(rawTitle) {
  const anchors = new Set();
  const titleStr = String(rawTitle || '');
  if (/\bmi\s*dinero\b/i.test(titleStr)) {
    anchors.add('midinero');
  }

  // Siglas reales en mayúsculas cuando el titular no está entero en mayúsculas (ej: INTT, UTN, BCU, ATT, DIAN, MPPR)
  if (!isMostlyUppercase(titleStr)) {
    for (const m of titleStr.matchAll(/\b[A-ZÁÉÍÓÚÑ]{3,10}\b/g)) {
      const t = normalizeAscii(m[0]);
      if (
        !STOPWORDS.has(t) &&
        !GENERIC_ENTITY_TOKENS.has(t) &&
        !NON_ENTITY_ACRONYMS.has(t)
      ) {
        anchors.add(t);
      }
    }
  }

  // Marcas propias en CamelCase (ej: ClickBus, MiDinero, SafePay, DataShield, ClaveÚnica)
  for (const m of titleStr.matchAll(/\b[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+[A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚÑáéíóúñ0-9]*\b/g)) {
    const t = normalizeAscii(m[0]);
    if (t.length >= 4 && !STOPWORDS.has(t) && !GENERIC_ENTITY_TOKENS.has(t)) {
      anchors.add(t);
    }
  }

  return anchors;
}

export function clusterItems(items) {
  // 1. Deduplicar artículos exactos (mismo título normalizado) entre distintos feeds
  const dedupedByKey = new Map();
  for (const item of items) {
    const key = normalizeAscii(item.title).replace(/[^a-z0-9]+/g, ' ').trim();
    const existing = dedupedByKey.get(key);
    if (!existing) {
      dedupedByKey.set(key, { ...item, mentionedCountries: [...(item.mentionedCountries || [item.country])] });
    } else {
      const mergedCountries = [...new Set([...existing.mentionedCountries, ...(item.mentionedCountries || [])])];
      existing.mentionedCountries = mergedCountries;
      if (existing.country !== item.country && !existing.titleHasSouthAmerica) {
        existing.country = 'REG';
      }
      if (item.score > existing.score) {
        existing.score = item.score;
      }
      if (!existing.existingMatch && item.existingMatch) {
        existing.existingMatch = item.existingMatch;
      }
    }
  }

  // 2. Ordenar primero por puntaje desc, luego por fecha desc
  const sorted = [...dedupedByKey.values()].sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return (b.timestamp || 0) - (a.timestamp || 0);
  });

  const clusters = [];

  for (const item of sorted) {
    const tokens = new Set(tokenize(item.title));
    const anchors = extractAnchorTokens(item.title);
    let matchedCluster = null;

    for (const cluster of clusters) {
      // Nunca mezclar incidentes que ya coinciden con dos fichas distintas
      if (
        item.existingMatch &&
        cluster.existingMatch &&
        item.existingMatch.id !== cluster.existingMatch.id
      ) {
        continue;
      }

      // Agrupar si son del mismo país (o alguno es REG) y dentro de 6 días
      const sameGeo =
        cluster.country === item.country || cluster.country === 'REG' || item.country === 'REG';
      if (!sameGeo) continue;

      if (cluster.latestTimestamp && item.timestamp) {
        const diffDays = Math.abs(cluster.latestTimestamp - item.timestamp) / (1000 * 60 * 60 * 24);
        if (diffDays > 6) continue;
      }

      // Si ambos coinciden exactamente con la misma ficha existente, agruparlos juntos
      if (item.existingMatch && cluster.existingMatch && item.existingMatch.id === cluster.existingMatch.id) {
        matchedCluster = cluster;
        break;
      }

      let overlap = 0;
      for (const t of tokens) {
        if (cluster.tokens.has(t)) overlap++;
      }
      let anchorOverlap = 0;
      for (const a of anchors) {
        if (cluster.anchors.has(a)) anchorOverlap++;
      }

      const unionSize = tokens.size + cluster.tokens.size - overlap;
      const jaccard = unionSize > 0 ? overlap / unionSize : 0;
      const minSize = Math.min(tokens.size, cluster.tokens.size);

      if (
        jaccard >= 0.3 ||
        overlap >= 3 ||
        (overlap >= 2 && minSize <= 5) ||
        anchorOverlap >= 1
      ) {
        matchedCluster = cluster;
        break;
      }
    }

    if (matchedCluster) {
      const normTitle = normalizeAscii(item.title);
      const isDup = matchedCluster.articles.some(
        (a) => a.url === item.url || normalizeAscii(a.title) === normTitle
      );
      if (!isDup) {
        matchedCluster.articles.push(item);
        for (const t of tokens) matchedCluster.tokens.add(t);
        for (const a of anchors) matchedCluster.anchors.add(a);
        if ((item.timestamp || 0) > (matchedCluster.latestTimestamp || 0)) {
          matchedCluster.latestTimestamp = item.timestamp;
          matchedCluster.latestDate = item.dateIso;
        }
        if (item.score > matchedCluster.score) {
          matchedCluster.score = item.score;
          matchedCluster.headline = item.title;
          if (item.existingMatch) {
            matchedCluster.existingMatch = item.existingMatch;
          }
        }
        if (!matchedCluster.suggestedSector && item.suggestedSector) {
          matchedCluster.suggestedSector = item.suggestedSector;
        }
        if (!matchedCluster.suggestedVector && item.suggestedVector) {
          matchedCluster.suggestedVector = item.suggestedVector;
        }
        if (matchedCluster.country === 'REG' && item.country !== 'REG') {
          matchedCluster.country = item.country;
        }
      }
    } else {
      clusters.push({
        headline: item.title,
        country: item.country,
        mentionedCountries: item.mentionedCountries,
        score: item.score,
        latestTimestamp: item.timestamp || 0,
        latestDate: item.dateIso,
        suggestedSector: item.suggestedSector,
        suggestedVector: item.suggestedVector,
        existingMatch: item.existingMatch,
        tokens,
        anchors,
        articles: [item],
      });
    }
  }

  // Impulsar clusters corroborados por múltiples medios independientes y consolidar coincidencias mayoritarias/citadas
  for (const c of clusters) {
    if (!c.existingMatch) {
      const citedArticle = c.articles.find((a) => a.existingMatch?.alreadyCited);
      if (citedArticle) {
        c.existingMatch = citedArticle.existingMatch;
      } else if (c.articles.length >= 2) {
        const counts = new Map();
        for (const a of c.articles) {
          if (!a.existingMatch) continue;
          const n = (counts.get(a.existingMatch.id) || 0) + 1;
          counts.set(a.existingMatch.id, n);
          if (n >= Math.ceil(c.articles.length / 2)) {
            c.existingMatch = a.existingMatch;
            break;
          }
        }
      }
    }
    const distinctPublishers = new Set(c.articles.map((a) => normalizeAscii(a.publisher))).size;
    c.publisherCount = distinctPublishers;
    c.priorityScore = c.score + Math.min(distinctPublishers - 1, 4) * 2;
  }

  clusters.sort((a, b) => {
    if (b.priorityScore !== a.priorityScore) return b.priorityScore - a.priorityScore;
    return (b.latestTimestamp || 0) - (a.latestTimestamp || 0);
  });

  return clusters;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function readResponseTextBounded(res, maxBytes) {
  const cl = res.headers.get('content-length');
  if (cl !== null) {
    const declared = Number(cl);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel();
      throw new Error(`Feed excede límite de tamaño (${declared} bytes)`);
    }
  }
  if (!res.body) return '';

  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error(`Feed excede límite de ${maxBytes} bytes`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString('utf8');
}

function isPrivateOrReservedIp(addr) {
  const clean = addr.toLowerCase().replace(/^\[|\]$/g, '');
  const v4Mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(clean);
  if (v4Mapped) return isPrivateOrReservedIp(v4Mapped[1]);
  if (clean.startsWith('::ffff:')) return true;

  const kind = net.isIP(clean);
  if (kind === 4) {
    const [a, b, c] = clean.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 169 && b === 254) return true; // Link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (kind === 6) {
    if (clean === '::' || clean === '::1') return true;
    if (/^f[cd][0-9a-f]{2}:/.test(clean)) return true; // Unique local fc00::/7
    if (/^fe[89ab][0-9a-f]:/.test(clean)) return true; // Link-local fe80::/10
    if (clean.startsWith('ff')) return true; // Multicast
    return false;
  }
  return true;
}

async function assertPublicDnsResolution(urlStr) {
  const host = new URL(urlStr).hostname.replace(/^\[|\]$/g, '');
  const records = await dns.lookup(host, { all: true });
  if (!records || records.length === 0) {
    throw new Error('Host sin registros DNS');
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error('Host resuelve a red privada o reservada');
    }
  }
}

async function fetchFeedWithSafeRedirects(initialUrl, signal) {
  let currentUrl = initialUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!isAllowedPublicHttpsUrl(currentUrl)) {
      throw new Error('Redirección hacia destino no permitido');
    }
    if (hop > 0) {
      await assertPublicDnsResolution(currentUrl);
    }
    const res = await fetch(currentUrl, {
      signal,
      redirect: 'manual',
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/rss+xml, application/xml, text/xml, application/atom+xml, */*',
      },
    });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get('location');
      await res.body?.cancel();
      if (!loc || hop === MAX_REDIRECTS) {
        throw new Error('Demasiadas redirecciones');
      }
      currentUrl = new URL(loc, currentUrl).href;
      continue;
    }
    return res;
  }
  throw new Error('Demasiadas redirecciones');
}

async function fetchOneSource(source) {
  const started = Date.now();
  const maxAttempts = source.id.startsWith('gnews-') ? 2 : 1;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
    try {
      const res = await fetchFeedWithSafeRedirects(source.url, ctrl.signal);

      if ((res.status === 429 || res.status === 503) && attempt < maxAttempts) {
        await res.body?.cancel();
        clearTimeout(timer);
        await sleep(1800 * attempt);
        continue;
      }

      if (!res.ok) {
        await res.body?.cancel();
        return {
          source,
          ok: false,
          status: res.status,
          ms: Date.now() - started,
          items: [],
          error: `HTTP ${res.status}`,
        };
      }

      const xml = await readResponseTextBounded(res, MAX_FEED_BYTES);
      const parsed = parseFeedXml(xml, source);
      return {
        source,
        ok: true,
        status: res.status,
        ms: Date.now() - started,
        items: parsed,
        error: null,
      };
    } catch (err) {
      if (attempt < maxAttempts) {
        clearTimeout(timer);
        await sleep(1200 * attempt);
        continue;
      }
      return {
        source,
        ok: false,
        status: 0,
        ms: Date.now() - started,
        items: [],
        error: err.name === 'AbortError' ? 'Timeout' : err.message,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

async function fetchWithConcurrency(sources, limit) {
  const results = new Array(sources.length);

  // Google News se consulta de forma espaciada para evitar HTTP 429; el resto en paralelo
  const gnewsIndices = [];
  const otherIndices = [];
  sources.forEach((s, i) => {
    if (s.id.startsWith('gnews-')) gnewsIndices.push(i);
    else otherIndices.push(i);
  });

  const runGnews = async () => {
    for (let k = 0; k < gnewsIndices.length; k++) {
      const idx = gnewsIndices[k];
      results[idx] = await fetchOneSource(sources[idx]);
      if (k < gnewsIndices.length - 1) await sleep(GNEWS_DELAY_MS);
    }
  };

  let cursor = 0;
  const runOtherWorker = async () => {
    while (cursor < otherIndices.length) {
      const idx = otherIndices[cursor++];
      results[idx] = await fetchOneSource(sources[idx]);
    }
  };

  await Promise.all([
    runGnews(),
    ...Array.from({ length: Math.min(limit, otherIndices.length) }, () => runOtherWorker()),
  ]);
  return results;
}

function escapeMd(text) {
  return String(text || '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\r?\n/g, ' ')
    .replace(/:\/\//g, ':\u200B//')
    .replace(/\bwww\./gi, 'www\u200B.')
    .replace(/\\/g, '\\\\')
    .replace(/([`*_[\]()|!~])/g, '\\$1')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/@([A-Za-z0-9_])/g, '@\u200B$1')
    .replace(/#(\d)/g, '\\#$1')
    .trim();
}

function safeMarkdownUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!isAllowedPublicHttpsUrl(parsed.href)) return 'https://invalid.example/';
    return parsed.href
      .replace(/\(/g, '%28')
      .replace(/\)/g, '%29')
      .replace(/\[/g, '%5B')
      .replace(/\]/g, '%5D')
      .replace(/</g, '%3C')
      .replace(/>/g, '%3E')
      .replace(/[\s"'`]/g, (ch) => encodeURIComponent(ch));
  } catch {
    return 'https://invalid.example/';
  }
}

const VALID_STATE_HASH_RE = /^[hut]:[0-9a-f]{16}$/;
const CHECKLIST_HEADLINE_RE =
  /^- \[([ xX])\] \*\*\[([A-Z]{2,4})\]\s+(.+)\*\*(?:\s+→\s+ficha existente:.*)?$/;
const MARKDOWN_LINK_RE = /\[((?:\\.|[^\]])+)\]\((https:\/\/[^\s)]+)\)/g;

export function parseMonitorIssueBody(body) {
  const stateClusters = new Map();
  const stateReviewed = new Set();
  const checklistItems = [];

  if (typeof body !== 'string' || !body) {
    return { stateClusters, stateReviewed, checklistItems };
  }

  const marker = /<!--\s*monitor-state:\s*(\{[\s\S]*?\})\s*-->/.exec(body);
  if (marker) {
    try {
      const parsed = JSON.parse(marker[1]);
      if (parsed.clusters && typeof parsed.clusters === 'object' && !Array.isArray(parsed.clusters)) {
        for (const [k, arr] of Object.entries(parsed.clusters)) {
          if (!VALID_STATE_HASH_RE.test(k) || !Array.isArray(arr)) continue;
          const set = new Set();
          for (const fp of arr) {
            if (typeof fp === 'string' && VALID_STATE_HASH_RE.test(fp)) set.add(fp);
          }
          if (set.size > 0) stateClusters.set(k, set);
        }
      }
      if (Array.isArray(parsed.reviewed)) {
        for (const fp of parsed.reviewed) {
          if (typeof fp === 'string' && VALID_STATE_HASH_RE.test(fp)) stateReviewed.add(fp);
        }
      }
    } catch {
      // Ignorar bloque de estado malformado y continuar con parseo de Markdown
    }
  }

  const lines = body.split(/\r?\n/);
  let current = null;

  for (const line of lines) {
    const topMatch = CHECKLIST_HEADLINE_RE.exec(line);
    if (topMatch) {
      if (current) checklistItems.push(current);
      const checked = topMatch[1].toLowerCase() === 'x';
      const country = topMatch[2];
      const rawHeadline = topMatch[3];
      const headlineKey = normHeadlineKey(rawHeadline);
      const titlePrefix = normTitlePrefixKey(rawHeadline);
      const headlineHash = headlineKey.length >= 12 ? shortHash('h', headlineKey) : '';
      const hashes = new Set();
      if (headlineHash) hashes.add(headlineHash);
      if (titlePrefix.length >= 18) hashes.add(shortHash('t', titlePrefix));
      if (headlineHash && stateClusters.has(headlineHash)) {
        for (const extraFp of stateClusters.get(headlineHash)) hashes.add(extraFp);
      }
      current = {
        checked,
        country,
        headline: unescapeMarkdownText(rawHeadline),
        headlineKey,
        headlineHash,
        titlePrefix,
        hashes,
      };
      continue;
    }

    if (current && /^\s{2,}-\s+/.test(line)) {
      for (const linkMatch of line.matchAll(MARKDOWN_LINK_RE)) {
        const label = linkMatch[1] || '';
        const url = linkMatch[2] || '';
        const uKey = normUrlKey(url);
        if (uKey) current.hashes.add(shortHash('u', uKey));

        const sepIdx = label.indexOf(' — ');
        if (sepIdx !== -1) {
          const titlePart = label.slice(sepIdx + 3);
          const tPrefix = normTitlePrefixKey(titlePart);
          if (tPrefix.length >= 18) current.hashes.add(shortHash('t', tPrefix));
          if (Array.from(unescapeMarkdownText(titlePart)).length < 95) {
            const hKey = normHeadlineKey(titlePart);
            if (hKey.length >= 12) current.hashes.add(shortHash('h', hKey));
          }
        }
      }
      continue;
    }

    if (current && line.trim() !== '') {
      checklistItems.push(current);
      current = null;
    }
  }
  if (current) checklistItems.push(current);

  return { stateClusters, stateReviewed, checklistItems };
}

export function collectReviewedHistory(issues = []) {
  const reviewedFingerprints = new Set();
  const openReviewedFingerprints = new Set();
  let openIssue = null;
  let openIssueParsed = null;

  for (const issue of issues) {
    if (!issue || issue.pull_request) continue;
    if (!isMonitorIssueTitle(issue.title)) continue;

    const parsed = parseMonitorIssueBody(issue.body || '');
    const state = String(issue.state || '').toLowerCase();

    if (state === 'open' && !openIssue) {
      openIssue = issue;
      openIssueParsed = parsed;
    }

    // ÚNICAMENTE los ítems marcados explícitamente con [x] por la persona revisora (en tickets
    // abiertos o cerrados) cuentan como revisados; los ítems sin marcar [ ] jamás se marcan solos.
    for (const fp of parsed.stateReviewed) {
      reviewedFingerprints.add(fp);
      if (state === 'open') openReviewedFingerprints.add(fp);
    }
    for (const item of parsed.checklistItems) {
      if (!item.checked) continue;
      for (const fp of item.hashes) {
        reviewedFingerprints.add(fp);
        if (state === 'open') openReviewedFingerprints.add(fp);
      }
    }
  }

  return {
    reviewedFingerprints,
    openReviewedFingerprints,
    openIssue,
    openIssueParsed,
  };
}

export function isOpenIssueBatchCompleted(openIssueParsed, reviewedFingerprints, existingBreaches = []) {
  if (!openIssueParsed || openIssueParsed.checklistItems.length === 0) {
    return false;
  }
  for (const item of openIssueParsed.checklistItems) {
    if (item.checked) continue;
    if ([...item.hashes].some((fp) => reviewedFingerprints.has(fp))) continue;
    const citedInDataset = existingBreaches.some(
      (b) =>
        (item.headlineKey.length >= 15 && b.sourceTitleKeys?.has(item.headlineKey)) ||
        (item.titlePrefix.length >= 24 && b.sourceTitlePrefixes?.has(item.titlePrefix))
    );
    if (citedInDataset) continue;
    return false;
  }
  return true;
}

export function filterClustersByHistory(clusters, reviewedFingerprints = new Set()) {
  const newClusters = [];
  const updateClusters = [];
  let skippedReviewedNew = 0;
  let skippedReviewedUpdates = 0;
  let skippedAlreadyCitedUpdates = 0;

  for (const c of clusters) {
    if (!c.existingMatch) {
      const clusterFps = fingerprintsForCluster(c);
      if (clusterFps.some((fp) => reviewedFingerprints.has(fp))) {
        skippedReviewedNew++;
        continue;
      }
      newClusters.push(c);
      continue;
    }

    // Ficha existente: descartar artículos ya citados en data/brechas/*.json o ya revisados
    let hadReviewedInCluster = false;
    let maxReviewedDate = '';
    const headlineReviewed =
      reviewedFingerprints.has(shortHash('h', normHeadlineKey(c.headline))) ||
      reviewedFingerprints.has(shortHash('t', normTitlePrefixKey(c.headline)));
    if (headlineReviewed) {
      hadReviewedInCluster = true;
    }

    const freshArticles = [];
    for (const art of c.articles) {
      if (art.existingMatch?.alreadyCited) {
        skippedAlreadyCitedUpdates++;
        continue;
      }
      const artReviewed = fingerprintsForArticle(art).some((fp) => reviewedFingerprints.has(fp));
      if (artReviewed) {
        hadReviewedInCluster = true;
        if (art.dateIso && art.dateIso > maxReviewedDate) maxReviewedDate = art.dateIso;
        continue;
      }
      freshArticles.push(art);
    }

    if (freshArticles.length === 0) {
      if (hadReviewedInCluster) skippedReviewedUpdates++;
      continue;
    }

    // Si este grupo de actualización ya había sido revisado antes, solo re-notificar si hay notas
    // con fecha estrictamente posterior a la ficha y a las notas revisadas (evita que "+ N notas adicionales" resurjan)
    if (hadReviewedInCluster) {
      const minFreshDate =
        maxReviewedDate && maxReviewedDate > (c.existingMatch.disclosureDate || '')
          ? maxReviewedDate
          : c.existingMatch.disclosureDate || '';
      const strictlyNewer = minFreshDate
        ? freshArticles.filter((a) => a.dateIso && a.dateIso > minFreshDate)
        : [];
      if (strictlyNewer.length === 0) {
        skippedReviewedUpdates++;
        continue;
      }
      const top = strictlyNewer[0];
      updateClusters.push({
        ...c,
        headline: top.title,
        latestDate: top.dateIso || c.latestDate,
        latestTimestamp: top.timestamp || c.latestTimestamp,
        articles: strictlyNewer,
        publisherCount: new Set(strictlyNewer.map((a) => normalizeAscii(a.publisher))).size,
      });
      continue;
    }

    const top = freshArticles[0];
    updateClusters.push({
      ...c,
      headline: top.title,
      latestDate: top.dateIso || c.latestDate,
      latestTimestamp: top.timestamp || c.latestTimestamp,
      articles: freshArticles,
      publisherCount: new Set(freshArticles.map((a) => normalizeAscii(a.publisher))).size,
    });
  }

  return {
    newClusters,
    updateClusters,
    skippedReviewedNew,
    skippedReviewedUpdates,
    skippedAlreadyCitedUpdates,
  };
}

export function renderMarkdown({
  generatedAt,
  days,
  countryFilter,
  newClusters,
  updateClusters,
  sourceStats,
  totalRaw,
  totalKept,
  existingCount,
  maxNew,
  maxUpdates,
  skippedReviewedCount = 0,
  carriedReviewedFingerprints = [],
}) {
  const dateStr = generatedAt.slice(0, 10);
  const timeStr = generatedAt.slice(11, 16) + ' UTC';
  const okSources = sourceStats.filter((s) => s.ok).length;

  const lines = [];
  lines.push(`# Radar de brechas — Sudamérica`);
  lines.push('');
  const statsParts = [
    `**Última ejecución:** ${dateStr} ${timeStr}`,
    `**Ventana:** últimos ${days} días`,
    `**Fuentes activas:** ${okSources}/${sourceStats.length}`,
    `**Fichas actuales en el sitio:** ${existingCount}`,
  ];
  if (skippedReviewedCount > 0) {
    statsParts.push(`**Omitidos por ya revisados:** ${skippedReviewedCount}`);
  }
  lines.push(`> ${statsParts.join(' · ')}`);
  if (countryFilter) {
    lines.push(`> **Filtro de países:** ${[...countryFilter].join(', ')}`);
  }
  lines.push('');
  lines.push(
    `Este tablero agrupa avisos públicos, comunicados y cobertura periodística sobre posibles brechas de seguridad, filtraciones de datos y ransomware en Sudamérica para revisión editorial de **Radar Brechas**.`
  );
  lines.push(
    `> **Recordatorio editorial:** marcá con \`[x]\` cada noticia revisada (solo los ítems marcados con \`[x]\` o ya publicados en \`data/brechas/\` se omiten en futuras ejecuciones; los que dejes sin marcar \`[ ]\` seguirán pendientes aunque cierres el ticket). Antes de publicar en \`data/brechas/<id>.json\`, usá siempre la **URL directa del artículo o comunicado** (no el enlace intermedio de Google News).`
  );
  lines.push('');

  // Resumen por país
  const byCountry = new Map();
  for (const c of newClusters) {
    byCountry.set(c.country, (byCountry.get(c.country) || 0) + 1);
  }
  if (byCountry.size > 0) {
    const badges = COUNTRY_ORDER.filter((code) => byCountry.has(code))
      .map((code) => `**${code}** (${byCountry.get(code)})`)
      .join(' · ');
    lines.push(`**Distribución de nuevos candidatos (${newClusters.length}):** ${badges}`);
    lines.push('');
  }

  // Construir bloque final (estado de fuentes) primero para reservar su espacio dentro del límite de GitHub Issues
  const footerLines = [
    '<details>',
    `<summary>Estado de las fuentes consultadas (${okSources}/${sourceStats.length} OK · ${totalRaw} notas leídas · ${totalKept} relevantes)</summary>`,
    '',
    '| Fuente | Estado | Notas | Relevantes | Tiempo |',
    '| --- | --- | ---: | ---: | ---: |',
    ...sourceStats.map((s) => {
      const statusLabel = s.ok ? 'OK' : `Error (${escapeMd(truncateCodePoints(s.error, 140))})`;
      return `| ${escapeMd(s.name)} | ${statusLabel} | ${s.rawCount} | ${s.keptCount} | ${s.ms} ms |`;
    }),
    '',
    '</details>',
    '',
  ];
  const footerText = footerLines.join('\n');
  const MAX_ISSUE_CHARS = 60000;
  const STATE_COMMENT_RESERVE = 13500;
  const renderedClusters = [];

  // Sección 1: Nuevos candidatos
  lines.push(`## Nuevos posibles incidentes (${newClusters.length})`);
  lines.push('');

  if (newClusters.length === 0) {
    lines.push('_No se detectaron nuevos incidentes pendientes de revisión en esta ventana de tiempo._');
    lines.push('');
  } else {
    const shownNew = newClusters.slice(0, maxNew);
    let renderedCount = 0;
    for (const c of shownNew) {
      const block = [];
      const tags = [`\`${c.country}\``];
      if (c.suggestedVector) tags.push(`vector: \`${c.suggestedVector}\``);
      if (c.suggestedSector) tags.push(`sector: \`${c.suggestedSector}\``);
      if (c.publisherCount > 1) tags.push(`**${c.publisherCount} medios**`);

      block.push(`- [ ] **[${c.country}] ${escapeMd(c.headline)}**`);
      block.push(`  - Fecha: ${c.latestDate || 's/f'} · Señal: ${c.priorityScore} · ${tags.join(' · ')}`);
      const topArticles = c.articles.slice(0, 3);
      for (const a of topArticles) {
        const note = a.isGoogleNewsRedirect ? ' _(abrir para URL directa)_' : '';
        block.push(
          `  - Fuente: [${escapeMd(a.publisher)} — ${escapeMd(truncateCodePoints(a.title, 100))}](${safeMarkdownUrl(a.url)})${note}`,
        );
      }
      if (c.articles.length > 3) {
        block.push(`  - _+ ${c.articles.length - 3} nota(s) adicional(es) sobre el mismo evento_`);
      }

      const candidateText = block.join('\n');
      if (
        lines.join('\n').length +
          candidateText.length +
          footerText.length +
          STATE_COMMENT_RESERVE +
          6000 >
        MAX_ISSUE_CHARS
      ) {
        break;
      }
      lines.push(candidateText);
      renderedClusters.push(c);
      renderedCount++;
    }
    if (newClusters.length > renderedCount) {
      lines.push('');
      lines.push(`_Se muestran los primeros ${renderedCount} de ${newClusters.length} candidatos. Consultá \`monitor/latest.json\` para ver el listado completo._`);
    }
    lines.push('');
  }

  // Sección 2: Posibles actualizaciones de fichas ya publicadas
  lines.push(`## Posibles actualizaciones de fichas existentes (${updateClusters.length})`);
  lines.push('');

  if (updateClusters.length === 0) {
    lines.push('_Sin novedades pendientes asociadas a fichas ya registradas._');
    lines.push('');
  } else {
    const shownUpdates = updateClusters.slice(0, maxUpdates);
    for (const c of shownUpdates) {
      const m = c.existingMatch;
      const block = [
        `- [ ] **[${c.country}] ${escapeMd(c.headline)}** → ficha existente: \`data/brechas/${m.id}.json\` (${escapeMd(m.entity)}, ${m.disclosureDate})`,
        ...c.articles.slice(0, 2).map((a) => `  - ${a.dateIso || 's/f'} · [${escapeMd(a.publisher)}](${safeMarkdownUrl(a.url)})`),
      ];
      if (c.articles.length > 2) {
        block.push(`  - _+ ${c.articles.length - 2} nota(s) adicional(es)_`);
      }
      const candidateText = block.join('\n');
      if (
        lines.join('\n').length +
          candidateText.length +
          footerText.length +
          STATE_COMMENT_RESERVE +
          300 >
        MAX_ISSUE_CHARS
      ) {
        break;
      }
      lines.push(candidateText);
      renderedClusters.push(c);
    }
    lines.push('');
  }

  lines.push(footerText);

  // Persistir mapa por titular -> artículos agrupados (solo se activa si ese ítem es marcado [x])
  // más las huellas de ítems ya marcados [x] previamente en un ticket abierto
  const clusterMap = {};
  let totalClusterHashes = 0;
  for (const c of renderedClusters) {
    const hKey = normHeadlineKey(c.headline);
    if (hKey.length < 12) continue;
    const hHash = shortHash('h', hKey);
    const fps = fingerprintsForCluster(c).filter((fp) => fp !== hHash);
    if (fps.length === 0) continue;
    const remainingBudget = MAX_STATE_ITEMS_HASHES - totalClusterHashes;
    if (remainingBudget <= 0) break;
    const sliced = fps.slice(0, remainingBudget);
    clusterMap[hHash] = sliced;
    totalClusterHashes += sliced.length;
  }
  const reviewedList = [...carriedReviewedFingerprints]
    .filter((fp) => typeof fp === 'string' && VALID_STATE_HASH_RE.test(fp))
    .slice(-MAX_STATE_REVIEWED_HASHES);

  const stateJson = JSON.stringify({
    clusters: clusterMap,
    reviewed: reviewedList,
  });
  lines.push(`<!-- monitor-state: ${stateJson} -->`);

  return lines.join('\n');
}

function getGitHubMonitorConfig() {
  const token = process.env.GITHUB_TOKEN || process.env.PUBLIC_GITHUB_TOKEN || '';
  const repo = process.env.GITHUB_REPO || 'victorgilalejandria/brechas-sur';
  if (!token) {
    throw new Error('Falta GITHUB_TOKEN (o PUBLIC_GITHUB_TOKEN) para --publish-github');
  }
  if (!/^[^/\s]+\/[^/\s]+$/.test(repo)) {
    throw new Error(`GITHUB_REPO inválido: "${repo}" (esperado owner/repo)`);
  }
  return {
    apiBase: `https://api.github.com/repos/${repo}`,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': USER_AGENT,
      'Content-Type': 'application/json',
    },
  };
}

function getForgejoMonitorConfig() {
  const baseUrl = (process.env.FORGEJO_URL || '').replace(/\/+$/, '');
  const token = process.env.FORGEJO_TOKEN || '';
  const repo = process.env.FORGEJO_REPO || '';
  if (!baseUrl || !token || !repo) {
    throw new Error('Faltan FORGEJO_URL, FORGEJO_TOKEN o FORGEJO_REPO para --publish-forgejo');
  }
  return {
    apiBase: `${baseUrl}/api/v1/repos/${repo}`,
    headers: {
      Authorization: `token ${token}`,
      Accept: 'application/json',
      'User-Agent': USER_AGENT,
      'Content-Type': 'application/json',
    },
  };
}

async function fetchGitHubMonitorHistory() {
  const { apiBase, headers } = getGitHubMonitorConfig();

  const labelRes = await fetch(`${apiBase}/labels`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      name: ISSUE_LABEL,
      color: '0e8a16',
      description: 'Tablero automático de posibles brechas de seguridad en Sudamérica',
    }),
  });
  if (!labelRes.ok && labelRes.status !== 422) {
    const errTxt = await labelRes.text();
    throw new Error(`GitHub labels API HTTP ${labelRes.status}: ${errTxt.slice(0, 200)}`);
  }

  const listRes = await fetch(
    `${apiBase}/issues?state=all&labels=${encodeURIComponent(ISSUE_LABEL)}&sort=created&direction=desc&per_page=30`,
    { headers }
  );
  if (!listRes.ok) {
    const errTxt = await listRes.text();
    throw new Error(`GitHub list issues HTTP ${listRes.status}: ${errTxt.slice(0, 200)}`);
  }
  const rawIssues = await listRes.json();
  const monitorIssues = rawIssues.filter((i) => !i.pull_request && isMonitorIssueTitle(i.title));
  return {
    apiBase,
    headers,
    ...collectReviewedHistory(monitorIssues),
  };
}

async function fetchForgejoMonitorHistory() {
  const { apiBase, headers } = getForgejoMonitorConfig();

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
        color: '#0e8a16',
        description: 'Tablero automático de posibles brechas de seguridad en Sudamérica',
      }),
    });
    if (createLblRes.ok) {
      const createdLbl = await createLblRes.json();
      labelId = createdLbl.id;
    }
  }

  // Forgejo espera IDs numéricos en `labels=`; filtramos además por prefijo exacto de título
  const labelParam = labelId !== null ? `&labels=${encodeURIComponent(String(labelId))}` : '';
  const listRes = await fetch(
    `${apiBase}/issues?state=all&type=issues${labelParam}&limit=30`,
    { headers }
  );
  if (!listRes.ok) {
    const errTxt = await listRes.text();
    throw new Error(`Forgejo list issues HTTP ${listRes.status}: ${errTxt.slice(0, 200)}`);
  }
  const rawIssues = await listRes.json();
  const monitorIssues = rawIssues.filter((i) => !i.pull_request && isMonitorIssueTitle(i.title));
  return {
    apiBase,
    headers,
    labelId,
    ...collectReviewedHistory(monitorIssues),
  };
}

async function syncGitHubMonitorIssue({
  trackerState,
  markdown,
  dateStr,
  pendingCount,
  globalReviewedFingerprints,
  existingBreaches,
}) {
  const { apiBase, headers, openIssue, openIssueParsed } = trackerState;
  const datedTitle = `${ISSUE_TITLE_PREFIX} (${dateStr})`;
  let activeOpen = openIssue;
  let closedPreviousNumber = null;

  if (
    activeOpen &&
    isOpenIssueBatchCompleted(openIssueParsed, globalReviewedFingerprints, existingBreaches)
  ) {
    const closeRes = await fetch(`${apiBase}/issues/${activeOpen.number}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ state: 'closed' }),
    });
    if (!closeRes.ok) {
      const errTxt = await closeRes.text();
      throw new Error(`GitHub close completed issue HTTP ${closeRes.status}: ${errTxt.slice(0, 200)}`);
    }
    const closed = await closeRes.json();
    closedPreviousNumber = closed.number;
    if (pendingCount === 0) {
      return { action: 'closed', number: closed.number, url: closed.html_url };
    }
    activeOpen = null;
  }

  if (pendingCount === 0) {
    if (!activeOpen) {
      return { action: 'noop', number: null, url: null };
    }
    const closeRes = await fetch(`${apiBase}/issues/${activeOpen.number}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ state: 'closed' }),
    });
    if (!closeRes.ok) {
      const errTxt = await closeRes.text();
      throw new Error(`GitHub close empty issue HTTP ${closeRes.status}: ${errTxt.slice(0, 200)}`);
    }
    const closed = await closeRes.json();
    return { action: 'closed', number: closed.number, url: closed.html_url };
  }

  if (activeOpen) {
    const keepTitle = activeOpen.title && isMonitorIssueTitle(activeOpen.title)
      ? activeOpen.title
      : datedTitle;
    const updRes = await fetch(`${apiBase}/issues/${activeOpen.number}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ title: keepTitle, body: markdown }),
    });
    if (!updRes.ok) {
      const errTxt = await updRes.text();
      throw new Error(`GitHub update issue HTTP ${updRes.status}: ${errTxt.slice(0, 200)}`);
    }
    const updated = await updRes.json();
    return { action: 'updated', number: updated.number, url: updated.html_url };
  }

  const createRes = await fetch(`${apiBase}/issues`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ title: datedTitle, body: markdown, labels: [ISSUE_LABEL] }),
  });
  if (!createRes.ok) {
    const errTxt = await createRes.text();
    throw new Error(`GitHub create issue HTTP ${createRes.status}: ${errTxt.slice(0, 200)}`);
  }
  const created = await createRes.json();
  return {
    action: closedPreviousNumber ? `closed#${closedPreviousNumber}+created` : 'created',
    number: created.number,
    url: created.html_url,
  };
}

async function syncForgejoMonitorIssue({
  trackerState,
  markdown,
  dateStr,
  pendingCount,
  globalReviewedFingerprints,
  existingBreaches,
}) {
  const { apiBase, headers, labelId, openIssue, openIssueParsed } = trackerState;
  const datedTitle = `${ISSUE_TITLE_PREFIX} (${dateStr})`;
  let activeOpen = openIssue;
  let closedPreviousNumber = null;

  if (
    activeOpen &&
    isOpenIssueBatchCompleted(openIssueParsed, globalReviewedFingerprints, existingBreaches)
  ) {
    const closeRes = await fetch(`${apiBase}/issues/${activeOpen.number}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ state: 'closed' }),
    });
    if (!closeRes.ok) {
      const errTxt = await closeRes.text();
      throw new Error(`Forgejo close completed issue HTTP ${closeRes.status}: ${errTxt.slice(0, 200)}`);
    }
    const closed = await closeRes.json();
    closedPreviousNumber = closed.number;
    if (pendingCount === 0) {
      return { action: 'closed', number: closed.number, url: closed.html_url };
    }
    activeOpen = null;
  }

  if (pendingCount === 0) {
    if (!activeOpen) {
      return { action: 'noop', number: null, url: null };
    }
    const closeRes = await fetch(`${apiBase}/issues/${activeOpen.number}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ state: 'closed' }),
    });
    if (!closeRes.ok) {
      const errTxt = await closeRes.text();
      throw new Error(`Forgejo close empty issue HTTP ${closeRes.status}: ${errTxt.slice(0, 200)}`);
    }
    const closed = await closeRes.json();
    return { action: 'closed', number: closed.number, url: closed.html_url };
  }

  if (activeOpen) {
    const keepTitle = activeOpen.title && isMonitorIssueTitle(activeOpen.title)
      ? activeOpen.title
      : datedTitle;
    const updRes = await fetch(`${apiBase}/issues/${activeOpen.number}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ title: keepTitle, body: markdown }),
    });
    if (!updRes.ok) {
      const errTxt = await updRes.text();
      throw new Error(`Forgejo update issue HTTP ${updRes.status}: ${errTxt.slice(0, 200)}`);
    }
    const updated = await updRes.json();
    return { action: 'updated', number: updated.number, url: updated.html_url };
  }

  const createPayload = { title: datedTitle, body: markdown };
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
    action: closedPreviousNumber ? `closed#${closedPreviousNumber}+created` : 'created',
    number: created.number,
    url: created.html_url,
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const now = Date.now();
  const cutoffMs = now - opts.days * 24 * 60 * 60 * 1000;
  const generatedAt = new Date(now).toISOString();
  const dateStr = generatedAt.slice(0, 10);

  const existingBreaches = loadExistingBreaches();

  // Recolectar historial de tickets cerrados e ítems marcados [x] antes de renderizar/publicar
  let forgejoTracker = null;
  let githubTracker = null;
  const globalReviewedFingerprints = new Set();
  const carriedReviewedFingerprints = new Set();

  if (opts.publishForgejo) {
    forgejoTracker = await fetchForgejoMonitorHistory();
    for (const fp of forgejoTracker.reviewedFingerprints) globalReviewedFingerprints.add(fp);
    for (const fp of forgejoTracker.openReviewedFingerprints) carriedReviewedFingerprints.add(fp);
  }
  if (opts.publishGithub) {
    githubTracker = await fetchGitHubMonitorHistory();
    for (const fp of githubTracker.reviewedFingerprints) globalReviewedFingerprints.add(fp);
    for (const fp of githubTracker.openReviewedFingerprints) carriedReviewedFingerprints.add(fp);
  }

  let sources = buildSources(opts.days);

  // Si se filtran países concretos, mantener feeds de esos países + regionales/globales
  if (opts.countries) {
    sources = sources.filter(
      (s) => s.tier !== 'pais' || opts.countries.has(s.defaultCountry)
    );
  }

  const fetched = await fetchWithConcurrency(sources, CONCURRENCY);

  const keptItems = [];
  const sourceStats = [];
  let totalRaw = 0;

  for (const res of fetched) {
    totalRaw += res.items.length;
    let keptFromSource = 0;

    for (const item of res.items) {
      if (item.timestamp && item.timestamp < cutoffMs) continue;

      const evaluated = scoreItem(item);
      if (!evaluated.keep || evaluated.score < opts.minScore) continue;

      const country = evaluated.geo.primaryCountry;
      if (opts.countries && !opts.countries.has(country) && !evaluated.geo.mentionedCountries.some((c) => opts.countries.has(c))) {
        continue;
      }

      const enriched = {
        ...item,
        country,
        mentionedCountries: evaluated.geo.mentionedCountries,
        titleHasSouthAmerica: evaluated.geo.titleHasSouthAmerica,
        score: evaluated.score,
        suggestedSector: evaluated.suggestedSector,
        suggestedVector: evaluated.suggestedVector,
      };
      enriched.existingMatch = matchExistingBreach(enriched, existingBreaches);

      keptItems.push(enriched);
      keptFromSource++;
    }

    sourceStats.push({
      id: res.source.id,
      name: res.source.name,
      tier: res.source.tier,
      ok: res.ok,
      status: res.status,
      error: res.error,
      rawCount: res.items.length,
      keptCount: keptFromSource,
      ms: res.ms,
    });
  }

  const allClusters = clusterItems(keptItems);
  const {
    newClusters,
    updateClusters,
    skippedReviewedNew,
    skippedReviewedUpdates,
    skippedAlreadyCitedUpdates,
  } = filterClustersByHistory(allClusters, globalReviewedFingerprints);
  const skippedReviewedCount = skippedReviewedNew + skippedReviewedUpdates;
  const pendingCount = newClusters.length + updateClusters.length;

  const markdown = renderMarkdown({
    generatedAt,
    days: opts.days,
    countryFilter: opts.countries,
    newClusters,
    updateClusters,
    sourceStats,
    totalRaw,
    totalKept: keptItems.length,
    existingCount: existingBreaches.length,
    maxNew: opts.maxNew,
    maxUpdates: opts.maxUpdates,
    skippedReviewedCount,
    carriedReviewedFingerprints: [...carriedReviewedFingerprints],
  });

  const payload = {
    generatedAt,
    days: opts.days,
    countries: opts.countries ? [...opts.countries] : COUNTRY_ORDER,
    existingBreachesCount: existingBreaches.length,
    totals: {
      sourcesTotal: sourceStats.length,
      sourcesOk: sourceStats.filter((s) => s.ok).length,
      rawItems: totalRaw,
      relevantItems: keptItems.length,
      newClusters: newClusters.length,
      updateClusters: updateClusters.length,
      skippedReviewedNew,
      skippedReviewedUpdates,
      skippedAlreadyCitedUpdates,
    },
    newIncidents: newClusters.map(({ tokens: _t, anchors: _a, ...rest }) => rest),
    existingUpdates: updateClusters.map(({ tokens: _t, anchors: _a, ...rest }) => rest),
    sources: sourceStats,
  };

  fs.mkdirSync(opts.outDir, { recursive: true });
  const mdPath = path.join(opts.outDir, 'latest.md');
  const jsonPath = path.join(opts.outDir, 'latest.json');
  fs.writeFileSync(mdPath, markdown, 'utf-8');
  fs.writeFileSync(jsonPath, JSON.stringify(payload, null, 2), 'utf-8');

  if (opts.publishForgejo && forgejoTracker) {
    const res = await syncForgejoMonitorIssue({
      trackerState: forgejoTracker,
      markdown,
      dateStr,
      pendingCount,
      globalReviewedFingerprints,
      existingBreaches,
    });
    if (!opts.quiet && !opts.jsonStdout) {
      if (res.action === 'noop') {
        console.log('Forgejo: sin novedades pendientes de revisión; no se abrió un nuevo issue.');
      } else {
        console.log(`Forgejo Issue #${res.number} (${res.action}): ${res.url}`);
      }
    }
  }

  if (opts.publishGithub && githubTracker) {
    const res = await syncGitHubMonitorIssue({
      trackerState: githubTracker,
      markdown,
      dateStr,
      pendingCount,
      globalReviewedFingerprints,
      existingBreaches,
    });
    if (!opts.quiet && !opts.jsonStdout) {
      if (res.action === 'noop') {
        console.log('GitHub: sin novedades pendientes de revisión; no se abrió un nuevo issue.');
      } else {
        console.log(`GitHub Issue #${res.number} (${res.action}): ${res.url}`);
      }
    }
  }

  if (opts.jsonStdout) {
    process.stdout.write(JSON.stringify(payload, null, 2) + '\n');
    return;
  }

  if (!opts.quiet) {
    const okCount = sourceStats.filter((s) => s.ok).length;
    console.log(
      `Monitor Radar Brechas — ${dateStr} (últimos ${opts.days} días)`
    );
    console.log(
      `Fuentes OK: ${okCount}/${sourceStats.length} | Notas leídas: ${totalRaw} | Relevantes: ${keptItems.length}`
    );
    console.log(
      `Nuevos candidatos: ${newClusters.length} | Posibles actualizaciones: ${updateClusters.length} | Omitidos por ya revisados: ${skippedReviewedCount}`
    );
    console.log('');
    for (const c of newClusters.slice(0, 15)) {
      const multi = c.publisherCount > 1 ? ` (${c.publisherCount} medios)` : '';
      const vec = c.suggestedVector ? ` [${c.suggestedVector}]` : '';
      console.log(`  [${c.country}] (${c.latestDate || 's/f'}, señal ${c.priorityScore})${vec}${multi} ${c.headline}`);
    }
    if (newClusters.length > 15) {
      console.log(`  ... y ${newClusters.length - 15} candidatos más en ${mdPath}`);
    }
    if (updateClusters.length > 0) {
      console.log('');
      console.log('Posibles actualizaciones de fichas existentes:');
      for (const c of updateClusters.slice(0, 8)) {
        console.log(`  [${c.country}] ${c.headline} -> ${c.existingMatch.id}`);
      }
    }
    console.log('');
    console.log(`Reportes guardados en:\n  - ${mdPath}\n  - ${jsonPath}`);
  }
}

if (
  import.meta.url === `file://${path.resolve(process.argv[1] || '').replace(/\\/g, '/')}` ||
  process.argv[1]?.endsWith('monitor-breaches.mjs')
) {
  main().catch((err) => {
    console.error('Error ejecutando el monitor:', err);
    process.exit(1);
  });
}
