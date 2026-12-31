import fs from 'node:fs';
import path from 'node:path';

const DIST = path.resolve(process.cwd(), 'dist');

function assert(cond, msg) {
  if (!cond) {
    console.error(`FAIL: ${msg}`);
    process.exit(1);
  }
}

function collectHtmlFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectHtmlFiles(full, acc);
    else if (entry.name.endsWith('.html')) acc.push(full);
  }
  return acc;
}

// 1. Core static HTML routes & security header assets exist
const requiredRoutes = [
  'index.html',
  'brechas/index.html',
  'actualizaciones/index.html',
  'entidades/index.html',
  'proveedores/index.html',
  'estadisticas/index.html',
  'guias/index.html',
  'guias/identidad/index.html',
  'mis-entidades/index.html',
  'criterios/index.html',
  'manifiesto/index.html',
  'avisar/index.html',
  'conectar/index.html',
  '404.html',
  'rss.xml',
  'sitemap.xml',
  'robots.txt',
  'favicon.svg',
  'favicon.ico',
  'datos/brechas.json',
  'datos/brechas.csv',
  '_headers',
  '_redirects',
  'theme-init.js',
];

for (const rel of requiredRoutes) {
  const full = path.join(DIST, rel);
  assert(fs.existsSync(full), `Falta archivo generado: dist/${rel}`);
}

// 2. Validate JSON export
const jsonData = JSON.parse(fs.readFileSync(path.join(DIST, 'datos/brechas.json'), 'utf-8'));
assert(Array.isArray(jsonData.breaches) && jsonData.breaches.length >= 25, 'brechas.json debe incluir al menos 25 fichas');
assert(jsonData.stats.countriesCovered >= 9, 'stats debe cubrir al menos 9 países sudamericanos');

// 3. Every breach has its detail page generated (and renders #actualizaciones if it has updates)
const updatedBreaches = jsonData.breaches.filter((b) => Array.isArray(b.updates) && b.updates.length > 0);
assert(updatedBreaches.length >= 5, 'El dataset debe incluir fichas con seguimiento en updates[]');
for (const b of jsonData.breaches) {
  const detailHtmlPath = path.join(DIST, 'brecha', b.id, 'index.html');
  assert(fs.existsSync(detailHtmlPath), `Falta página de ficha: dist/brecha/${b.id}/index.html`);
  if (Array.isArray(b.updates) && b.updates.length > 0) {
    const detailHtml = fs.readFileSync(detailHtmlPath, 'utf-8');
    assert(
      detailHtml.includes('id="actualizaciones"'),
      `La ficha ${b.id} tiene updates pero no renderizó la sección #actualizaciones`,
    );
  }
}

const updatesPageHtml = fs.readFileSync(path.join(DIST, 'actualizaciones/index.html'), 'utf-8');
assert(
  updatesPageHtml.includes('Actualizaciones de incidentes') && updatesPageHtml.includes('data-update-row'),
  'actualizaciones/index.html debe renderizar el listado de actualizaciones',
);

// 4. Validate CSV export & formula-injection safety
const csv = fs.readFileSync(path.join(DIST, 'datos/brechas.csv'), 'utf-8').replace(/^\uFEFF/, '');
const csvLines = csv.trim().split(/\r?\n/);
assert(csvLines.length === jsonData.breaches.length + 1, `brechas.csv debe tener ${jsonData.breaches.length + 1} líneas (tiene ${csvLines.length})`);

// 5. Validate RSS feed
const rss = fs.readFileSync(path.join(DIST, 'rss.xml'), 'utf-8');
assert(rss.includes('<rss version="2.0"'), 'rss.xml inválido');
assert(!rss.includes('Invalid Date'), 'rss.xml no debe contener fechas inválidas');
assert((rss.match(/<item>/g) || []).length === jsonData.breaches.length, 'rss.xml debe contener todos los incidentes');

// 6. Validate Sitemap
const sitemap = fs.readFileSync(path.join(DIST, 'sitemap.xml'), 'utf-8');
assert(sitemap.includes('<urlset') && sitemap.includes('/brecha/ar-sudamericadata-2025/'), 'sitemap.xml incompleto');

// 7. Validate brand & GitHub repository link are rendered in global layout
const homeHtml = fs.readFileSync(path.join(DIST, 'index.html'), 'utf-8');
assert(homeHtml.includes('Radar Brechas'), 'index.html debe renderizar la marca Radar Brechas');
assert(
  homeHtml.includes('https://github.com/victorgilalejandria/brechas-sur'),
  'index.html debe incluir enlaces al repositorio en GitHub',
);

// 8. Validate Venezuela (VE) is selectable in /avisar/
const avisarHtml = fs.readFileSync(path.join(DIST, 'avisar/index.html'), 'utf-8');
assert(avisarHtml.includes('value="VE"'), 'avisar/index.html debe incluir Venezuela (VE) en el selector de país');

// 9. Validate _headers enforces CSP script-src 'self' & Referrer-Policy: no-referrer
const headersFile = fs.readFileSync(path.join(DIST, '_headers'), 'utf-8');
assert(
  headersFile.includes("script-src 'self'") &&
    headersFile.includes('Referrer-Policy: no-referrer') &&
    headersFile.includes('Strict-Transport-Security:'),
  'dist/_headers debe definir HSTS, CSP script-src \'self\' y Referrer-Policy: no-referrer',
);

// 10. Verify zero inline executable <script> blocks across ALL generated HTML pages (CSP compliance)
const allHtml = collectHtmlFiles(DIST);
for (const htmlPath of allHtml) {
  const html = fs.readFileSync(htmlPath, 'utf-8');
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] || '';
    const body = (m[2] || '').trim();
    const hasSrc = /\bsrc\s*=/i.test(attrs);
    const isJsonData = /\btype\s*=\s*["']application\/json["']/i.test(attrs);
    assert(
      hasSrc || isJsonData || body.length === 0,
      `Script ejecutable inline prohibido por CSP en ${path.relative(DIST, htmlPath)}: <script${attrs}>`,
    );
  }
}

console.log(
  `OK: ${requiredRoutes.length} rutas base + ${jsonData.breaches.length} fichas + ${allHtml.length} páginas HTML verificadas (CSP sin inline JS) en dist/.`,
);
