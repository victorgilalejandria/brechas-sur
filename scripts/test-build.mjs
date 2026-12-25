import fs from 'node:fs';
import path from 'node:path';

const DIST = path.resolve(process.cwd(), 'dist');

function assert(cond, msg) {
  if (!cond) {
    console.error(`FAIL: ${msg}`);
    process.exit(1);
  }
}

// 1. Core static HTML routes exist
const requiredRoutes = [
  'index.html',
  'brechas/index.html',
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
  'datos/brechas.json',
  'datos/brechas.csv',
];

for (const rel of requiredRoutes) {
  const full = path.join(DIST, rel);
  assert(fs.existsSync(full), `Falta archivo generado: dist/${rel}`);
}

// 2. Validate JSON export
const jsonData = JSON.parse(fs.readFileSync(path.join(DIST, 'datos/brechas.json'), 'utf-8'));
assert(Array.isArray(jsonData.breaches) && jsonData.breaches.length >= 25, 'brechas.json debe incluir al menos 25 fichas');
assert(jsonData.stats.countriesCovered >= 9, 'stats debe cubrir al menos 9 países sudamericanos');

// 3. Every breach has its detail page generated
for (const b of jsonData.breaches) {
  const detailHtml = path.join(DIST, 'brecha', b.id, 'index.html');
  assert(fs.existsSync(detailHtml), `Falta página de ficha: dist/brecha/${b.id}/index.html`);
}

// 4. Validate CSV export
const csv = fs.readFileSync(path.join(DIST, 'datos/brechas.csv'), 'utf-8');
const csvLines = csv.trim().split(/\r?\n/);
assert(csvLines.length === jsonData.breaches.length + 1, `brechas.csv debe tener ${jsonData.breaches.length + 1} líneas (tiene ${csvLines.length})`);

// 5. Validate RSS feed
const rss = fs.readFileSync(path.join(DIST, 'rss.xml'), 'utf-8');
assert(rss.includes('<rss version="2.0"'), 'rss.xml inválido');
assert((rss.match(/<item>/g) || []).length === jsonData.breaches.length, 'rss.xml debe contener todos los incidentes');

// 6. Validate Sitemap
const sitemap = fs.readFileSync(path.join(DIST, 'sitemap.xml'), 'utf-8');
assert(sitemap.includes('<urlset') && sitemap.includes('/brecha/ar-sudamericadata-2025/'), 'sitemap.xml incompleto');

// 7. Validate GitHub repository link is rendered in global layout
const homeHtml = fs.readFileSync(path.join(DIST, 'index.html'), 'utf-8');
assert(
  homeHtml.includes('https://github.com/victorgilalejandria/brechas-sur'),
  'index.html debe incluir enlaces al repositorio en GitHub',
);

console.log(`OK: ${requiredRoutes.length} rutas base + ${jsonData.breaches.length} fichas individuales + JSON/CSV/RSS/Sitemap verificados en dist/.`);
