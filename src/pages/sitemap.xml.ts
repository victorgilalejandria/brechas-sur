import type { APIRoute } from 'astro';
import { getAllBreaches } from '../lib/breaches';
import { DATA_GUIDES, SITE } from '../lib/catalog';

function escapeXml(str: string): string {
  return str
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export const GET: APIRoute = ({ site }) => {
  const baseUrl = (site?.toString() || SITE.url).replace(/\/$/, '');
  const staticRoutes = [
    '/',
    '/brechas/',
    '/actualizaciones/',
    '/entidades/',
    '/proveedores/',
    '/estadisticas/',
    '/guias/',
    '/mis-entidades/',
    '/criterios/',
    '/manifiesto/',
    '/avisar/',
    '/conectar/',
  ];

  const breachRoutes = getAllBreaches().map((b) => `/brecha/${b.id}/`);
  const guideRoutes = Object.keys(DATA_GUIDES).map((id) => `/guias/${id}/`);

  const urls = [...staticRoutes, ...breachRoutes, ...guideRoutes]
    .map((route) => `  <url><loc>${escapeXml(`${baseUrl}${route}`)}</loc></url>`)
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls}
</urlset>
`;

  return new Response(xml, {
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
    },
  });
};
