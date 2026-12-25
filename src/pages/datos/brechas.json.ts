import type { APIRoute } from 'astro';
import { getAllBreaches, getRegionalStats } from '../../lib/breaches';
import { SITE } from '../../lib/catalog';

export const GET: APIRoute = () => {
  const breaches = getAllBreaches();
  const stats = getRegionalStats();

  const payload = {
    source: SITE.name,
    url: SITE.url,
    license: 'MIT',
    generatedAt: new Date().toISOString(),
    stats,
    breaches,
  };

  return new Response(JSON.stringify(payload, null, 2), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
    },
  });
};
