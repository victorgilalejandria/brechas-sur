import type { APIRoute } from 'astro';
import { getAllBreaches } from '../lib/breaches';
import { COUNTRIES, RISK_META, SITE } from '../lib/catalog';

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
  const breaches = getAllBreaches();

  const items = breaches
    .map((b) => {
      const link = `${baseUrl}/brecha/${b.id}/`;
      const parsedDate = new Date(`${b.disclosureDate}T12:00:00Z`);
      const pubDate = Number.isNaN(parsedDate.getTime())
        ? new Date(0).toUTCString()
        : parsedDate.toUTCString();
      const title = `[${b.country} · ${RISK_META[b.risk].label}] ${b.entity}`;
      return `    <item>
      <title>${escapeXml(title)}</title>
      <link>${escapeXml(link)}</link>
      <guid isPermaLink="true">${escapeXml(link)}</guid>
      <pubDate>${pubDate}</pubDate>
      <category>${escapeXml(COUNTRIES[b.country].shortName)}</category>
      <description>${escapeXml(b.summary)}</description>
    </item>`;
    })
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>${escapeXml(SITE.name)} — ${escapeXml(SITE.tagline)}</title>
    <link>${escapeXml(baseUrl)}/</link>
    <description>${escapeXml(SITE.description)}</description>
    <language>es</language>
    <atom:link href="${escapeXml(baseUrl)}/rss.xml" rel="self" type="application/rss+xml" />
${items}
  </channel>
</rss>
`;

  return new Response(xml, {
    headers: {
      'Content-Type': 'application/rss+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
    },
  });
};
