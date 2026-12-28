import type { APIRoute } from 'astro';
import { getAllBreaches } from '../../lib/breaches';

function csvCell(val: string | number | undefined): string {
  let s = (val === undefined ? '' : String(val)).replace(/[\r\n]+/g, ' ');
  // Neutralizar fórmulas de planillas de cálculo (CWE-1236) al abrir en Excel / LibreOffice Calc
  if (/^\s*[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export const GET: APIRoute = () => {
  const breaches = getAllBreaches();
  const headers = [
    'id',
    'entity',
    'entityType',
    'country',
    'sector',
    'incidentDate',
    'disclosureDate',
    'risk',
    'vector',
    'status',
    'threatActor',
    'supplyChainProvider',
    'affectedCountLabel',
    'exposedData',
    'summary',
    'sources',
  ];

  const lines = [headers.join(',')];
  for (const b of breaches) {
    lines.push(
      [
        b.id,
        b.entity,
        b.entityType,
        b.country,
        b.sector,
        b.incidentDate,
        b.disclosureDate,
        b.risk,
        b.vector,
        b.status,
        b.threatActor || '',
        b.supplyChainProvider || '',
        b.affectedCountLabel,
        b.exposedData.join('|'),
        b.summary,
        b.sources.map((s) => s.url.replace(/\|/g, '%7C')).join('|'),
      ]
        .map(csvCell)
        .join(','),
    );
  }

  return new Response('\uFEFF' + lines.join('\r\n') + '\r\n', {
    headers: {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="radar-brechas.csv"',
      'Cache-Control': 'public, max-age=300',
    },
  });
};
