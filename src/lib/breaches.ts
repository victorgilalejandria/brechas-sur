import fs from 'node:fs';
import path from 'node:path';
import type {
  BreachRecord,
  BreachUpdate,
  CountryCode,
  DataTypeId,
  RiskLevel,
  SectorId,
  AttackVectorId,
} from './types';
import { COUNTRIES, RISK_META } from './catalog';

const DATA_DIR = path.resolve(process.cwd(), 'data', 'brechas');

let cachedBreaches: BreachRecord[] | null = null;

export function getAllBreaches(): BreachRecord[] {
  if (cachedBreaches) return cachedBreaches;

  const files = fs
    .readdirSync(DATA_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort();

  const records = files.map((file) => {
    const raw = fs.readFileSync(path.join(DATA_DIR, file), 'utf-8');
    return JSON.parse(raw) as BreachRecord;
  });

  records.sort((a, b) => {
    const dateCmp = b.disclosureDate.localeCompare(a.disclosureDate);
    if (dateCmp !== 0) return dateCmp;
    return RISK_META[b.risk].rank - RISK_META[a.risk].rank;
  });

  cachedBreaches = records;
  return records;
}

export function getBreachById(id: string): BreachRecord | undefined {
  return getAllBreaches().find((b) => b.id === id);
}

export function getBreachesForCountry(code: CountryCode): BreachRecord[] {
  return getAllBreaches().filter(
    (b) => b.country === code || (b.affectedCountries && b.affectedCountries.includes(code)),
  );
}

export function getYearOfBreach(b: BreachRecord): number {
  return Number(b.disclosureDate.slice(0, 4));
}

export interface EntitySummary {
  slug: string;
  name: string;
  country: CountryCode;
  entityType: BreachRecord['entityType'];
  sector: SectorId;
  count: number;
  highestRisk: RiskLevel;
  latestDate: string;
  breaches: BreachRecord[];
}

export function getEntitiesSummary(): EntitySummary[] {
  const map = new Map<string, EntitySummary>();
  for (const b of getAllBreaches()) {
    const existing = map.get(b.entitySlug);
    if (!existing) {
      map.set(b.entitySlug, {
        slug: b.entitySlug,
        name: b.entity,
        country: b.country,
        entityType: b.entityType,
        sector: b.sector,
        count: 1,
        highestRisk: b.risk,
        latestDate: b.disclosureDate,
        breaches: [b],
      });
    } else {
      existing.count += 1;
      existing.breaches.push(b);
      if (RISK_META[b.risk].rank > RISK_META[existing.highestRisk].rank) {
        existing.highestRisk = b.risk;
      }
      if (b.disclosureDate > existing.latestDate) {
        existing.latestDate = b.disclosureDate;
      }
    }
  }

  return Array.from(map.values()).sort((a, b) => {
    if (b.count !== a.count) return b.count - a.count;
    return b.latestDate.localeCompare(a.latestDate);
  });
}

export function getSupplyChainBreaches(): BreachRecord[] {
  return getAllBreaches().filter(
    (b) => b.vector === 'cadena-suministro' || Boolean(b.supplyChainProvider) || b.entityType === 'proveedor',
  );
}

export interface BreachUpdateEntry {
  breach: BreachRecord;
  update: BreachUpdate;
}

export function getLatestUpdateDate(b: BreachRecord): string | null {
  if (!b.updates || b.updates.length === 0) return null;
  return b.updates.reduce((max, u) => (u.date > max ? u.date : max), b.updates[0].date);
}

export function getUpdatedBreaches(): BreachRecord[] {
  return getAllBreaches()
    .filter((b) => Boolean(b.updates && b.updates.length > 0))
    .sort((a, b) => {
      const aDate = getLatestUpdateDate(a) || a.disclosureDate;
      const bDate = getLatestUpdateDate(b) || b.disclosureDate;
      const cmp = bDate.localeCompare(aDate);
      if (cmp !== 0) return cmp;
      return RISK_META[b.risk].rank - RISK_META[a.risk].rank;
    });
}

export function getAllBreachUpdates(): BreachUpdateEntry[] {
  const entries: BreachUpdateEntry[] = [];
  for (const breach of getAllBreaches()) {
    if (!breach.updates || breach.updates.length === 0) continue;
    for (const update of breach.updates) {
      entries.push({ breach, update });
    }
  }
  return entries.sort((a, b) => {
    const dateCmp = b.update.date.localeCompare(a.update.date);
    if (dateCmp !== 0) return dateCmp;
    const riskCmp = RISK_META[b.breach.risk].rank - RISK_META[a.breach.risk].rank;
    if (riskCmp !== 0) return riskCmp;
    return b.breach.disclosureDate.localeCompare(a.breach.disclosureDate);
  });
}

export interface RegionalStats {
  totalBreaches: number;
  totalEntities: number;
  countriesCovered: number;
  criticalCount: number;
  highOrCriticalCount: number;
  supplyChainCount: number;
  updatedBreachesCount: number;
  totalUpdates: number;
  byCountry: Array<{ code: CountryCode; name: string; count: number; critical: number }>;
  byYear: Array<{ year: number; count: number }>;
  byRisk: Array<{ risk: RiskLevel; count: number }>;
  bySector: Array<{ sector: SectorId; count: number }>;
  byVector: Array<{ vector: AttackVectorId; count: number }>;
  byDataType: Array<{ dataType: DataTypeId; count: number }>;
}

export function getRegionalStats(): RegionalStats {
  const breaches = getAllBreaches();
  const entities = getEntitiesSummary();

  const countryCounts = new Map<CountryCode, { count: number; critical: number }>();
  const yearCounts = new Map<number, number>();
  const riskCounts = new Map<RiskLevel, number>([
    ['critico', 0],
    ['alto', 0],
    ['medio', 0],
    ['bajo', 0],
  ]);
  const sectorCounts = new Map<SectorId, number>();
  const vectorCounts = new Map<AttackVectorId, number>();
  const dataCounts = new Map<DataTypeId, number>();

  for (const b of breaches) {
    const touchedCountries = new Set<CountryCode>([b.country]);
    if (b.affectedCountries) {
      for (const ac of b.affectedCountries) {
        if (ac !== 'REG') touchedCountries.add(ac);
      }
    }
    for (const code of touchedCountries) {
      const c = countryCounts.get(code) || { count: 0, critical: 0 };
      c.count += 1;
      if (b.risk === 'critico') c.critical += 1;
      countryCounts.set(code, c);
    }

    const y = getYearOfBreach(b);
    yearCounts.set(y, (yearCounts.get(y) || 0) + 1);

    riskCounts.set(b.risk, (riskCounts.get(b.risk) || 0) + 1);
    sectorCounts.set(b.sector, (sectorCounts.get(b.sector) || 0) + 1);
    vectorCounts.set(b.vector, (vectorCounts.get(b.vector) || 0) + 1);

    for (const dt of b.exposedData) {
      dataCounts.set(dt, (dataCounts.get(dt) || 0) + 1);
    }
  }

  const byCountry = Array.from(countryCounts.entries())
    .map(([code, vals]) => ({
      code,
      name: COUNTRIES[code].shortName,
      count: vals.count,
      critical: vals.critical,
    }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  const byYear = Array.from(yearCounts.entries())
    .map(([year, count]) => ({ year, count }))
    .sort((a, b) => a.year - b.year);

  const byRisk = (['critico', 'alto', 'medio', 'bajo'] as RiskLevel[]).map((risk) => ({
    risk,
    count: riskCounts.get(risk) || 0,
  }));

  const bySector = Array.from(sectorCounts.entries())
    .map(([sector, count]) => ({ sector, count }))
    .sort((a, b) => b.count - a.count);

  const byVector = Array.from(vectorCounts.entries())
    .map(([vector, count]) => ({ vector, count }))
    .sort((a, b) => b.count - a.count);

  const byDataType = Array.from(dataCounts.entries())
    .map(([dataType, count]) => ({ dataType, count }))
    .sort((a, b) => b.count - a.count);

  const distinctCountries = new Set<CountryCode>();
  for (const b of breaches) {
    if (b.country !== 'REG') distinctCountries.add(b.country);
    if (b.affectedCountries) {
      for (const ac of b.affectedCountries) {
        if (ac !== 'REG') distinctCountries.add(ac);
      }
    }
  }

  return {
    totalBreaches: breaches.length,
    totalEntities: entities.length,
    countriesCovered: distinctCountries.size,
    criticalCount: riskCounts.get('critico') || 0,
    highOrCriticalCount: (riskCounts.get('critico') || 0) + (riskCounts.get('alto') || 0),
    supplyChainCount: getSupplyChainBreaches().length,
    updatedBreachesCount: getUpdatedBreaches().length,
    totalUpdates: getAllBreachUpdates().length,
    byCountry,
    byYear,
    byRisk,
    bySector,
    byVector,
    byDataType,
  };
}

export function getRelatedBreaches(target: BreachRecord, limit = 4): BreachRecord[] {
  return getAllBreaches()
    .filter((b) => b.id !== target.id)
    .map((b) => {
      let score = 0;
      if (b.country === target.country) score += 3;
      if (b.sector === target.sector) score += 2;
      if (b.vector === target.vector) score += 2;
      if (b.exposedData.some((d) => target.exposedData.includes(d))) score += 1;
      return { breach: b, score };
    })
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score || b.breach.disclosureDate.localeCompare(a.breach.disclosureDate))
    .slice(0, limit)
    .map((item) => item.breach);
}
