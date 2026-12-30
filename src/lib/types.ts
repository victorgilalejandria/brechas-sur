export type CountryCode =
  | 'AR'
  | 'BR'
  | 'CL'
  | 'CO'
  | 'PE'
  | 'UY'
  | 'PY'
  | 'EC'
  | 'BO'
  | 'VE'
  | 'REG';

export type RiskLevel = 'critico' | 'alto' | 'medio' | 'bajo';

export type EntityType = 'publico' | 'privado' | 'proveedor';

export type SectorId =
  | 'estado'
  | 'salud'
  | 'finanzas'
  | 'telecomunicaciones'
  | 'retail'
  | 'tecnologia'
  | 'educacion'
  | 'energia'
  | 'seguridad'
  | 'turismo';

export type DataTypeId =
  | 'identidad'
  | 'biometricos'
  | 'salud'
  | 'bancarios'
  | 'fiscales'
  | 'credenciales'
  | 'contacto'
  | 'laborales'
  | 'documentos';

export type AttackVectorId =
  | 'ransomware'
  | 'cadena-suministro'
  | 'credenciales'
  | 'acceso-interno'
  | 'configuracion'
  | 'acceso-no-autorizado'
  | 'defacement';

export interface BreachSource {
  title: string;
  publisher: string;
  url: string;
  date: string; // YYYY-MM-DD
}

export interface BreachUpdate {
  date: string; // YYYY-MM-DD
  title: string;
  summary: string;
  sources?: BreachSource[];
}

export interface BreachRecord {
  id: string;
  entity: string;
  entitySlug: string;
  entityType: EntityType;
  country: CountryCode;
  affectedCountries?: CountryCode[];
  sector: SectorId;
  incidentDate: string; // YYYY-MM or YYYY-MM-DD
  disclosureDate: string; // YYYY-MM-DD
  risk: RiskLevel;
  vector: AttackVectorId;
  supplyChainProvider?: string;
  threatActor?: string;
  affectedCountLabel: string;
  affectedRecordsApprox?: number;
  exposedData: DataTypeId[];
  summary: string;
  details: string;
  officialResponse: string;
  recommendations: string[];
  status: 'confirmado' | 'en-investigacion' | 'reivindicado';
  updates?: BreachUpdate[];
  sources: BreachSource[];
}

export interface CountryInfo {
  code: CountryCode;
  name: string;
  shortName: string;
  regulator: string;
  regulatorAcronym: string;
  regulatorUrl: string;
  certName: string;
  certUrl: string;
  lawName: string;
  mandatoryNotice: string;
}

export interface DataGuide {
  id: DataTypeId;
  label: string;
  shortLabel: string;
  severity: RiskLevel;
  summary: string;
  whyItMatters: string;
  immediateSteps: string[];
  mediumTermSteps: string[];
  regionalTips: string[];
}
