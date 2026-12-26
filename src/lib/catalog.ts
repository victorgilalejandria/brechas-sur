import type {
  AttackVectorId,
  CountryCode,
  CountryInfo,
  DataGuide,
  DataTypeId,
  EntityType,
  RiskLevel,
  SectorId,
} from './types';

export const SITE = {
  name: 'Brechas Sur',
  tagline: 'Registro ciudadano de brechas de seguridad en Argentina y Sudamérica',
  description:
    'Registro abierto y verificable de brechas de seguridad y filtraciones de datos personales en Argentina y Sudamérica. Fichas con fuentes públicas, estadísticas regionales, guías de acción, RSS y API abierta.',
  url:
    (typeof process !== 'undefined' && process.env?.SITE_URL) ||
    'https://brechas-sur.brechas-sur.workers.dev',
  repoUrl: 'https://github.com/victorgilalejandria/brechas-sur',
};

export const COUNTRIES: Record<CountryCode, CountryInfo> = {
  AR: {
    code: 'AR',
    name: 'Argentina',
    shortName: 'Argentina',
    regulator: 'Agencia de Acceso a la Información Pública',
    regulatorAcronym: 'AAIP',
    regulatorUrl: 'https://www.argentina.gob.ar/aaip',
    certName: 'CERT.ar',
    certUrl: 'https://www.argentina.gob.ar/jefatura/innovacion-ciencia-y-tecnologia/ciberseguridad',
    lawName: 'Ley 25.326 de Protección de Datos Personales (en proceso de actualización)',
    mandatoryNotice: 'Recomendada (resolución AAIP); obligatoria para ciertos sujetos regulados (BCRA)',
  },
  BR: {
    code: 'BR',
    name: 'Brasil',
    shortName: 'Brasil',
    regulator: 'Autoridade Nacional de Proteção de Dados',
    regulatorAcronym: 'ANPD',
    regulatorUrl: 'https://www.gov.br/anpd/pt-br',
    certName: 'CERT.br',
    certUrl: 'https://www.cert.br/',
    lawName: 'LGPD (Lei 13.709/2018) y Resolución CD/ANPD n.º 15/2024',
    mandatoryNotice: 'Obligatoria (3 días hábiles ante ANPD y titulares en incidentes de riesgo relevante)',
  },
  CL: {
    code: 'CL',
    name: 'Chile',
    shortName: 'Chile',
    regulator: 'Agencia Nacional de Ciberseguridad / Agencia de Protección de Datos',
    regulatorAcronym: 'ANCI',
    regulatorUrl: 'https://www.anci.gob.cl/',
    certName: 'CSIRT Nacional',
    certUrl: 'https://www.csirt.gob.cl/',
    lawName: 'Ley Marco de Ciberseguridad (Ley 21.663) y Reforma Ley 19.628',
    mandatoryNotice: 'Obligatoria (alerta temprana en 3 horas para servicios esenciales e infraestructura crítica)',
  },
  CO: {
    code: 'CO',
    name: 'Colombia',
    shortName: 'Colombia',
    regulator: 'Superintendencia de Industria y Comercio',
    regulatorAcronym: 'SIC',
    regulatorUrl: 'https://www.sic.gov.co/',
    certName: 'colCERT',
    certUrl: 'https://www.colcert.gov.co/',
    lawName: 'Ley 1581 de 2012 (Habeas Data)',
    mandatoryNotice: 'Obligatoria ante el RNBD de la SIC (dentro de los 15 días hábiles)',
  },
  PE: {
    code: 'PE',
    name: 'Perú',
    shortName: 'Perú',
    regulator: 'Autoridad Nacional de Protección de Datos Personales',
    regulatorAcronym: 'ANPD Perú',
    regulatorUrl: 'https://www.gob.pe/anpd',
    certName: 'CNSD / PeCERT',
    certUrl: 'https://www.gob.pe/seguridaddigital',
    lawName: 'Ley 29733 y Nuevo Reglamento (D.S. 016-2024-JUS)',
    mandatoryNotice: 'Obligatoria (48 horas ante ANPD y CNSD en incidentes significativos)',
  },
  UY: {
    code: 'UY',
    name: 'Uruguay',
    shortName: 'Uruguay',
    regulator: 'Unidad Reguladora y de Control de Datos Personales',
    regulatorAcronym: 'URCDP',
    regulatorUrl: 'https://www.gub.uy/unidad-reguladora-control-datos-personales/',
    certName: 'CERTuy',
    certUrl: 'https://www.gub.uy/agencia-gobierno-electronico-sociedad-informacion-conocimiento/certuy',
    lawName: 'Ley 18.331 y Decreto 64/020',
    mandatoryNotice: 'Obligatoria (72 horas ante URCDP y titulares)',
  },
  PY: {
    code: 'PY',
    name: 'Paraguay',
    shortName: 'Paraguay',
    regulator: 'Ministerio de Tecnologías de la Información y Comunicación',
    regulatorAcronym: 'MITIC',
    regulatorUrl: 'https://www.mitic.gov.py/',
    certName: 'CERT-PY',
    certUrl: 'https://www.cert.gov.py/',
    lawName: 'Ley 6534/2020 (datos crediticios) y marco de protección de datos en desarrollo',
    mandatoryNotice: 'Sectorial y organismos públicos (reporte a CERT-PY)',
  },
  EC: {
    code: 'EC',
    name: 'Ecuador',
    shortName: 'Ecuador',
    regulator: 'Superintendencia de Protección de Datos Personales',
    regulatorAcronym: 'SPDP',
    regulatorUrl: 'https://www.spdp.gob.ec/',
    certName: 'EcuCERT',
    certUrl: 'https://www.ecucert.gob.ec/',
    lawName: 'Ley Orgánica de Protección de Datos Personales (LOPDP)',
    mandatoryNotice: 'Obligatoria (5 días ante la SPDP y notificación sin dilación a titulares)',
  },
  BO: {
    code: 'BO',
    name: 'Bolivia',
    shortName: 'Bolivia',
    regulator: 'Agencia de Gobierno Electrónico y TIC',
    regulatorAcronym: 'AGETIC',
    regulatorUrl: 'https://www.agetic.gob.bo/',
    certName: 'CGII',
    certUrl: 'https://cgii.gob.bo/',
    lawName: 'Marco sectorial TIC y Telecomunicaciones (sin ley integral específica)',
    mandatoryNotice: 'Sectorial (entidades públicas ante CGII y sector financiero ante ASFI)',
  },
  VE: {
    code: 'VE',
    name: 'Venezuela',
    shortName: 'Venezuela',
    regulator: 'SUSCERTE / CONATEL',
    regulatorAcronym: 'SUSCERTE',
    regulatorUrl: 'https://www.suscerte.gob.ve/',
    certName: 'VenCERT',
    certUrl: 'https://www.vencert.gob.ve/',
    lawName: 'Ley Especial contra los Delitos Informáticos',
    mandatoryNotice: 'No regulada de forma general para notificación ciudadana',
  },
  REG: {
    code: 'REG',
    name: 'Regional (múltiples países)',
    shortName: 'Regional',
    regulator: 'Múltiples autoridades nacionales',
    regulatorAcronym: 'Regional',
    regulatorUrl: 'https://www.redipd.org/',
    certName: 'CSIRTAmericas',
    certUrl: 'https://csirtamericas.org/',
    lawName: 'Normativas concurrentes de los países afectados',
    mandatoryNotice: 'Según jurisdicción de cada entidad cliente',
  },
};

export const COUNTRY_ORDER: CountryCode[] = [
  'AR',
  'BR',
  'CL',
  'CO',
  'PE',
  'UY',
  'PY',
  'EC',
  'BO',
  'VE',
  'REG',
];

export const RISK_META: Record<
  RiskLevel,
  { label: string; rank: number; description: string }
> = {
  critico: {
    label: 'Crítico',
    rank: 4,
    description:
      'Exposición masiva o de datos de altísima sensibilidad (salud, biométricos, bancarios, identidad estatal o parálisis de servicios críticos).',
  },
  alto: {
    label: 'Alto',
    rank: 3,
    description:
      'Datos personales o credenciales que habilitan fraude dirigido, suplantación de identidad o extorsión.',
  },
  medio: {
    label: 'Medio',
    rank: 2,
    description:
      'Exposición acotada de datos de contacto, acceso preventivo o incidentes con impacto contenido.',
  },
  bajo: {
    label: 'Bajo',
    rank: 1,
    description:
      'Exposición mínima sin datos sensibles ni impacto directo confirmado sobre personas usuarias.',
  },
};

export const ENTITY_TYPE_LABELS: Record<EntityType, string> = {
  publico: 'Organismo público',
  privado: 'Empresa privada',
  proveedor: 'Proveedor TI / Nube',
};

export const SECTOR_LABELS: Record<SectorId, string> = {
  estado: 'Estado y gobierno',
  salud: 'Salud',
  finanzas: 'Finanzas y banca',
  telecomunicaciones: 'Telecomunicaciones',
  retail: 'Retail y comercio',
  tecnologia: 'Tecnología y nube',
  educacion: 'Educación',
  energia: 'Energía y minería',
  seguridad: 'Defensa y seguridad',
  turismo: 'Turismo y viajes',
};

export const VECTOR_LABELS: Record<AttackVectorId, string> = {
  ransomware: 'Ransomware / doble extorsión',
  'cadena-suministro': 'Cadena de suministro (proveedor tercero)',
  credenciales: 'Robo o uso indebido de credenciales',
  'acceso-interno': 'Acceso interno / insider',
  configuracion: 'Mala configuración / API expuesta',
  'acceso-no-autorizado': 'Acceso no autorizado',
  defacement: 'Intrusión y desfiguración web',
};

export const STATUS_LABELS: Record<'confirmado' | 'en-investigacion' | 'reivindicado', string> = {
  confirmado: 'Confirmado públicamente',
  'en-investigacion': 'En investigación oficial',
  reivindicado: 'Reivindicado por atacantes (con cobertura periodística)',
};

export const DATA_GUIDES: Record<DataTypeId, DataGuide> = {
  identidad: {
    id: 'identidad',
    label: 'Documentos de identidad (DNI, CUIL, CPF, RUT, Cédula)',
    shortLabel: 'DNI / Cédula / CPF',
    severity: 'critico',
    summary:
      'Los números de documento y datos filiatorios no pueden cambiarse y son la base de la suplantación de identidad y los créditos fraudulentos.',
    whyItMatters:
      'En Sudamérica, combinar DNI/CPF/RUT con fecha de nacimiento, domicilio o número de trámite permite abrir billeteras virtuales, solicitar préstamos exprés, portar líneas móviles (SIM swapping) o crear engaños hiperpersonalizados.',
    immediateSteps: [
      'Activá alertas o consultá periódicamente tu informe crediticio (Central de Deudores del BCRA / Veraz en Argentina, Registrato del Banco Central en Brasil, CMF/DICOM en Chile, Datacrédito en Colombia, Sentinel/Infocorp en Perú).',
      'Protegé tu línea telefónica con PIN de SIM y pedí a tu operadora bloquear cambios de chip o portabilidad sin verificación presencial.',
      'Desconfiá de llamadas o mensajes de WhatsApp que mencionen tu DNI, domicilio o CUIL para «validar» un trámite: esos datos ya no prueban que quien llama sea legítimo.',
    ],
    mediumTermSteps: [
      'Si tu ejemplar físico del DNI argentino fue expuesto junto al número de trámite, evaluá tramitar un nuevo ejemplar para invalidar el número de trámite anterior.',
      'Usá autenticación en dos pasos (2FA) por aplicación (TOTP o passkeys) en lugar de SMS en bancos, AFIP/ARCA, Gov.br, ClaveÚnica y correo principal.',
      'Guardá capturas y fechas si recibís comunicaciones oficiales de la brecha para respaldar eventuales reclamos.',
    ],
    regionalTips: [
      'Argentina: consultá gratis la Central de Deudores del BCRA con tu CUIT/CUIL y revisá tus créditos activos.',
      'Brasil: revisá en Registrato (Banco Central) qué cuentas bancarias y llaves Pix existen a tu nombre.',
      'Chile y Uruguay: mantené actualizada tu ClaveÚnica / Usuario gub.uy con segundo factor activo.',
    ],
  },
  biometricos: {
    id: 'biometricos',
    label: 'Datos biométricos (fotos de rostro, huellas, selfies de validación)',
    shortLabel: 'Biométricos',
    severity: 'critico',
    summary:
      'Los rasgos biométricos son permanentes e irrevocables; su exposición eleva el riesgo de suplantación en validaciones KYC.',
    whyItMatters:
      'Con fotos de rostro de alta resolución o imágenes del documento, actores maliciosos intentan eludir controles de validación facial en fintechs o fabricar suplantaciones de voz/video mediante IA.',
    immediateSteps: [
      'Revisá en qué bancos y billeteras digitales tenés cuenta y activá notificaciones instantáneas para cada inicio de sesión o transferencia.',
      'Configurá contraseñas de respaldo o llaves de acceso (passkeys) donde esté disponible, evitando depender únicamente de validación facial remota.',
      'Alertá a tu entorno familiar para establecer una palabra clave de verificación ante pedidos urgentes de dinero por audio o videollamada.',
    ],
    mediumTermSteps: [
      'Monitoreá tu historial crediticio cada 30–60 días para detectar altas no solicitadas de tarjetas o préstamos.',
      'Ante cualquier cuenta abierta sin tu consentimiento, realizá la denuncia policial/fiscal y notificá formalmente a la entidad y al regulador nacional.',
    ],
    regionalTips: [
      'En Argentina, reclamá el desconocimiento ante la entidad financiera y, si corresponde, elevá el caso al BCRA y a la AAIP.',
      'En Brasil y Uruguay, la exposición de datos biométricos se clasifica como dato sensible con obligación reforzada de tutela.',
    ],
  },
  salud: {
    id: 'salud',
    label: 'Historias clínicas y datos de salud',
    shortLabel: 'Salud / Clínicas',
    severity: 'critico',
    summary:
      'Los registros médicos, estudios diagnósticos y recetas son datos ultrassensibles frecuentemente usados en extorsiones y fraudes a adultos mayores.',
    whyItMatters:
      'Cuando se filtran estudios, diagnósticos o padrones de obras sociales (como ocurrió en PAMI o proveedores médicos), los estafadores contactan a pacientes o familiares haciéndose pasar por médicos, prepagas o farmacias para robar claves bancarias o exigir pagos falsos.',
    immediateSteps: [
      'Avisá a familiares (especialmente adultos mayores) que ninguna obra social, hospital o ministerio pide claves bancarias, códigos SMS ni transferencias por WhatsApp para validar turnos o medicamentos.',
      'Verificá cualquier mensaje sobre recetas, turnos o reintegros llamando al número oficial que figura en tu credencial, nunca al número que te escribió.',
      'Si recibís amenazas de extorsión basadas en un estudio médico filtrado, no pagues: guardá toda la evidencia y denunciá ante la fiscalía especializada en ciberdelito.',
    ],
    mediumTermSteps: [
      'Solicitá por escrito al centro de salud o aseguradora el detalle exacto de qué registros tuyos estuvieron involucrados.',
      'Ejercé tus derechos de acceso y reclamo ante la autoridad de protección de datos de tu país si no recibiste notificación oportuna.',
    ],
    regionalTips: [
      'Argentina: podés denunciar estafas o extorsiones ante la UFECI (Ministerio Público Fiscal) o las fiscalías provinciales especializadas.',
      'Chile: los prestadores deben reportar incidentes críticos ante la ANCI y resguardar la ficha clínica bajo la Ley de Derechos del Paciente.',
    ],
  },
  bancarios: {
    id: 'bancarios',
    label: 'Datos bancarios, tarjetas y pagos (CBU, Pix, cuentas)',
    shortLabel: 'Bancarios / Pagos',
    severity: 'critico',
    summary:
      'La exposición de datos financieros facilita débitos no autorizados, ingeniería social bancaria y desvío de fondos.',
    whyItMatters:
      'Incluso cuando no se exponen contraseñas, conocer tu banco, últimos dígitos de tarjeta, CBU/alias o deuda exacta permite a los atacantes armar llamadas de «soporte antifraude» sumamente convincentes.',
    immediateSteps: [
      'Revisá los últimos movimientos de tus cuentas y tarjetas; si hubo exposición de numeración completa o CVV, pedí la baja y reposición inmediata del plástico.',
      'Reducí temporalmente los límites diarios de transferencia y activá alertas push por cada consumo o envío.',
      'Cambiá la contraseña de homebanking y verificá qué dispositivos están autorizados en tu token móvil.',
    ],
    mediumTermSteps: [
      'Habilitá el doble factor mediante token físico o app oficial y nunca compartas códigos de 6 dígitos por teléfono.',
      'Revisá periódicamente débitos automáticos y cuentas vinculadas a pagos instantáneos (Pix, Transferencias 3.0, Plin/Yape, Bre-B).',
    ],
    regionalTips: [
      'Argentina: desconocé consumos de tarjeta dentro de los 30 días de recibido el resumen (Ley 25.065).',
      'Brasil: ante fraudes vía Pix, solicitá de inmediato el Mecanismo Especial de Devolução (MED) a tu banco.',
    ],
  },
  fiscales: {
    id: 'fiscales',
    label: 'Datos fiscales, tributarios y patrimoniales (CUIT, ingresos, bienes)',
    shortLabel: 'Fiscales / Bienes',
    severity: 'alto',
    summary:
      'Información de impuestos, domicilios fiscales, salarios o automotores usada para estafas de cobro falso y perfilamiento.',
    whyItMatters:
      'Los atacantes cruzan datos tributarios y patrimoniales para enviar intimaciones falsas de organismos fiscales (ARCA, DIAN, SII, Receita Federal) con enlaces de phishing o malware.',
    immediateSteps: [
      'Nunca abras adjuntos ni pagues enlaces recibidos por correo o WhatsApp supuestamente desde la agencia tributaria: ingresá siempre tipeando el dominio oficial.',
      'Activá el segundo factor de autenticación en tu clave fiscal (por ejemplo, app Mi Argentina / ARCA, Clave Tributaria SII, Gov.br).',
      'Revisá tus domicilios fiscales electrónicos y comprobantes emitidos para descartar facturación apócrifa.',
    ],
    mediumTermSteps: [
      'Configurá alertas por correo cada vez que se emita un comprobante o se modifique un dato en tu perfil tributario.',
      'Si administrás una PyME, capacitá al equipo contable contra facturas falsas y cambios fraudulentos de CBU de proveedores (BEC).',
    ],
    regionalTips: [
      'Argentina: verificá tus autorizaciones y relaciones en ARCA (ex AFIP) y mantené actualizado el nivel de seguridad de tu Clave Fiscal.',
      'Colombia: comprobá cualquier citación o trámite directamente en el portal oficial de la DIAN.',
    ],
  },
  credenciales: {
    id: 'credenciales',
    label: 'Contraseñas, tokens de sesión y credenciales corporativas',
    shortLabel: 'Credenciales',
    severity: 'critico',
    summary:
      'Las credenciales filtradas permiten acceso directo inmediato y ataques de relleno de credenciales (credential stuffing) en otros servicios.',
    whyItMatters:
      'Si reutilizabas la misma contraseña en correo, banca o redes sociales, los atacantes prueban automáticamente esas combinaciones en cientos de plataformas en cuestión de minutos.',
    immediateSteps: [
      'Cambiá de inmediato la contraseña en el servicio afectado y en cualquier otro sitio donde hayas usado la misma o una similar.',
      'Cerrá todas las sesiones activas en los ajustes de seguridad de tu cuenta (especialmente si pudieron filtrarse tokens o cookies).',
      'Activá autenticación multifactor (2FA) basada en app autenticadora o passkey.',
    ],
    mediumTermSteps: [
      'Adoptá un gestor de contraseñas (Bitwarden, KeePassXC, 1Password) para usar una clave única y larga en cada sitio.',
      'Para organizaciones: rotá llaves API, secretos, certificados VPN y revocá sesiones OAuth inmediatamente.',
    ],
    regionalTips: [
      'Recordá que las cuentas de correo principal son la llave maestra de recuperación: protegé ese buzón primero.',
    ],
  },
  contacto: {
    id: 'contacto',
    label: 'Datos de contacto (correo, teléfono, domicilio)',
    shortLabel: 'Contacto',
    severity: 'medio',
    summary:
      'Suelen ser la puerta de entrada para campañas masivas de phishing, smishing y estafas por WhatsApp.',
    whyItMatters:
      'Aunque parezcan datos «menores», saber qué servicio usás (una aerolínea, un supermercado, una universidad) le da al estafador el pretexto perfecto para que hagas clic en un enlace falso.',
    immediateSteps: [
      'Extremá la cautela ante correos, SMS o mensajes de WhatsApp que mencionen la marca afectada ofreciendo reembolsos, envíos retenidos o verificación urgente de cuenta.',
      'Activá el PIN de verificación en dos pasos dentro de WhatsApp y Telegram.',
      'Marcá los mensajes sospechosos como spam/phishing para ayudar a bloquear las campañas.',
    ],
    mediumTermSteps: [
      'Considerá usar alias de correo distintos por servicio para identificar rápidamente de dónde proviene cada filtración.',
    ],
    regionalTips: [
      'En Sudamérica, WhatsApp es el principal canal de estafas posteriores a una brecha de datos de contacto.',
    ],
  },
  laborales: {
    id: 'laborales',
    label: 'Datos laborales, salariales y legajos de personal',
    shortLabel: 'Laborales / Legajos',
    severity: 'alto',
    summary:
      'Incluye empleadores, sueldos, cargos, antigüedad o legajos internos; habilita fraudes de RR. HH. y extorsión dirigida.',
    whyItMatters:
      'Conocer tu empleador, sueldo y cargo facilita ataques de suplantación interna (falso jefe o falso RR. HH.) y fraudes crediticios.',
    immediateSteps: [
      'Desconfiá de correos «internos» urgentes que pidan cambiar cuenta sueldo, confirmar recibos o descargar planillas con macros.',
      'Revisá tu perfil de aportes jubilatorios y recibos para detectar inconsistencias.',
    ],
    mediumTermSteps: [
      'Verificá si tu organización activó soporte legal o monitoreo tras el incidente y exigí confirmación de alcance.',
    ],
    regionalTips: [
      'En Argentina, podés verificar tus aportes y relaciones laborales directamente en Mi ANSES.',
    ],
  },
  documentos: {
    id: 'documentos',
    label: 'Documentos internos, expedientes y comunicaciones',
    shortLabel: 'Documentos internos',
    severity: 'alto',
    summary:
      'Correos institucionales, contratos, expedientes judiciales o regulatorios que exponen a terceros, clientes y procesos sensibles.',
    whyItMatters:
      'Las filtraciones documentales de organismos públicos, estudios o empresas suelen contener anexos con datos personales de ciudadanos, contratos confidenciales y detalles operativos aprovechables para nuevos ataques.',
    immediateSteps: [
      'Si tuviste trámites, contratos o presentaciones ante la entidad afectada, asumí que la documentación enviada pudo quedar expuesta.',
      'Mantenete alerta ante correos que citen números reales de expediente, resoluciones o contratos para inducir pagos o descargas maliciosas.',
    ],
    mediumTermSteps: [
      'Solicitá a la entidad confirmación por escrito de si tus expedientes o datos estuvieron dentro del conjunto exfiltrado.',
      'Revisá acuerdos de confidencialidad y obligaciones de notificación hacia tus propios clientes si sos una empresa afectada indirectamente.',
    ],
    regionalTips: [
      'Las brechas en entes reguladores y municipios suelen impactar por igual a ciudadanos y a proveedores registrados.',
    ],
  },
};

export function formatDateES(isoDate: string): string {
  if (!isoDate) return 'Fecha no precisada';
  const months = [
    'ene',
    'feb',
    'mar',
    'abr',
    'may',
    'jun',
    'jul',
    'ago',
    'sep',
    'oct',
    'nov',
    'dic',
  ];
  if (/^\d{4}$/.test(isoDate)) {
    return isoDate;
  }
  const mMonth = /^(\d{4})-(\d{2})$/.exec(isoDate);
  if (mMonth) {
    const monthLabel = months[Number(mMonth[2]) - 1];
    return monthLabel ? `${monthLabel} ${mMonth[1]}` : isoDate;
  }
  const mFull = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
  if (mFull) {
    const monthLabel = months[Number(mFull[2]) - 1];
    const day = Number(mFull[3]);
    return monthLabel && day >= 1 && day <= 31 ? `${day} ${monthLabel} ${mFull[1]}` : isoDate;
  }
  return isoDate;
}

export function formatNumberES(value: number): string {
  return new Intl.NumberFormat('es-AR').format(value);
}

export function normalizeSearch(value: string): string {
  return value
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '');
}
