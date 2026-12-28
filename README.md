# Radar Brechas

Registro ciudadano abierto de brechas de seguridad y filtraciones de datos personales en **Argentina y Sudamérica** ([radarbrechas.com.ar](https://radarbrechas.com.ar)). Inspirado en [brechas.es](https://brechas.es) y diseñado desde el primer día como proyecto multipaís, estático-primero y colaborativo mediante Git.

## Qué incluye

- **Portada con mapa interactivo de Sudamérica:** intensidad por país, buscador inmediato y métricas clave.
- **Registro con filtros avanzados (`/brechas/`):** búsqueda instantánea y filtros por país (`AR`, `BR`, `CL`, `CO`, `PE`, `UY`, `PY`, `EC`, `BO`, `VE`, `REG`), riesgo, año, sector, tipo de dato expuesto y tipo de entidad, sincronizados con la URL.
- **Fichas detalladas (`/brecha/[id]/`):** resumen, alcance, vector de ataque, respuesta oficial, pasos de autoprotección, regulador nacional y fuentes públicas verificadas.
- **Vista de cadena de suministro (`/proveedores/`):** seguimiento específico de brechas vía terceros (proveedores de nube, software municipal/sanitario, PSTI financieros).
- **Estadísticas y marco legal (`/estadisticas/`):** distribución por país, sector, vector y datos + tabla comparativa de autoridades (AAIP, ANPD, ANCI, SIC, URCDP, SPDP, etc.) y CERTs regionales.
- **Guías de acción ciudadana (`/guias/`):** pasos prácticos por tipo de dato comprometido (DNI/CPF/RUT, biométricos, salud, banca/Pix/CBU, credenciales, fiscales).
- **Mis entidades (`/mis-entidades/`):** lista de seguimiento 100% local en `localStorage`, sin cuentas ni rastreadores.
- **Datos abiertos y sindicación:** `/datos/brechas.json`, `/datos/brechas.csv`, `/rss.xml` y `/sitemap.xml`.
- **Radar de monitoreo regional (`npm run monitor`):** recolector sin dependencias que consulta prensa y medios de ciberseguridad de toda Sudamérica, agrupa notas sobre un mismo evento, cruza contra `data/brechas/*.json` y actualiza un Issue automático diario en GitHub Actions.
- **Avisos cifrados en el navegador (`/avisar/`):** cifrado híbrido **AES-256-GCM + RSA-OAEP (4096 bits)** usando Web Crypto API.
- **Worker opcional (`worker/`):** servidor **MCP** (`/mcp` con `search_breaches`, `get_breach`, `get_regional_stats`) y receptor cifrado (`/api/aviso`) sobre Cloudflare Workers + KV.

## Desarrollo local

Requiere Node.js 20+ (probado con Node 26 LTS).

```bash
npm install
npm run verify   # valida todas las fichas de data/brechas/*.json
npm run check    # verificación de tipos con astro check
npm run dev      # servidor de desarrollo en http://localhost:4321
npm run build    # valida datos y compila el sitio estático en dist/
npm run monitor  # consulta noticias y avisos recientes de brechas en Sudamérica
```

## Monitor de brechas (Sudamérica)

Para detectar nuevos incidentes o actualizaciones de fichas ya publicadas:

```bash
npm run monitor                               # últimos 14 días, toda Sudamérica
npm run monitor -- --days 7 --country AR,BR   # últimos 7 días, solo AR y BR
npm run monitor -- --publish-github           # actualiza el Issue en GitHub vía REST API (GITHUB_TOKEN)
npm run monitor -- --publish-forgejo          # actualiza el Issue en Forgejo vía REST API (FORGEJO_URL/TOKEN/REPO)
```

El script consulta prensa regional, reguladores/CERTs, observatorios de derechos digitales y medios globales (38 fuentes públicas), guarda el resumen en `monitor/latest.md` y datos estructurados en `monitor/latest.json` (ignorados por Git).

Para ejecutarlo automáticamente a diario a las `12:00 UTC` y mantener actualizado el Issue **«Radar de brechas — Sudamérica»** (etiqueta `monitor`), incluye workflows listos tanto para **Forgejo Actions** ([`.forgejo/workflows/monitor-breaches.yml`](.forgejo/workflows/monitor-breaches.yml), con sincronización opcional hacia GitHub mediante `PUBLIC_GITHUB_TOKEN`) como para **GitHub Actions** ([`.github/workflows/monitor-breaches.yml`](.github/workflows/monitor-breaches.yml)), y también puede correrse desde cualquier cron externo (por ejemplo, un contenedor `node:22-alpine`) usando `--publish-github`.

Además, Forgejo Actions incluye dos formularios web (`workflow_dispatch`):
- [`.forgejo/workflows/publish-breach.yml`](.forgejo/workflows/publish-breach.yml) (`scripts/publish-breach.mjs`): publica una nueva ficha a partir de URLs HTTPS directas (extrae título, medio, fecha y clasificación), valida el sitio completo, commitea, sincroniza GitHub + Forgejo y despliega en Cloudflare Workers.
- [`.forgejo/workflows/update-breach.yml`](.forgejo/workflows/update-breach.yml) (`scripts/update-breach.mjs`): actualiza cualquier campo de una ficha ya existente sin exigir una nueva URL (cambio de estado/riesgo, respuesta oficial, resumen, detalle con soporte de anexado `+ `, ajustes incrementales de `exposedData` con `+`/`-`, corrección de entidad/país/sector/fechas, alta/baja de fuentes con enriquecimiento opcional `autoEnrich=true`, limpieza de campos opcionales con `clear=` y renombrado con `newId=`), valida el sitio, sincroniza GitHub + Forgejo y despliega en Cloudflare Workers.

## Despliegue

### Sitio estático (gratis en Cloudflare Pages, Vercel, Netlify o GitHub Pages)
- **Comando de compilación:** `npm run build`
- **Directorio de salida:** `dist`
- **Variable opcional:** `SITE_URL=https://radarbrechas.com.ar`

### Con Worker de Cloudflare (habilita `/mcp` y `/api/aviso`)
1. Generá tu propio par de claves RSA-OAEP antes de ir a producción:
   ```bash
   npm run keygen
   ```
   Esto actualiza `src/data/tip-public-key.json` y crea `private-key.pem` (guardalo fuera del repo en un gestor cifrado). Para descifrar un paquete individual fuera de línea usá `npm run decrypt-aviso -- <archivo> --key private-key.pem`.
2. Compilá el sitio estático con `npm run build`.
3. Configurá tu KV namespace en `worker/wrangler.toml` y desplegá con `npx wrangler deploy -c worker/wrangler.toml`.
4. **Digest diario y gestión del buzón cifrado (`AVISOS_KV`):**
   - [`.forgejo/workflows/digest-avisos.yml`](.forgejo/workflows/digest-avisos.yml) (`npm run avisos-digest`) revisa `AVISOS_KV` a diario a las `12:15 UTC` (solo en el repositorio privado de Forgejo) y crea/actualiza un Issue privado con las claves opacas pendientes y sus vencimientos (sin contenido ni metadatos del remitente). Cuando se vacían los avisos, el Issue se cierra automáticamente.
   - Para listar, descargar, descifrar localmente con `private-key.pem` y limpiar avisos procesados de `AVISOS_KV`:
     ```bash
     npm run pull-avisos -- --list
     npm run pull-avisos -- --key private-key.pem
     npm run pull-avisos -- --key private-key.pem --delete
     npm run pull-avisos -- --delete-key aviso:<hash>
     ```

## Colaborar

Leé [CONTRIBUTING.md](CONTRIBUTING.md) para agregar un incidente público o corregir una ficha mediante *Pull Request*.

## Licencia

Código y estructura bajo licencia [MIT](LICENSE). Radar Brechas nunca aloja datos filtrados ni enlaza repositorios clandestinos.
