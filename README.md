# Brechas Sur

Registro ciudadano abierto de brechas de seguridad y filtraciones de datos personales en **Argentina y Sudamérica**. Inspirado en [brechas.es](https://brechas.es) y diseñado desde el primer día como proyecto multipaís, estático-primero y colaborativo mediante Git.

## Qué incluye

- **Portada con mapa interactivo de Sudamérica:** intensidad por país, buscador inmediato y métricas clave.
- **Registro con filtros avanzados (`/brechas/`):** búsqueda instantánea y filtros por país (`AR`, `BR`, `CL`, `CO`, `PE`, `UY`, `PY`, `EC`, `BO`, `REG`), riesgo, año, sector, tipo de dato expuesto y tipo de entidad, sincronizados con la URL.
- **Fichas detalladas (`/brecha/[id]/`):** resumen, alcance, vector de ataque, respuesta oficial, pasos de autoprotección, regulador nacional y fuentes públicas verificadas.
- **Vista de cadena de suministro (`/proveedores/`):** seguimiento específico de brechas vía terceros (proveedores de nube, software municipal/sanitario, PSTI financieros).
- **Estadísticas y marco legal (`/estadisticas/`):** distribución por país, sector, vector y datos + tabla comparativa de autoridades (AAIP, ANPD, ANCI, SIC, URCDP, SPDP, etc.) y CERTs regionales.
- **Guías de acción ciudadana (`/guias/`):** pasos prácticos por tipo de dato comprometido (DNI/CPF/RUT, biométricos, salud, banca/Pix/CBU, credenciales, fiscales).
- **Mis entidades (`/mis-entidades/`):** lista de seguimiento 100% local en `localStorage`, sin cuentas ni rastreadores.
- **Datos abiertos y sindicación:** `/datos/brechas.json`, `/datos/brechas.csv`, `/rss.xml` y `/sitemap.xml`.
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
```

## Despliegue

### Sitio estático (gratis en Cloudflare Pages, Vercel, Netlify o GitHub Pages)
- **Comando de compilación:** `npm run build`
- **Directorio de salida:** `dist`
- **Variable opcional:** `SITE_URL=https://tu-dominio.org`

### Con Worker de Cloudflare (habilita `/mcp` y `/api/aviso`)
1. Generá tu propio par de claves RSA-OAEP antes de ir a producción:
   ```bash
   npm run keygen
   ```
   Esto actualiza `src/data/tip-public-key.json` y crea `private-key.pem` (guardalo fuera del repo en un gestor cifrado).
2. Compilá el sitio estático con `npm run build`.
3. Configurá tu KV namespace en `worker/wrangler.toml` y desplegá con `npx wrangler deploy -c worker/wrangler.toml`.

## Colaborar

Leé [CONTRIBUTING.md](CONTRIBUTING.md) para agregar un incidente público o corregir una ficha mediante *Pull Request*.

## Licencia

Código y estructura bajo licencia [MIT](LICENSE). Brechas Sur nunca aloja datos filtrados ni enlaza repositorios clandestinos.
