# Cómo contribuir a Radar Brechas

Cada incidente vive como un archivo JSON independiente dentro de `data/brechas/<id>.json`.

## Reglas editoriales obligatorias

1. **Solo incidentes públicos y verificables:** toda ficha debe incluir al menos una fuente pública por HTTPS apuntando a la **URL directa del artículo o comunicado** (no a la portada/raíz del sitio). El validador rechaza enlaces genéricos a la raíz.
2. **Prohibido enlazar filtraciones:** nunca incluyas datos personales de víctimas, muestras, enlaces a foros clandestinos, canales de Telegram de dumps ni dominios `.onion`. El script `npm run verify` rechaza automáticamente esos enlaces.
3. **Precisión en el estado:** usá `confirmado`, `en-investigacion` o `reivindicado` según la evidencia disponible.

## Paso a paso para sumar una ficha

1. Creá un archivo en `data/brechas/<pais>-<entidad>-<anio>.json` (por ejemplo `ar-ejemplo-2026.json`). El campo `id` debe coincidir exactamente con el nombre del archivo sin `.json`.
2. Completá los campos definidos en `src/lib/types.ts`.
3. Ejecutá:
   ```bash
   npm run verify
   npm run check
   npm run build
   ```
4. Abrí un *Pull Request* describiendo las fuentes consultadas.
