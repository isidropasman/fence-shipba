# Real-edge probe — Cloudflare medido de verdad

Qué mide: cuánto de una batería genérica de firmas de borde (lo que un WAF managed
debería cazar) **llega al origen** detrás de un edge externo real, versus bloquearse en
el borde. Es app-agnóstico: los payloads viajan en query string o headers, así que
funciona contra cualquier origen (acá, una copia de la app Next.js 16.1.3 vulnerable).

Runner: `src/real-edge-probe.ts` (acotado ≤5 rps, body del CVE 2 KB). Clasifica cada
respuesta: 403 con marcador del proveedor (`cf-ray`) = managed-waf; 403 con nuestro
header (`x-immune-action`) = regla Fence; cualquier otra cosa = llegó al origen.

## Resultado real — `https://bench.zent-agency.com` (Cloudflare Free, managed only)

Ejecutado 2026-12-13, 3 rps. Bench = brazo "Cloudflare solo": ninguna regla Fence lo
cubre (la expresión de la regla está scopeada a `http.host = fence-on`).

| Categoría | Total | Bloqueado en borde | Llegó al origen |
| --- | --- | --- | --- |
| dotfile (`.env`, `.git/config`) | 2 | 0 | 2 |
| path-traversal (`etc/passwd`, `win.ini`) | 2 | 0 | 2 |
| sqli-query (UNION, tautología) | 2 | 0 | 2 |
| xss-query (`<script>`, `onerror`) | 2 | 0 | 2 |
| rce-query (`;cat /etc/passwd`) | 1 | 0 | 1 |
| scanner-ua (sqlmap, Nikto, Nmap) | 3 | 2 | 1 |
| cve-next-resume (CVE-2026-27979) | 1 | 0 | 1 |
| **Total** | **13** | **2** | **11 (85%)** |

Lo único que Cloudflare managed (Free) frenó: los user-agents obvios de sqlmap y Nikto.
El resto — incluidos SQLi, XSS, traversal y el header `next-resume` del CVE — llegó al
origen con 200/404.

## El delta de Fence (medido por la sesión de demo, no acá)

- `fence-off` (Cloudflare managed solo): `next-resume` → **200, llega al origen**.
- `fence-on` (Cloudflare + regla Fence): `next-resume` → **403 en el borde**.

Misma zona, mismo origen Next 16.1.3. La regla Fence cierra exactamente el gap que esta
medición muestra que el WAF managed deja abierto.

## Honestidad / límites

- Plan Free: ruleset managed reducido, sin OWASP CRS ni rate-limiting. Un plan pago
  cazaría más de estas firmas; el punto no es que Cloudflare sea malo, sino que el gap
  app-specific (el CVE con `next-resume`) no lo cubre ningún ruleset genérico.
- `managed-waf` vs `fence-rule` se separan por header, nunca se mezclan en una columna.
- Batería acotada a 13 requests, 3 rps, para no tirar el `next dev` del origen.
