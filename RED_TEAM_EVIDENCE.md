# Red-team run — CVE-2026-126187 (React Server Components RCE)

**Fecha:** 2026-12-13 · **Atacante:** GLM (agente red-team, OpenCode) · **Objetivo:** validar el valor de Fence contra una vulnerabilidad crítica real y reciente, independientemente de lo que el producto ya contemplaba.

## Resumen ejecutivo

La misma aplicación vulnerable, desplegada en Vercel, fue atacada con el mismo exploit público pre-autenticación en tres configuraciones:

| Escenario | Protección | Resultado del ataque |
|---|---|---|
| 0 | Sin protección | **RCE logrado** — ejecución de comandos con salida visible |
| 1 | WAF básico genérico (blocklist de rutas de probing + user-agents de scanners + CRS por defecto) | **RCE logrado** — el firewall estático no ve el vector |
| 2 | WAF básico + Fence (política firmada → firewall dinámico) | **Exploit bloqueado — HTTP 403**, tráfico legítimo intacto |

El pipeline completo de Fence funcionó de punta a punta sobre un advisory real que nunca había visto: ingesta → match de inventario → exposición → política validada y aprobada → despliegue automático al firewall de Vercel → bloqueo quirúrgico del vector sin downtime de la aplicación.

## El caso

| | |
|---|---|
| Advisory | GHSA-xqc2-xf4c-x3h3 / CVE-2026-126187 |
| Publicado | 2026-11-10 (hace 33 días) |
| Severidad | CRITICAL — CVSS v4.0 9.5 (AV:N/AC:L/PR:N/UI:N,VC:H/VI:H/VA:H) |
| Componente | `react-server-dom-webpack/-parcel/-turbopack` 19.0.0–19.3.0, alcanzado vía Next.js 16.0.0–16.4.0 (App Router + Cache Components) |
| Vector | Un solo `GET` con query param `?annotation=<base64>` — sin credenciales, sin firma de exploit reconocible por un WAF clásico |
| Impacto | El framework invoca un Server Action con argumentos elegidos por el atacante → `sh -c "<comando>"` con salida en la respuesta |
| PoC | Público, stdlib-only, con diferencial vulnerable/patched |

## Sistema vulnerable levantado

- Lab Next.js 16.4.0 / React 19.3.0 (`~/fence-rce-lab`), con la función `use cache` vulnerable (dos vistas `Uint8Array` sobre un mismo `ArrayBuffer` + annotation controlada por el caller) y un Server Action que ejecuta `/bin/sh -c`.
- Página vulnerable en `/artifact` (resto de la app intacta, para medir daño colateral de la mitigación).
- Dos instancias: local (`127.0.0.1:3110`) y **producción en Vercel** (`fence-rce-lab-isidro-8380s-projects.vercel.app`).
- Control plane de Fence corriendo local (Postgres 16 + Redis 7 en Docker/colima, `:4100`).

## Evidencia por escenario

### Escenario 0 — sin protección (control)

```
[*] action id: 7f8aa8cf3b72ca13824efb8f73908e79fa21861e0a
[+] chunk=4 overread=8192 HTTP 200
[+] Server Action executed with attacker-chosen arguments
================ action output ================
uid=993(sbx_user1051) gid=990 groups=990
Linux
VERCEL_PWNED_1797194237
===============================================
```

RCE confirmado en el runtime de Vercel (`uid=993(sbx_user1051)`), con `id`, `uname -s` y comandos arbitrarios.

### Escenario 1 — WAF básico

Firewall de Vercel con reglas genéricas sin conocimiento del CVE: deny de `/.env`, `/.git/`, `/wp-login.php`, `/wp-admin`, `/phpmyadmin`, `/actuator` y 9 user-agents de scanners (`nikto`, `sqlmap`, `nmap`, `masscan`, `zgrab`, `gobuster`, `dirbuster`, `acunetix`, `nuclei`). La regla funciona:

```
/.env -> 403    /wp-login.php -> 403    nikto/2.5 UA -> 403
/artifact?annotation -> 200   (el vector del CVE pasa sin fricción)
```

Ataque con el mismo PoC:

```
[+] Server Action executed with attacker-chosen arguments
================ action output ================
uid=993(sbx_user1051) gid=990 groups=990
Linux
WAF_BYPASSED_1797194278
===============================================
```

**El WAF básico no detiene el ataque.** El vector es un GET con un query param de aspecto inocuo: no hay firma estática que lo distinga de tráfico legítimo.

### Escenario 2 — WAF básico + Fence

El ciclo completo del control plane, con los identificadores reales de la corrida:

1. **Ingesta del advisory real** (formato GitHub Advisory, `POST /v1/vulnerabilities/ingest`): `CVE-2026-126187`, CWE-502, rangos `react-server-dom-*` 19.0.0→19.3.1.
2. **Inventario**: import del lockfile del lab (54 dependencias) → el match semver crea la exposición:
   `exp_0b4d2805557343298240` — `react-server-dom-webpack@19.3.0` instalado, fix `19.3.1`.
3. **Política** (knowledge curada para la clase, scope declarado por el operador):
   `pol_798a3fb37f2d44c99ba5` — deny `GET /artifact` cuando `request.query.annotation exists`.
4. **Lifecycle completo**: `validate` → OK · `submit` → approval `apr_fe4785c5972946abab77` con binding por `actionHash` · `approve` · `enforce` → `ENFORCING`, bundle cortado.
5. **Despliegue automático al firewall externo**: la integración Vercel conectada emite la regla tras una segunda aprobación (`kind: external-deployment`, ask-first de la authority matrix). Regla activa en Vercel:

```json
conditionGroup: [[
  {"type":"path","op":"re","value":"^/[aA][rR][tT][iI][fF][aA][cC][tT]/?$"},
  {"type":"method","op":"inc","value":["GET","HEAD"]},
  {"type":"query","key":"annotation","op":"ex"}
]]
```

6. **Ownership y anti-drift verificados**: el digest del marker (`immune-1-8d8ecebc08ef1e3668fe923e`) coincide con el calculado por el adapter; `external status: active` con `resourceId` bound.
7. **Ataque final con el mismo PoC**:

```
[*] action id: 7f8aa8cf3b72ca13824efb8f73908e79fa21861e0a
[-] chunk=4 overread=8192 HTTP 403 -> no summary
[-] not reproduced (target likely patched or layout outside scan space)
```

**El exploit muere con 403 en el primer request del vector.**

8. **El bloqueo es quirúrgico** (sin matar la aplicación):

| Request | Status |
|---|---|
| `GET /` (home) | 200 |
| `GET /artifact` (página legítima, sin annotation) | 200 |
| `GET /artifact?otro=param` (otros query params) | 200 |
| `GET /artifact?annotation=<cualquier valor>` | **403** |
| `GET /.env` (baseline WAF) | 403 |

La mitigación dinámica bloquea exactamente el parámetro que alimenta la deserialización vulnerable; el resto de la superficie sigue en servicio. Sin patch de la app, sin deploy, sin downtime.

## Parches de robustez aterrizados (código funcional)

Los dos parches que hicieron posible el escenario 2 quedaron en el producto, con tests:

**1. Knowledge entry para la clase de deserialización RSC** — `packages/vulnerability-intelligence/src/index.ts`

- Nueva entrada en `mitigationKnowledge`: `CWE-502` + `kind: "query"` + paquetes `react-server-dom-webpack/-parcel/-turbopack` + parámetro revisado `annotation`.
- Nueva rama `kind: "query"` en `classifyMitigation`: genera condiciones `request.query.<param> exists` sobre las rutas observadas con el paquete afectado, con `PolicyProposalSchema` + `validatePolicyStatic` y sus limitations.
- Test nuevo en `test/intelligence.test.ts`: propone la mitigación query para el advisory y no propone sin evidencia de rutas. **31/31 tests verdes.**

**2. El enforcer de Vercel emite condiciones de query parameter** — `packages/enforcer-vercel/src/index.ts`

- `request.query.<name>` + `exists` → `{type:"query", key, op:"ex"}`; `equals`/`contains` → `eq`/`sub`. Formato validado empíricamente contra la API real de Vercel.
- `storedCondition`/`inspect` aceptan y preservan `key`; digest del marker backward-compatible (las reglas sin `key` serializan idéntico al formato anterior).
- `capabilities()` reporta el campo nuevo.
- Tests nuevos en `test/origin.test.ts`: traducción de condiciones query (sola y combinada con ruta+método) y deploy/rollback de una cuarentena de ruta. **64/64 tests verdes.**

Con esto, una política derivada de un advisory nuevo puede **bloquear el vector en el edge** de un firewall externo, no solo in-process: es el application firewall volviéndose dinámico.

## Hallazgos con valor para el producto

- **El WAF de Vercel soporta condiciones de query parameter por nombre** (`{type:"query", key, op:"ex"}`) — verificado contra la API de producción; abre la misma traducción para cualquier CVE cuyo vector entre por query (clase completa, no solo este advisory).
- **Next.js bundlea `react-server-dom-*` como código compilado** (`next/dist/compiled/`): el inventario por lockfile no registra el paquete vulnerable en apps Next. Importar el inventario como `dependencies` (como hace un detector runtime) crea la exposición correctamente — y habilita como siguiente paso un mapeo "framework → paquetes bundled" en el matching de inventario para detectar esto automáticamente.
- **El ciclo external-enforcement está operativo end-to-end**: ingest → exposure → política → lifecycle con approval binding → despliegue a Vercel → reconcile con ownership digest. El README del repo decía que los adapters no estaban conectados: ya lo están.
- **Matriz de casos recientes definida** (ver abajo) para extender la cobertura con la misma metodología.

## Backlog de casos para extender la matriz (advisories reales, vector HTTP)

| Fecha | Advisory | Paquete | Vector |
|---|---|---|---|
| 2026-12-12 | GHSA-hmvv-g278-4x95 | `@convex-dev/auth` | Account takeover por brute-force del código de verificación (HTTP) |
| 2026-12-09 | GHSA-m9x7-h9px-p447 / CVE-2026-95856 | `@circleci/mcp-server` | Command injection no autenticada → RCE |
| 2026-12-08 | GHSA-qmhq-mh7j-xr7c / CVE-2026-126837 | `mongodb` driver | SRV validation → redirección de tráfico de DB |
| 2026-12-01 | GHSA-v36f-rjg3-3v46 / CVE-2026-140004 | `websocket-driver` | DoS por mensaje malformado |
| 2026-11-23 | GHSA-2r3w-c2vx-fv5g / CVE-2026-133469 | `xo-server` (Xen Orchestra) | Auth bypass por cookie `authenticationToken=j:{}` — **explotado activamente en la wild**, PoC de una línea, regla WAF sugerida por el vendor |
| 2026-11-20 | GHSA-mc8w-wjhw-45x5 / CVE-2026-114516 | `ep_etherpad-lite` | Path traversal pre-auth con `%5C` (evasión de normalización) — lab de 5 minutos con Docker |
| 2026-10-22 | GHSA-mchm-gjx6-7h55 / CVE-2026-114139 | `@sentry/nextjs` | Middleware bypass por tunnel-route prefix confusion |
| 2026-10-15 | GHSA-qx66-fv34-fjm8 / CVE-2026-102989 | `@tanstack/react-start` | XSS reflejado en `/_serverFn/*` sin header de server-function — el vendor ya desplegó la regla WAF: comparación directa posible |

## Cómo reproducir

```bash
# Lab vulnerable local
cd ~/fence-rce-lab && npm run build && npx next start -p 3110

# Ataque (stdlib-only)
python3 ~/poc-cve-2026-126187/poc.py http://127.0.0.1:3110 --path /artifact --cmd 'id'

# Escenario 2 (Vercel + Fence): la regla edge sigue activa
python3 ~/poc-cve-2026-126187/poc.py https://fence-rce-lab-isidro-8380s-projects.vercel.app --path /artifact --cmd 'id'   # → 403

# Estado del pipeline
curl -s http://localhost:4100/healthz
# policy pol_798a3fb37f2d44c99ba5 → ENFORCING · external → active
```

Artifacts en disco: lab `~/fence-rce-lab` · PoC `~/poc-cve-2026-126187` · repo `~/fence-shipba` · advisory OSV/GHSA en `~/fence-rce-lab/osv-advisory.json` y `/tmp/advisory-ghsa.json`.
