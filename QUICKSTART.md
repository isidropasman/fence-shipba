# Cómo probar que Fence funciona (guía rápida)

Guía para alguien que entra al repo por primera vez: cómo levantar todo local y verificar que el producto funciona, con evidencia verificable en cada paso.

## Setup — una vez, ~5 minutos

Requisitos: Node ≥ 20.11, pnpm 10, Docker corriendo.

```bash
git clone https://github.com/isidropasman/fence-shipba && cd fence-shipba
pnpm install
./scripts/dev.sh                        # Terminal 1: Postgres + Redis + migraciones + seed + control plane (:4100)
pnpm --filter @immune/demo-app start    # Terminal 2: la app demo en dos instancias
```

La demo arranca **la misma aplicación dos veces**: `:4201` **sin** Fence y `:4202` **con el agente de Fence** inyectado en el proceso (`--require @immune/node/register`). El seed escribe credenciales en `.env.generated` (no exponer). Chequeo rápido:

```bash
curl localhost:4100/healthz                     # → {"status":"ok"}
curl localhost:4212/__demo/status               # → immune.loaded: true
```

## Prueba 1 — el pipeline completo, automatizado (1 comando)

```bash
pnpm --filter @immune/tests-e2e exec vitest run demo-a.test.ts
```

El test ingesta un advisory real de seguridad (prototype pollution en `lodash@4.17.11`, severidad crítica) y verifica en 10 pasos:

1. El advisory queda registrado en el control plane.
2. El componente afectado aparece en el **inventario runtime** de la app (reportado por el agente).
3. Se crea la **exposición** (paquete vulnerable + app afectada).
4. Se **genera la política** de mitigación (deny de claves `__proto__/constructor/prototype` en `PUT /settings`).
5. La política pasa la **validación estática**.
6. Se **aprueba y distribuye firmada** al agente (lifecycle con binding de hash).
7. **El exploit devuelve 403 en la instancia protegida y se reproduce en la sin protección.**
8. El tráfico legítimo sigue funcionando (cero falsos positivos).
9. Queda el incidente registrado.
10. El contexto de remediación nombra el upgrade del paquete.

Si los 10 pasan, está probado el ciclo completo: **advisory nuevo → política validada y aprobada → bloqueo automático, sin tocar el código de la aplicación.**

## Prueba 2 — el ataque con tus propias manos (curl)

Mismo payload, misma app, con y sin Fence:

```bash
# Identidad de prueba (roles accountant|admin|support|viewer × tenants acme|globex)
TOKEN=$(curl -s -X POST localhost:4201/login -H 'content-type: application/json' \
  -d '{"email":"admin@acme.test","password":"ledgerly-demo"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

# Ataque contra la instancia SIN Fence
curl -s -X PUT localhost:4201/settings -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"constructor":{"prototype":{"ledgerlyDemoMarker":true}}}'
curl -s localhost:4211/__demo/status | python3 -c 'import sys,json;print("polluted:", json.load(sys.stdin)["marker"]["polluted"])'
# → polluted: True   ← el exploit contaminó el prototipo global del proceso

# Lo mismo contra la instancia CON Fence, con la política activa (el test de la Prueba 1 la activa):
# → HTTP 403 {"error":"request_blocked"}  y polluted: False
```

El A/B en una imagen: mismo ataque, misma app — sin Fence modifica el prototipo global del proceso; con Fence el agente corta la request antes de que llegue al código de la app.

Nota: el test de la Prueba 1 revoca la política al terminar (limpieza). Para repetir el bloqueo manual, re-activala con `POST /v1/policies` → `validate` → `submit` → `approve` → `enforce` (ver `docs/architecture/API.md`).

## Prueba 3 — demo en vivo con una vulnerabilidad real y reciente

**CVE-2026-27979** (Next.js 16.0.1–16.1.6, fix en 16.1.7): un `POST` con header `next-resume: 1` hace que el server bufferice el body completo sin aplicar `maxPostponedStateSize` → DoS por agotamiento de memoria.

Lab en `~/cve-2026-27979-lab`: la misma app Next.js 16.1.6 corriendo dos veces (`:3201` sin Fence, `:3202` con el agente y la política `deny POST` con header `next-resume` + body > 1 MB):

```
SIN Fence:    POST + next-resume → 200, el server bufferiza y procesa el body   (1.55 s)
CON Fence:    POST + next-resume → 403 en 0.003 s, el body nunca se bufferiza
```

Para replicar:

```bash
cd ~/cve-2026-27979-lab
head -c 2097152 /dev/zero > /tmp/body2mb.bin
curl -s -o /dev/null -w "%{http_code} en %{time_total}s\n" -X POST http://127.0.0.1:3202/ \
  -H 'next-resume: 1' --data-binary @/tmp/body2mb.bin --max-time 20   # → 403 en 0.003s
curl -s -o /dev/null -w "%{http_code} en %{time_total}s\n" -X POST http://127.0.0.1:3201/ \
  -H 'next-resume: 1' --data-binary @/tmp/body2mb.bin --max-time 20   # → 200 en 1.5s
```

La política se crea con el pipeline completo del control plane: ingesta del advisory (`GHSA-h27x-g6w4-24gq`), match con el inventario (`next 16.1.6`, presencia **runtime**), propuesta, validación, aprobación con binding de hash y enforce.

En Vercel están desplegados dos proyectos idénticos para atacar en vivo: `fence-dos-lab-open` (sin protección) y `fence-dos-lab` (con la regla `deny POST` + `next-resume` emitida por el control plane al firewall del proyecto vía integración Vercel).

## La evidencia más dura (corrida completa)

Mismo experimento contra **CVE-2026-126187** (RCE no autenticado en React Server Components, CVSS v4.0 9.5, publicado 2026-11-11), app vulnerable desplegada en Vercel:

| Escenario | Resultado |
|---|---|
| Sin protección | **RCE** — ejecución de comandos en el runtime de Vercel (`uid=993(sbx_user1051)`) |
| WAF básico genérico (blocklist de rutas + scanners + CRS) | **RCE igual** — el firewall estático no ve el vector |
| WAF + Fence | **Exploit bloqueado con 403 en el primer request**, tráfico legítimo intacto |

Detalle completo de la corrida (identificadores reales de políticas, approvals y reglas, y los outputs literales): `RED_TEAM_EVIDENCE.md`.

## En 30 segundos (resumen para presentar)

> Levanto una app vulnerable dos veces, idéntica. Ataco las dos. Sin Fence, el exploit entra y el proceso queda comprometido. Con Fence, el mismo exploit recibe un 403 en milisegundos: el control plane detectó la vulnerabilidad, generó la política, la validó, yo la aprobé, y el agente la está aplicando — sin patchear la app, sin redeploy, sin downtime.
