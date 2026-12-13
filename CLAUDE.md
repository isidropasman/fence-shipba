# Immune — autonomous adaptive application security

Spec completa: `docs/SPEC.md`. Contratos entre paquetes: `docs/architecture/CONTRACTS.md` (leer antes de tocar nada).

## Stack
- pnpm workspaces, TypeScript strict, Node >= 20 (dev en 22). ESM. Los paquetes exportan fuente TS (`main: ./src/index.ts`); apps corren con `tsx`. Sólo `@immune/node` (packages/node-agent) se buildea a dist (CJS + ESM) porque se publica.
- Postgres 16 + Redis 7 por `docker compose` (puertos 55480 / 56380). Drizzle ORM + migraciones SQL en `infrastructure/migrations`.
- Fastify (control-plane :4100), Next.js App Router (dashboard :4000), Vitest, Biome, zod 3.

## Comandos
- `pnpm install` · `pnpm infra:up` · `pnpm typecheck` · `pnpm test` · `pnpm lint`
- Un paquete: `pnpm --filter @immune/<pkg> test|typecheck`

## Reglas
- Sin `any` (usar `unknown` + guards). Errores de dominio como `Result` (`{ok:true,value}|{ok:false,error}`), `throw` sólo para errores de programación. En bordes con libs que tiran: try/catch ahí y convertir a Result.
- Imports explícitos, sin barrels que oculten la fuente. Sin comentarios de QUÉ; sólo POR QUÉ cuando hay invariante no obvia.
- Validar (zod) sólo en bordes: HTTP, bundles recibidos, logs importados, output de LLM, APIs externas.
- Tests contra Postgres/Redis reales, nunca mock de DB. Sin `console.log` (usar el logger del paquete).
- Nada de resultados hardcodeados de demo ni métricas inventadas. Si falta una credencial externa: contrato + adapter local claramente etiquetado (`*.local-adapter.ts`) + doc de cómo activar el real.
- Ningún output de LLM se ejecuta ni se enforcea directo: siempre pasa por `validatePolicyStatic` + lifecycle + autorización.
- Tenant isolation: toda query lleva `tenant_id`; ningún endpoint devuelve recursos de otro tenant (404, no 403).
