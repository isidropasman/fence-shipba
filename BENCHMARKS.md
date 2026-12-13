# Benchmarks

**Origen de los números:** todo lo que sigue fue producido por los agentes que construyeron el producto, sobre cargas sintéticas, y está copiado de `tests/performance/RESULTS.md` y `tests/behavioral/RESULTS.md`. **No los re-ejecuté** en la revisión del 2026-12-13: el benchmark recompila `@immune/node` (cuyo `dist` usa el proceso vivo de :4202) y compite por CPU con el stack compartido y las suites en curso, así que el resultado no hubiera sido comparable. Tratarlos como indicativos, no como mediciones independientes.

Sí corrí `pnpm --filter @immune/behavioral test` (2/2 pasan); eso valida propiedades del evaluador, no regenera las cifras.

## Overhead del agente (tests/performance/RESULTS.md)

Reproducir: `pnpm --filter @immune/performance bench` (regenera el archivo).

Entorno declarado por el archivo: Node v22.23.4 · darwin arm64 · Apple M5 · 10 CPU lógicas · 24 GiB.

Dos procesos Express idénticos, en serie; 5.000 requests de calentamiento y 40.000 medidos, 16 conexiones keep-alive en loopback. Con Immune: preload ESM, bundle firmado con 50 reglas, hooks de request e identidad, sin perfil conductual.

| Variante | p50 ms | p95 ms | p99 ms | req/s | RSS final MiB | CPU µs/req |
|---|---:|---:|---:|---:|---:|---:|
| Express | 0.473 | 0.951 | 1.096 | 30290 | 126.8 | 38.83 |
| Express + Immune | 0.652 | 1.445 | 1.913 | 20471 | 174.1 | 63.63 |

- Diferencia de p99: 0.817 ms. Throughput: −32 % en este escenario (30290 → 20471 req/s).
- Microbenchmark de `evaluate()` (50 reglas, 100.000 iteraciones): p50/p95/p99 = 3.042 / 3.209 / 3.833 µs.
- Telemetría durante la ventana: 86 lotes, 11.369.475 bytes, 0 descartes.

Limitaciones que el propio archivo declara: una sola corrida, máquina compartida, cliente y control plane de prueba en el mismo proceso, sin latencia de red externa.

## Detección conductual (tests/behavioral/RESULTS.md)

Reproducir: `pnpm --filter @immune/behavioral evaluate`.

Tráfico SaaS **sintético**, seed 817, 30 días. Entrenamiento 1–23 ene 2026 (51.475 eventos, 4.140 sesiones); holdout 24–30 ene (17.424 eventos).

| Detector | Sesiones maliciosas detectadas | Legítimas marcadas | Legítimas nuevas marcadas |
|---|---:|---:|---:|
| Riesgo de sesión alto | 69/70 (98,57 %) | 0/1260 (0,00 %) | 0/129 (0,00 %) |
| Más de 15 requests en 60 s | 63/70 (90,00 %) | 236/1260 (18,73 %) | 0/129 (0,00 %) |

El generador del tráfico malicioso y el detector fueron escritos por el mismo workstream: el 98,57 % mide ese escenario (enumeración rápida y export por contadores, a menudo fuera de horario) y nada más. Ataques lentos, otros roles y tráfico real de producción: sin evaluar.
