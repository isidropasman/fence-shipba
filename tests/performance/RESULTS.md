# Benchmark local de Immune

Para repetirlo desde la raíz, ejecutá `pnpm --filter @immune/performance bench`. El comando vuelve a generar este archivo.

v22.23.4 · darwin · 25.5.0 · arm64 · Apple M5 · 10 CPU lógicas · 24.0 GiB RAM

Dos procesos Express idénticos, en serie. Primero el control y después el preload ESM. Cada uno recibe 5.000 requests de calentamiento y 40.000 medidos con 16 conexiones HTTP keep-alive en loopback, sin pipelining. GET /users/:id?mode=public devuelve JSON. Cada conexión usa un ID de sesión estable. Con Immune se carga un bundle firmado con 50 reglas GET, 10 rutas aplicables y una condición de query que no bloquea. Se ejecutan los hooks de request e identidad sin perfil conductual.

| Variante | p50 ms | p95 ms | p99 ms | req/s | RSS final MiB | CPU µs/req |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Express | 0.473 | 0.951 | 1.096 | 30290 | 126.8 | 38.83 |
| Express + Immune | 0.652 | 1.445 | 1.913 | 20471 | 174.1 | 63.63 |

La diferencia de p99 fue de 0.817 ms. La CPU es la suma de tiempo de usuario y sistema del servidor. El RSS corresponde al proceso completo al final de la muestra.

El receptor HTTP local contó 86 lotes y 11369475 bytes de telemetría durante la ventana medida. El agente registró 0 descartes. El intervalo de envío fue de 10 ms. El costo de exportar está incluido en la variante protegida.

Microbenchmark de evaluate() con las mismas 50 reglas, 20.000 iteraciones de calentamiento y 100.000 medidas con performance.now(). Los percentiles p50, p95 y p99 fueron 3.042 / 3.209 / 3.833 µs, respectivamente.

Una corrida en una máquina compartida. El cliente y el plano de control de prueba comparten proceso. Las cifras incluyen la competencia local por CPU y no estiman latencia de red externa.
