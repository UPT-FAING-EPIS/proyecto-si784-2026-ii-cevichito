# Reporte de telemetría de utilización

**Fecha del corte:** 30 de noviembre de 2026 · **Periodo:** últimos 30 días · **Fuente:** dashboard
de uso de la aplicación publicada (<https://sast-studio.onrender.com/uso>), visible solo para
los administradores definidos en `ADMIN_EMAILS`.

![Dashboard de uso del producto](dashboard-uso-2026-11-30.png)

## Cómo se recoge la telemetría

No se usa ningún servicio externo de analítica ni se rastrea al usuario en el navegador. Las
métricas se calculan en el servidor a partir de los datos que la aplicación ya guarda para
funcionar (escaneos, hallazgos, issues e intentos de retos), con
`api/services/usage_service.py`, y se muestran en la página `/uso` (`web/src/pages/Usage.tsx`).
Además, Render vigila `/healthz` y `/readyz`, y la API escribe un log JSON por petición con su
duración.

| Métrica | Cómo se calcula |
|---|---|
| Usuarios activos | Usuarios distintos que lanzaron un escaneo o un intento de reto en el periodo |
| Escaneos y % fallidos | Escaneos creados en el periodo y proporción que terminó con error |
| Hallazgos encontrados / corregidos | Ocurrencias detectadas e issues que pasaron a corregidos en el periodo |
| Retos superados | Intentos de reto cuyo veredicto fue «superado» |
| Tiempo de escaneo | Mediana y percentil 95 de la duración (desde que empieza hasta que termina) |

## Resultados del periodo

| Indicador | Valor |
|---|---:|
| Usuarios activos | 2 (2 nuevos) |
| Proyectos | 2 |
| Escaneos | 21 |
| Escaneos fallidos | 2 (9,5 %) |
| Hallazgos encontrados | 271 |
| Hallazgos corregidos | 84 (31 %) |
| Retos: intentos / superados | 3 / 2 (67 %) |
| Tiempo de escaneo, mediana | 10,63 s |
| Tiempo de escaneo, p95 | 14,32 s |

**Escaneos por estado:** 19 terminados y 2 fallidos.

**Escaneos por origen:**

| Origen | Escaneos |
|---|---:|
| Retos de corrección | 13 |
| Repositorio de GitHub | 4 |
| Código pegado | 4 |

**Reglas que más saltan:**

| Regla | Hallazgos |
|---|---:|
| `generic/hardcoded-secret` | 71 |
| `multi/xss` | 42 |
| `py/command-injection` | 20 |
| `py/security-misconfiguration` | 19 |
| `py/path-traversal` | 17 |
| `py/insecure-deserialization` | 16 |
| `py/sql-injection` | 15 |
| `py/weak-hash` | 15 |

**Retos:**

| Reto | Intentos | Superados |
|---|---:|---:|
| Inicio de sesión con inyección SQL | 1 | 1 |
| Ping con inyección de comandos | 1 | 1 |
| Saludo con Cross-Site Scripting | 1 | 0 |
| Descarga de archivos con path traversal | 0 | 0 |
| Contraseñas guardadas con MD5 | 0 | 0 |
| Token de la pasarela escrito en el código | 0 | 0 |
| Calculadora con eval | 0 | 0 |
| Preferencias guardadas con pickle | 0 | 0 |

## Análisis

- **Rendimiento:** la mediana de 10,6 s y el p95 de 14,3 s están dentro de lo esperado para el
  plan gratis de Render (0,1 CPU). Ningún escaneo se acercó al límite de 300 s.
- **Fiabilidad:** 2 de 21 escaneos fallaron (9,5 %). Es la métrica que más conviene vigilar con
  más usuarios; el detalle de cada fallo está en el log de Render (`scan.finish` con `error_code`).
- **Uso de la propuesta didáctica:** el 62 % de los escaneos (13 de 21) vienen de los retos, es
  decir, de usuarios corrigiendo código y comprobando la corrección, que es el objetivo del
  producto. Se corrigió el 31 % de los hallazgos encontrados.
- **Qué fallos aparecen más:** los secretos escritos en el código y el XSS concentran el 42 % de
  los hallazgos. Son buenos candidatos para reforzar las explicaciones y los retos.
- **Retos:** de 8 retos, solo 3 se intentaron. Para la prueba con usuarios conviene pedir que
  completen al menos 2 retos distintos, para tener datos de todos.

## Limitaciones

Este corte refleja la **línea base antes de la prueba con usuarios**: 2 usuarios activos, que
corresponden a las pruebas del propio equipo. El reporte se actualizará con el mismo dashboard al
terminar la campaña con los 50 usuarios (semanas 2 a 4), y se comparará con esta línea base.
