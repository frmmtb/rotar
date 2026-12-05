# Resultados del benchmark

Medido el 5 de diciembre de 2026 con el entorno demo real: Postgres 16 + app FastAPI,
con **40 peticiones por segundo de tráfico real** a `/productos` durante toda la rotación.
3 corridas por estrategia de la competencia y 5 para Rotar. Se reporta la mediana.

| Estrategia | Errores que vieron los usuarios | Segundos de caída | Exposición (detección → clave filtrada muerta) | Pasos humanos | Rollback si algo falla |
| --- | --- | --- | --- | --- | --- |
| Revocar primero (botón de revocar sin actualizar consumidores) | 59 (22,5%) | 28,1 s* | 0,2 s | 3 | No aplica |
| Cambio en el lugar (script típico: cambiar clave y luego config) | 8 (3,9%) | 2,1 s | 0,2 s | 1 | No |
| **Rotar** | **0 (0%)** | **0 s** | **0,42 s** | **0** | **10/10 consistentes** |

\* Con una persona que reacciona en 30 s. En la realidad, el 40% de las organizaciones tarda
semanas o más en revocar una API key (GitGuardian), así que la caída real es mucho mayor.

## Rollback (fallos inyectados)

| Fallo inyectado | Resultado |
| --- | --- |
| La verificación de la credencial nueva falla | 5/5 corridas: app sana con la clave vieja y la nueva desactivada |
| Un segundo consumidor falla al escribir | 5/5 corridas: app sana con la clave vieja y la nueva desactivada |

## Cómo leerlo (honesto)

- Se emula la **estrategia** de cada enfoque, no el producto de una empresa.
- "Revocar primero" tiene exposición de 0,2 s solo porque alguien aprieta el botón al instante;
  el precio es botar la app hasta que una persona arregla todo.
- Rotar tarda 0,42 s más que eso porque **verifica antes de revocar**: esa es la diferencia
  entre arreglar la filtración y causar un incidente nuevo.

## Reproducir

```bash
export PG_ADMIN_PASSWORD=admin_demo BENCH_HUMAN_DELAY_S=30
python -m bench.run --estrategia todas --repeticiones 3 --rps 40
python -m bench.rollback --repeticiones 5
```
