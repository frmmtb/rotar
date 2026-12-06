# Resultados del benchmark

Medido el 6 de diciembre de 2026 (11:15) sobre el main con el núcleo de Nicolás: Postgres 16 + app FastAPI,
con **40 peticiones por segundo de tráfico real** a `/productos` durante toda la rotación.
3 corridas por estrategia. Se reporta la mediana.

| Estrategia | Errores que vieron los usuarios | Segundos de caída | Exposición (detección → clave filtrada muerta) | Pasos humanos | Rollback si algo falla |
| --- | --- | --- | --- | --- | --- |
| GitGuardian: revocar en un clic y después cambiar la clave (revocar primero) | 60 (22,9%) | 28,1 s* | 0,23 s | 3 | No aplica |
| Cambio en el lugar (AWS single user, roles estáticos de Vault, scripts) | 8 (3,9%) | 2,1 s | 0,24 s | 1 | No |
| AWS Secrets Manager, usuarios alternados | 0 (0%) | 0 s | **nunca: la clave filtrada sigue viva** (3/3) | 0 | No aplica |
| **Rotar** | **0 (0%)** | **0 s** | **0,45 s** | **0** | **10/10 consistentes** |

\* Con una persona que reacciona en 30 s. En la realidad, el 40% de las organizaciones tarda
semanas o más en revocar una API key (GitGuardian), así que la caída real es mucho mayor.

**De punta a punta con `rotar watch`** (hora del commit con la clave → clave muerta): ~1,2 s.

## Rotar vs. la competencia

![Rotar vs. las estrategias que se usan hoy](competencia.png)

Se regenera con `pip install -e ".[bench]" && python -m bench.competencia` a partir de `bench/results.json`.
Todo medido. Se emula la estrategia de cada competidor, no su producto. AWS "usuarios alternados" se emuló en su
mejor caso (rotando en el instante de la detección): según la documentación de AWS, después de rotar las dos
credenciales siguen válidas, así que la filtrada no muere hasta la próxima rotación programada.

## Rollback (fallos inyectados)

| Fallo inyectado | Resultado |
| --- | --- |
| La verificación de la credencial nueva falla | 5/5 corridas: app sana con la clave vieja y la nueva desactivada |
| Un segundo consumidor falla al escribir | 5/5 corridas: app sana con la clave vieja y la nueva desactivada |

Al medir se encontró y corrigió un bug (PR #2): el rollback dejaba el `.env` con la contraseña vacía
porque Postgres no devuelve contraseñas. Antes del arreglo, 0/10; después, 10/10.
Test de regresión: `tests/test_rollback_secreto_vacio.py`.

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
