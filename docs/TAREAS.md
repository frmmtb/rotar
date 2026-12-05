# Tareas por persona

Ya funciona (5-dic, 19:55): rotación de punta a punta con Postgres + `.env`, recarga en caliente,
rollback, benchmark y borrador de reporte. Ahora se completa y se pule.

## Martín (MaRetamal) · entorno demo, Postgres y despliegue
- [x] `demo/docker-compose.yml`, `demo/db/init.sql`, app tienda con recarga en caliente
- [x] `rotar/rotators/postgres.py` (usuarios alternados) y `rotar/deploy.py`, `rotar/health.py`
- [ ] Levantar `docker compose` en su máquina y confirmar `curl localhost:8000/health`
- [ ] `rotar/rotators/mockapi.py` + servicio `demo/mockapi/` como segunda credencial
- [ ] Demo que arranque con un solo comando (`make demo` o script)

## Diego · detección, ataque y benchmarks
- [x] `rotar/detect.py` con reglas regex y `demo/attacker.py`
- [x] `bench/run.py` y `bench/rollback.py` con resultados en `bench/RESULTADOS.md`
- [ ] `rotar watch <repo>`: commit nuevo → incidente → rotación automática
- [ ] Integrar gitleaks como plan A
- [ ] Revisar que ningún log tenga secretos

## Nicolás · orquestador, rollback y CLI
- [x] `rotar/orchestrator.py` con rollback básico y `rotar/cli.py`
- [x] Mover el rollback a `rotar/rollback.py` registrando cada paso
- [x] Retomar un incidente si el proceso se cae a la mitad
- [x] Rollback de GitHub Actions: como GitHub no deja leer el secreto viejo, el motor de
  rollback reescribe la credencial vieja desde el orquestador si el snapshot no alcanza

## Joaquín · consumidores, dashboard, reporte y pitch
- [x] `rotar/updaters/env_file.py`, `rotar/updaters/github.py`, `rotar/report.py`
- [ ] Repo de prueba `rotar-demo-tienda` y activar el consumidor de GitHub en `rotar.yaml`
- [ ] Dashboard con línea de tiempo y contador de exposición
- [ ] Pitch de 90 s y video de respaldo
