from datetime import datetime, timezone

from rotar import forensics

T = lambda s: datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
LOG = [
    "2026-12-06 03:18:10.100 UTC 172.18.0.4 app_blue psql LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:20.000 UTC 203.0.113.7 app_blue psql LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:21.000 UTC 203.0.113.7 app_blue psql LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:22.000 UTC 203.0.113.9 otro psql LOG:  connection authorized: user=otro database=tienda",
    "2026-12-06 03:18:40.000 UTC 203.0.113.7 app_blue psql FATAL:  role \"app_blue\" is not permitted to log in",
    "2026-12-06 03:18:41.000 UTC 203.0.113.7 app_blue psql FATAL:  password authentication failed for user \"app_blue\"",
    "2026-12-06 03:18:42.000 UTC 198.51.100.2 app_blue psql FATAL:  password authentication failed for user \"app_blue\"",
    "2026-12-06 03:18:05.000 UTC 203.0.113.7 app_blue psql FATAL:  password authentication failed for user \"app_blue\"",
    "2026-12-06 03:18:14.639 UTC  postgres  LOG:  listening on IPv4 address",
    "2026-12-06 03:18:25.000 UTC 203.0.113.7 app_blue rotar LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:43.000 UTC 203.0.113.7 app_blue rotar FATAL:  role \"app_blue\" is not permitted to log in",
    "2026-12-06 03:18:26.000 UTC 203.0.113.7 app_blue  LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:27.000 UTC 203.0.113.7 app_blue [unknown] LOG:  connection authorized: user=app_blue database=tienda application_name=rotar",
    "2026-12-06 03:18:28.000 UTC 203.0.113.7 app_blue [unknown] LOG:  connection authorized: user=app_blue database=tienda application_name=psql",
    "basura sin formato",
]


def test_conexiones_externas_en_la_ventana():
    hits = forensics.used_during_window(LOG, "app_blue", ["172.18.0.4"], T("2026-12-06 03:18:15"), T("2026-12-06 03:18:30"))
    assert [h["ip"] for h in hits] == ["203.0.113.7"] * 4  # 20, 21, 26 y 28 (la de :25 y :27 son de rotar)


def test_la_app_confiable_no_cuenta():
    hits = forensics.used_during_window(LOG, "app_blue", ["172.18.0.4", "203.0.113.7"], T("2026-12-06 03:18:00"), T("2026-12-06 03:19:00"))
    assert hits == []


def test_trampa_cuenta_intentos_posteriores_a_la_revocacion():
    assert forensics.trap_hits(LOG, "app_blue", T("2026-12-06 03:18:30")) == {"203.0.113.7": 2, "198.51.100.2": 1}


def test_application_name_en_el_mensaje_tambien_se_ignora():
    # formato real de Postgres: el prefijo trae [unknown] y el nombre va en el mensaje
    hits = forensics.used_during_window(LOG, "app_blue", [], T("2026-12-06 03:18:27"), T("2026-12-06 03:18:29"))
    assert [h["ts"][-14:-6] for h in hits] == ["03:18:28"]


def test_las_sondas_de_rotar_no_cuentan():
    # las líneas con application_name=rotar (a las 03:18:25 y 03:18:43) se ignoran; la de app vacío sí cuenta
    hits = forensics.used_during_window(LOG, "app_blue", [], T("2026-12-06 03:18:24"), T("2026-12-06 03:18:30"))
    assert [h["ts"][-14:-6] for h in hits] == ["03:18:26", "03:18:28"]
    assert forensics.trap_hits(LOG, "app_blue", T("2026-12-06 03:18:43")) == {}
