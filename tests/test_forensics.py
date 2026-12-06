from datetime import datetime, timezone

from rotar import forensics

T = lambda s: datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
LOG = [
    "2026-12-06 03:18:10.100 UTC 172.18.0.4 app_blue LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:20.000 UTC 203.0.113.7 app_blue LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:21.000 UTC 203.0.113.7 app_blue LOG:  connection authorized: user=app_blue database=tienda",
    "2026-12-06 03:18:22.000 UTC 203.0.113.9 otro LOG:  connection authorized: user=otro database=tienda",
    "2026-12-06 03:18:40.000 UTC 203.0.113.7 app_blue FATAL:  role \"app_blue\" is not permitted to log in",
    "2026-12-06 03:18:41.000 UTC 203.0.113.7 app_blue FATAL:  password authentication failed for user \"app_blue\"",
    "2026-12-06 03:18:42.000 UTC 198.51.100.2 app_blue FATAL:  password authentication failed for user \"app_blue\"",
    "2026-12-06 03:18:05.000 UTC 203.0.113.7 app_blue FATAL:  password authentication failed for user \"app_blue\"",
    "2026-12-06 03:18:14.639 UTC [1] LOG:  listening on IPv4 address",
    "basura sin formato",
]


def test_conexiones_externas_en_la_ventana():
    hits = forensics.used_during_window(LOG, "app_blue", ["172.18.0.4"], T("2026-12-06 03:18:15"), T("2026-12-06 03:18:30"))
    assert [h["ip"] for h in hits] == ["203.0.113.7", "203.0.113.7"]


def test_la_app_confiable_no_cuenta():
    hits = forensics.used_during_window(LOG, "app_blue", ["172.18.0.4", "203.0.113.7"], T("2026-12-06 03:18:00"), T("2026-12-06 03:19:00"))
    assert hits == []


def test_trampa_cuenta_intentos_posteriores_a_la_revocacion():
    assert forensics.trap_hits(LOG, "app_blue", T("2026-12-06 03:18:30")) == {"203.0.113.7": 2, "198.51.100.2": 1}
