from rotar.detect import scan_diff
from rotar.plugins import fingerprint
from rotar.updaters.env_file import EnvFileUpdater


def test_detecta_url_postgres_y_no_guarda_el_secreto_en_la_huella():
    diff = "+++ b/config.py\n+DATABASE_URL = 'postgresql://app_blue:clave_filtrada_demo_123@db:5432/tienda'\n"
    f = scan_diff(diff, "abc123")
    assert len(f) == 1
    assert f[0].file == "config.py"
    assert f[0].fingerprint == fingerprint("clave_filtrada_demo_123")
    assert "clave" not in f[0].fingerprint


def test_env_file_escribe_restaura_y_verifica(tmp_path):
    p = tmp_path / ".env"
    p.write_text("DB_USER=app_blue\nDB_PASSWORD=vieja\nOTRA=1\n")
    up = EnvFileUpdater(str(p), {"user": "DB_USER", "password": "DB_PASSWORD"})
    snap = up.snapshot()
    new = {"id": "app_green", "secret": "nueva", "meta": {}}
    up.write(new)
    assert up.verify(new)
    assert "OTRA=1" in p.read_text()
    up.restore(snap)
    assert p.read_text().startswith("DB_USER=app_blue\nDB_PASSWORD=vieja")
