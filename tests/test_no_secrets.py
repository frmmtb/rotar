import sqlite3
import subprocess
from unittest import mock

from rotar import db, detect
from rotar.plugins import fingerprint, short_fingerprint

SECRET = "clave_" + "filtrada_demo_123"  # ficticio; partido para no dejar el literal en el repo


def test_repr_y_str_de_finding_no_muestran_el_secreto():
    f = detect.scan_diff(f"+++ b/.env\n+DB_PASSWORD={SECRET}\n", "abc123")[0]
    assert f.secret == SECRET
    assert SECRET not in repr(f)
    assert SECRET not in str(f)


def test_huellas_no_contienen_el_secreto():
    assert SECRET not in fingerprint(SECRET)
    assert len(short_fingerprint(SECRET)) == 12


def test_la_bd_no_guarda_el_secreto_tras_scan_once(tmp_path):
    repo, dbp = tmp_path / "r", str(tmp_path / "t.db")
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.email=a@b", "-c", "user.name=x", *a],
                                    check=True, capture_output=True)
    git("init", "-q")
    (repo / "README.md").write_text("t")
    git("add", ".")
    git("commit", "-qm", "init")
    assert detect.scan_once(str(repo), db_path=dbp) == []
    (repo / ".env").write_text(f"DB_PASSWORD={SECRET}\n")
    git("add", ".")
    git("commit", "-qm", "oops")
    with mock.patch("rotar.identify.identify", return_value="db_tienda"), \
         mock.patch("rotar.detect._gitleaks", return_value=[]):
        out = detect.scan_once(str(repo), db_path=dbp)
    assert len(out) == 1 and out[0]["secret"] == SECRET
    db.record_step(out[0]["incident_id"], "PRUEBA", True, {"password": SECRET, "msg": f"x {SECRET}"},
                   db_path=dbp, known_secrets=[SECRET])
    dump = "\n".join(sqlite3.connect(dbp).iterdump())
    assert SECRET not in dump
    assert short_fingerprint(SECRET) in dump


def test_un_hallazgo_roto_no_frena_y_no_imprime_el_secreto(tmp_path, capsys):
    repo = tmp_path / "r"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.email=a@b", "-c", "user.name=x", *a],
                                    check=True, capture_output=True)
    git("init", "-q")
    (repo / "README.md").write_text("t")
    git("add", ".")
    git("commit", "-qm", "init")
    detect.scan_once(str(repo), db_path=str(tmp_path / "t.db"))
    (repo / ".env").write_text(f"DB_PASSWORD={SECRET}\n")
    git("add", ".")
    git("commit", "-qm", "oops")
    with mock.patch("rotar.identify.identify", side_effect=RuntimeError(f"boom {SECRET}")), \
         mock.patch("rotar.detect._gitleaks", return_value=[]):
        assert detect.scan_once(str(repo), db_path=str(tmp_path / "t.db")) == []
    err = capsys.readouterr().err
    assert SECRET not in err
    assert short_fingerprint(SECRET) in err and ".env" in err
