import json
import subprocess
from unittest import mock

from rotar import detect

SECRET = "gh" + "p_" + "a" * 36  # valor ficticio


def _repo(tmp_path, content):
    run = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.email=a@b", "-c", "user.name=x", *a], check=True, capture_output=True)
    run("init", "-q")
    (tmp_path / "f.txt").write_text(content)
    run("add", ".")
    run("commit", "-qm", "c")
    return str(tmp_path), run("rev-parse", "HEAD").stdout


def test_gitleaks_se_suma_y_deduplica(tmp_path):
    repo, _ = _repo(tmp_path, "DB_PASSWORD=dup_secret_1\n")
    commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    def fake_run(cmd, **kw):
        if cmd[0] == "gitleaks":
            path = cmd[cmd.index("--report-path") + 1]
            json.dump([{"Secret": "dup_secret_1", "File": "f.txt", "RuleID": "x"},
                       {"Secret": SECRET, "File": "f.txt", "RuleID": "github-pat"}], open(path, "w"))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return real(cmd, **kw)

    real = subprocess.run
    with mock.patch("rotar.detect.shutil.which", return_value="/usr/bin/gitleaks"), \
         mock.patch("rotar.detect.subprocess.run", side_effect=fake_run):
        found = detect.scan_commit(repo, commit)
    assert len(found) == 2                       # el duplicado se descarta
    assert found[0].rule == "env_db_password"    # la regex gana (trae user)
    assert SECRET not in repr(found)


def test_sin_gitleaks_usa_solo_regex(tmp_path):
    repo, _ = _repo(tmp_path, "DB_PASSWORD=solo_regex_1\n")
    commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    with mock.patch("rotar.detect.shutil.which", return_value=None):
        assert len(detect.scan_commit(repo, commit)) == 1
