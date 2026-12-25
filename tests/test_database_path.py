import database


def test_database_path_creates_persistent_parent_directory(tmp_path, monkeypatch):
    target = tmp_path / "persistent" / "hunterai.db"
    monkeypatch.setattr(database, "DB_PATH", target)

    with database.get_connection() as conn:
        conn.execute("CREATE TABLE deployment_probe (value TEXT)")
        conn.execute("INSERT INTO deployment_probe(value) VALUES ('ok')")
        conn.commit()
        assert conn.execute("SELECT value FROM deployment_probe").fetchone()[0] == "ok"

    assert target.is_file()
