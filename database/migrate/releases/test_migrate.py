"""Tests for the migration runner. Synthetic releases and data only.

Offline tests (always run) cover loading, planning, gates and rendered SQL;
they execute no SQL. The live test runs every scenario on PostgreSQL in a
scratch database and runs only when UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN
is set; otherwise it is skipped, never reported as passed.
"""
import importlib.util
import json
from pathlib import Path
import secrets
import shutil

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("migrate", HERE / "migrate.py")
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)

SYNTHETIC = HERE / "synthetic"
RELEASES, READERS = m.load(SYNTHETIC)
R1, R2, R3 = RELEASES


def applied(*releases):
    return [(r.id, r.checksum) for r in releases]


def copy_releases(tmp_path):
    root = tmp_path / "releases"
    shutil.copytree(SYNTHETIC, root)
    return root


def add_release(root, name, manifest, **files):
    path = root / name
    path.mkdir()
    (path / "manifest.json").write_text(json.dumps(manifest))
    for file_name, text in files.items():
        (path / f"{file_name}.sql").write_text(text)
    return path


EXPAND_12 = {"phase": "expand", "readers": [2], "up": {"destructive": False}, "down": {"destructive": False}}


# --- offline: loading and static rules --------------------------------------
def test_synthetic_releases_load_in_order_with_stable_checksums():
    assert [r.name for r in RELEASES] == ["0001_device_labels", "0002_display_name_expand", "0003_drop_label_contract"]
    assert [sorted(r.readers) for r in RELEASES] == [[1], [1, 2], [2]]
    assert m.load(SYNTHETIC)[0] == RELEASES  # deterministic


@pytest.mark.parametrize("name, manifest, files, message", [
    ("0004_valid_expand", EXPAND_12, {"up": "SELECT 1;"}, None),  # control: valid after 0003 (readers [2])
    ("0004_drops_reader", {**EXPAND_12, "readers": [1]}, {"up": "SELECT 1;"}, "must keep readers"),
    ("0004_destructive_expand", {**EXPAND_12, "readers": [2], "up": {"destructive": True}},
     {"up": "SELECT 1;", "up_archive": "SELECT 1;"}, "cannot be destructive"),
    ("0004_no_archive", {**EXPAND_12, "phase": "contract", "up": {"destructive": True}}, {"up": "SELECT 1;"},
     "needs up_archive.sql"),
    ("0004_unknown_reader", {**EXPAND_12, "readers": [2, 9]}, {"up": "SELECT 1;"}, "subset of readers.json"),
    ("Bad-Name", EXPAND_12, {"up": "SELECT 1;"}, "NNNN_lowercase_name"),
])
def test_static_rules(tmp_path, name, manifest, files, message):
    root = copy_releases(tmp_path)
    add_release(root, name, manifest, **files)
    if message is None:
        assert len(m.load(root)[0]) == 4
    else:
        with pytest.raises(m.ReleaseError, match=message):
            m.load(root)


# --- offline: planning, repeated invocation, drift --------------------------
def test_upgrade_plan_and_repeated_invocation_is_a_no_op():
    steps = m.plan_upgrade(RELEASES, [], {1}, target="0002")
    assert [(s.action, s.release.id) for s in steps] == [("up", "0001"), ("up", "0002")]
    assert m.plan_upgrade(RELEASES, applied(R1, R2), {1}, target="0002") == []
    assert m.plan_upgrade(RELEASES, applied(R1, R2), {1, 2}, target="0002") == []


def test_drift_after_apply_is_refused():
    with pytest.raises(m.DriftError, match="forward-repair"):
        m.plan_upgrade(RELEASES, [(R1.id, "0" * 64)], {1})
    with pytest.raises(m.DriftError):
        m.plan_upgrade(RELEASES, [("0002", R2.checksum)], {1})  # gap: 0001 missing
    with pytest.raises(m.DriftError):
        m.plan_upgrade(RELEASES[:1], applied(R1, R2), {1})        # ledger ahead of files


def test_ledger_replay():
    events = [("0001", "up", R1.checksum), ("0002", "up", R2.checksum), ("0002", "down", R2.checksum)]
    assert m.applied_from_ledger(events) == applied(R1)
    with pytest.raises(m.DriftError):
        m.applied_from_ledger([("0001", "up", R1.checksum), ("0002", "down", R2.checksum)])


# --- offline: gates -----------------------------------------------------------
def test_destructive_step_needs_approval_bound_to_content():
    base = applied(R1, R2)
    with pytest.raises(m.GateError, match="approve with up:0003:"):
        m.plan_upgrade(RELEASES, base, {2})
    token = m.Step(R3, "up").token
    assert [s.release.id for s in m.plan_upgrade(RELEASES, base, {2}, approvals=[token])] == ["0003"]
    stale = "up:0003:" + "0" * 16
    with pytest.raises(m.GateError):
        m.plan_upgrade(RELEASES, base, {2}, approvals=[stale])


def test_reader_window_blocks_contract_while_reader_1_is_deployed():
    token = m.Step(R3, "up").token
    with pytest.raises(m.GateError, match=r"breaks deployed readers \[1\]"):
        m.plan_upgrade(RELEASES, applied(R1, R2), {1, 2}, approvals=[token])
    with pytest.raises(m.GateError, match=r"breaks deployed readers \[2\]"):
        m.plan_upgrade(RELEASES, [], {2}, target="0001")  # 0001 has no reader 2


def test_rollback_plan_and_destructive_down_needs_approval():
    steps = m.plan_rollback(RELEASES, applied(R1, R2, R3), {2}, target="0002")
    assert [(s.action, s.release.id) for s in steps] == [("down", "0003")]
    with pytest.raises(m.GateError, match=r"breaks deployed readers \[2\]"):
        m.plan_rollback(RELEASES, applied(R1, R2), {2}, target="0001")  # reader 2 still deployed
    with pytest.raises(m.GateError, match="approve with down:0001:"):
        m.plan_rollback(RELEASES, applied(R1), set(), target="0000")
    token = m.Step(R1, "down").token
    assert len(m.plan_rollback(RELEASES, applied(R1), set(), target="0000", approvals=[token])) == 1


@pytest.mark.parametrize("target", ["1", "2", "0099", "abcd", "", "0000"])
def test_upgrade_refuses_unknown_target(target):
    with pytest.raises(m.TargetError, match="unknown target"):
        m.plan_upgrade(RELEASES, [], {1, 2}, target=target)


@pytest.mark.parametrize("target", ["1", "2", "0099", "abcd", ""])
def test_rollback_refuses_unknown_target(target):
    with pytest.raises(m.TargetError, match="unknown target"):
        m.plan_rollback(RELEASES, applied(R1, R2, R3), set(), target=target)


def test_targets_follow_release_order():
    assert [s.release.id for s in m.plan_upgrade(RELEASES, [], {1}, target="0001")] == ["0001"]
    assert [s.release.id for s in m.plan_upgrade(RELEASES, [], {1}, target="0002")] == ["0001", "0002"]
    steps = m.plan_rollback(RELEASES, applied(R1, R2, R3), {1}, target="0001",
                            approvals=[m.Step(R3, "down").token])
    assert [s.release.id for s in steps] == ["0003", "0002"]


def test_cli_refuses_unknown_target_with_nonzero_exit(monkeypatch, capsys):
    monkeypatch.setattr(m, "read_ledger", lambda db: [(r.id, "up", r.checksum) for r in RELEASES])
    monkeypatch.setattr(m.Psql, "from_env", classmethod(lambda cls, database=None: cls(dsn="unused")))
    for command, target in (("rollback", "2"), ("plan", "0099")):
        code = m.main([command, "--releases", str(SYNTHETIC), "--target", target, "--active-readers", "2"])
        assert code == 1
        assert "unknown target" in capsys.readouterr().err


def test_cli_refuses_unknown_target_before_requiring_a_database(monkeypatch, capsys):
    monkeypatch.delenv("UAD_TEST_PG_CONTAINER", raising=False)
    monkeypatch.delenv("UAD_TEST_PG_DSN", raising=False)
    for command, extra in (("upgrade", []), ("plan", []), ("dry-run", []), ("rollback", []),
                           ("plan", ["--direction", "down"])):
        code = m.main([command, "--releases", str(SYNTHETIC), "--target", "0099", *extra])
        assert code == 1, command
        assert "refused: unknown target" in capsys.readouterr().err
    # A known target on a host without a database is still the documented "no database" exit 2.
    assert m.main(["plan", "--releases", str(SYNTHETIC), "--target", "0001"]) == 2


def test_release_without_down_needs_forward_repair(tmp_path):
    root = copy_releases(tmp_path)
    add_release(root, "0004_no_down", {**EXPAND_12}, up="SELECT 1;")
    releases, _ = m.load(root)
    with pytest.raises(m.GateError, match="forward-repair"):
        m.plan_rollback(releases, applied(*releases), {2}, target="0003")


# --- offline: rendered SQL ----------------------------------------------------
def test_rendered_step_order_role_separation_and_ledger():
    token = m.Step(R3, "up").token
    sql = m.render_step(m.Step(R3, "up"), READERS, RELEASES, approved=True)
    order = ["SET LOCAL ROLE uad_migrator;", "archive_0003_device_labels_label", "DROP COLUMN label",
             "SET LOCAL ROLE uad_app_reader;", "reader_2_ok", "role separation", "uad_migration_ledger"]
    positions = [sql.index(marker) for marker in order]
    assert positions == sorted(positions)
    assert "reader_1_ok" not in sql and f"'{token}'" in sql and f"'{R3.checksum}'" in sql
    down = m.render_step(m.Step(R3, "down"), READERS, RELEASES, approved=False)
    assert "reader_1_ok" in down and "reader_2_ok" in down and down.rstrip().endswith("NULL);")


def test_dry_run_script_always_rolls_back():
    steps = m.plan_upgrade(RELEASES, [], set(), target="0002")
    sql = m.render_dry_run(steps, READERS, RELEASES)
    assert sql.startswith("BEGIN;\n") and sql.endswith("ROLLBACK;\n") and "COMMIT" not in sql


def test_no_top_level_db_directory():
    assert not (HERE.parents[2] / "db").exists()


# --- live PostgreSQL -----------------------------------------------------------
ADMIN = m.Psql.from_env()
STATE = ("SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns "
         "WHERE table_schema = 'user_data' AND table_name = 'device_labels';")
LEDGER_COUNT = "SELECT count(*) FROM public.uad_migration_ledger;"


def reader(db, version, ok=True):
    sql = f"SET LOCAL ROLE uad_app_reader;\nSELECT count(*) FROM ({READERS[version]}) r;"
    if ok:
        return db.run(sql)
    with pytest.raises(m.PsqlError) as error:
        db.run(sql)
    return str(error.value)


@pytest.mark.skipif(ADMIN is None, reason="live PostgreSQL not configured: set UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN")
def test_live_upgrade_rollback_forward_repair_on_synthetic_snapshot(tmp_path):
    assert int(ADMIN.run("SHOW server_version_num;")) >= 160000
    scratch = "uad_migrate_" + secrets.token_hex(4)
    ADMIN.run(f'CREATE DATABASE "{scratch}";', transaction=False)
    db = ADMIN.on(scratch)
    try:
        db.run(m.BOOTSTRAP.read_text())
        db.run(m.BOOTSTRAP.read_text())  # repeated bootstrap is safe

        def apply(releases, steps):
            m.execute(db, steps, READERS, releases)

        def current(releases=RELEASES):
            return m.applied_from_ledger(m.read_ledger(db))

        # Upgrade to 0001 and load the populated synthetic snapshot.
        apply(RELEASES, m.plan_upgrade(RELEASES, current(), {1}, target="0001"))
        db.run((SYNTHETIC / "seed.sql").read_text())
        snapshot = db.run("SELECT string_agg(device_id || '=' || label, ',' ORDER BY device_id) FROM user_data.device_labels;")

        # Dry run of 0002 and 0003 on the populated snapshot: everything runs, nothing stays.
        token3 = m.Step(R3, "up").token
        steps = m.plan_upgrade(RELEASES, current(), set(), approvals=[token3])
        db.run(m.render_dry_run(steps, READERS, RELEASES), transaction=False)
        assert current() == applied(R1) and db.run(STATE) == "device_id,label,tenant_id"
        assert db.run(LEDGER_COUNT) == "1"

        # Upgrade to 0002: the mixed-version window serves reader 1 and reader 2.
        apply(RELEASES, m.plan_upgrade(RELEASES, current(), {1}, target="0002"))
        assert reader(db, 1) == "0" and reader(db, 2) == "0"  # queries work; RLS shows no tenant rows
        assert db.run("SELECT count(*) FROM user_data.device_labels WHERE display_name = label;") == "3"

        # Repeated invocation: an empty plan and an unchanged ledger.
        assert m.plan_upgrade(RELEASES, current(), {1}, target="0002") == []
        apply(RELEASES, m.plan_upgrade(RELEASES, current(), {1}, target="0002"))
        assert db.run(LEDGER_COUNT) == "2"

        # Contract 0003: refused while reader 1 is deployed or without approval; applied with both.
        with pytest.raises(m.GateError):
            m.plan_upgrade(RELEASES, current(), {1, 2}, approvals=[token3])
        with pytest.raises(m.GateError):
            m.plan_upgrade(RELEASES, current(), {2})
        apply(RELEASES, m.plan_upgrade(RELEASES, current(), {2}, approvals=[token3]))
        assert db.run(STATE) == "device_id,display_name,tenant_id"
        assert "label" in reader(db, 1, ok=False) and reader(db, 2) == "0"
        assert db.run("SELECT count(*) FROM user_data.archive_0003_device_labels_label;") == "3"
        assert db.run("SELECT approval FROM public.uad_migration_ledger ORDER BY event_id DESC LIMIT 1;") == token3

        # Rollback 0003: label comes back from the archive with the original values.
        apply(RELEASES, m.plan_rollback(RELEASES, current(), {2}, target="0002"))
        assert current() == applied(R1, R2) and reader(db, 1) == "0"
        assert db.run("SELECT string_agg(device_id || '=' || label, ',' ORDER BY device_id) "
                      "FROM user_data.device_labels;") == snapshot

        # Forward repair, part 1: a failing release changes nothing and is not recorded.
        root = copy_releases(tmp_path)
        bad = add_release(root, "0004_add_note", EXPAND_12,
                          up="ALTER TABLE user_data.device_labels ADD COLUMN note text;\nSELECT 1/0;",
                          down="ALTER TABLE user_data.device_labels DROP COLUMN note;")
        rel4, _ = m.load(root)
        token3b = m.Step(rel4[2], "up").token
        apply(rel4, m.plan_upgrade(rel4, current(), {2}, target="0003", approvals=[token3b]))
        with pytest.raises(m.PsqlError, match="22012"):  # division_by_zero
            apply(rel4, m.plan_upgrade(rel4, current(), {2}))
        assert current() == applied(*rel4[:3]) and "note" not in db.run(STATE)
        # ... the unapplied release may be fixed in place, then applied.
        (bad / "up.sql").write_text("ALTER TABLE user_data.device_labels ADD COLUMN note text;\n")
        rel4, _ = m.load(root)
        apply(rel4, m.plan_upgrade(rel4, current(), {2}))
        assert "note" in db.run(STATE)
        # Forward repair, part 2: an applied release is never edited; drift is refused.
        (bad / "up.sql").write_text("ALTER TABLE user_data.device_labels ADD COLUMN note varchar(10);\n")
        with pytest.raises(m.DriftError):
            m.plan_upgrade(m.load(root)[0], current(), {2})

        # Role separation: a release that lets the runtime role create objects is rolled back.
        root2 = copy_releases(tmp_path / "second")
        add_release(root2, "0004_bad_grant", {**EXPAND_12}, up="GRANT CREATE ON SCHEMA user_data TO uad_app_reader;")
        rel5, _ = m.load(root2)
        before = db.run(LEDGER_COUNT)
        with pytest.raises(m.PsqlError, match="role separation"):
            m.execute(db, [m.Step(rel5[3], "up")], READERS, rel5)
        assert db.run(LEDGER_COUNT) == before
        assert db.run("SELECT has_schema_privilege('uad_app_reader', 'user_data', 'CREATE');") == "f"
    finally:
        try:
            db.run("DROP SCHEMA IF EXISTS user_data, hardware_catalog, software_catalog CASCADE;\n"
                   "DROP TABLE IF EXISTS public.uad_migration_ledger;\n"
                   "DROP OWNED BY uad_migrator, uad_app_reader;")
        finally:
            ADMIN.run(f'DROP DATABASE IF EXISTS "{scratch}";', transaction=False)
            ADMIN.run("DROP ROLE IF EXISTS uad_migrator; DROP ROLE IF EXISTS uad_app_reader;", transaction=False)
