"""Tests for N+1 detection with a fake connection (no Postgres)."""

import unittest
from unittest import mock

from crowdtest.nplus1 import MYSQL_SNAPSHOT_SQL, NPlusOne, SetupProblem, dialect_of, is_off_note


class FakeResult:
    """Rows a fake execute returns."""

    def __init__(self, rows: list) -> None:
        """Keep the rows."""
        self.rows = rows

    def fetchall(self) -> list:
        """Return the rows."""
        return self.rows


class FakeConn:
    """Answers by SQL text; a value that is an Exception is raised."""

    def __init__(self, extension=True, snapshots=None, error=None) -> None:
        """Set what the fake database holds."""
        self.extension = extension
        self.snapshots = list(snapshots or [[]])
        self.error = error

    def execute(self, sql: str) -> FakeResult:
        """Answer the extension probe or hand out the next snapshot."""
        if self.error:
            raise self.error
        if "pg_extension" in sql:
            return FakeResult([(1,)] if self.extension else [])
        rows = self.snapshots.pop(0) if len(self.snapshots) > 1 else self.snapshots[0]
        return FakeResult(rows)

    def close(self) -> None:
        """Nothing to close."""


def make(conn: FakeConn) -> NPlusOne:
    """An NPlusOne using the fake connection."""
    detector = NPlusOne("fake")
    detector.conn = conn
    return detector


class NPlusOneTest(unittest.TestCase):
    """measure, noisy filtering and preflight."""

    def test_measure_finds_the_repeated_statement(self) -> None:
        """Total excludes nothing but noisy; top is the biggest delta."""
        detector = make(FakeConn())
        before = {1: (10, "select a"), 2: (5, "select b")}
        after = {1: (18, "select a"), 2: (6, "select b"), 3: (2, "select c")}
        self.assertEqual(detector.measure(before, after), (11, "select a", 8))

    def test_learn_idle_marks_moving_statements_noisy(self) -> None:
        """A statement whose calls move while idle is ignored later."""
        detector = make(FakeConn(snapshots=[[(1, 5, "job"), (2, 3, "other")], [(1, 9, "job"), (2, 3, "other")]]))
        detector.learn_idle(seconds=0)
        self.assertEqual((detector.noisy, detector.ignored), ({1}, ["job"]))
        self.assertEqual(detector.measure({1: (9, "job")}, {1: (20, "job")}), (0, None, 0))

    def test_snapshot_sql_groups_by_queryid_and_sums_rows(self) -> None:
        """Grouped rows from the cursor map straight to counts; the SQL groups and skips null ids."""
        sqls = []

        class Recording(FakeConn):
            """Remembers the SQL it was given."""

            def execute(self, sql: str) -> FakeResult:
                """Save the SQL, then answer as usual."""
                sqls.append(sql)
                return super().execute(sql)

        snap = make(Recording(snapshots=[[(7, 5, "q"), (8, 1, "r")]])).snapshot()
        self.assertEqual(snap, {7: (5, "q"), 8: (1, "r")})
        self.assertIn("GROUP BY queryid", sqls[0])
        self.assertIn("queryid IS NOT NULL", sqls[0])

    def test_preflight_messages(self) -> None:
        """OK is None; a missing extension or an error gives the setup steps."""
        self.assertIsNone(make(FakeConn(snapshots=[[(1, 1, "q")]])).preflight())
        for conn in (FakeConn(extension=False), FakeConn(error=RuntimeError("must be loaded via shared_preload_libraries")),
                     FakeConn(snapshots=[[(1, 1, "<insufficient privilege>")]])):
            message = make(conn).preflight()
            self.assertIn("CREATE EXTENSION pg_stat_statements", message)
            self.assertIn("shared_preload_libraries", message)
            self.assertIn("pg_read_all_stats", message)

    def test_dialect_comes_from_the_dsn(self) -> None:
        """mysql and mariadb URLs are MySQL; everything else is Postgres; SQLite is refused with the reason."""
        for dsn, expected in (("postgresql://u:p@h/db", "postgres"), ("host=h dbname=db", "postgres"), ("mysql://u:p@h/db", "mysql"),
                              ("mysql+pymysql://u:p@h/db", "mysql"), ("mariadb://u:p@h/db", "mysql")):
            self.assertEqual(dialect_of(dsn), expected)
        for dsn in ("postgresql://u:p@h/data.db", "host=h dbname=prod.sqlite3"):
            self.assertEqual(dialect_of(dsn), "postgres")
        for dsn in ("sqlite:///app.db", "/data/app.sqlite3"):
            with self.assertRaisesRegex(RuntimeError, "cannot read SQLite"):
                dialect_of(dsn)

    def test_mysql_snapshot_reads_digests(self) -> None:
        """The MySQL snapshot asks performance_schema, scoped to the current database, and maps digests to counts."""
        sqls = []

        class Recording(FakeConn):
            """Remembers the SQL it was given."""

            def execute(self, sql: str) -> FakeResult:
                """Save the SQL, then answer as usual."""
                sqls.append(sql)
                return super().execute(sql)

        detector = NPlusOne("mysql://u:p@h/db")
        detector.conn = Recording(snapshots=[[("abc", 5, "SELECT 1"), ("def", "2", "SELECT 2")]])
        self.assertEqual(detector.snapshot(), {"abc": (5, "SELECT 1"), "def": (2, "SELECT 2")})
        self.assertEqual(sqls, [MYSQL_SNAPSHOT_SQL])
        self.assertIn("SCHEMA_NAME = DATABASE()", sqls[0])

    def test_mysql_preflight_messages(self) -> None:
        """OK is None; performance_schema off, no database in the DSN, or an error all give the MySQL setup steps."""

        class MySQLConn(FakeConn):
            """Answers the three preflight queries."""

            def __init__(self, enabled=1, database="db", error=None) -> None:
                """Set what the fake server reports."""
                super().__init__(error=error)
                self.enabled, self.database = enabled, database

            def execute(self, sql: str) -> FakeResult:
                """Answer by query text."""
                if self.error:
                    raise self.error
                if "@@performance_schema" in sql:
                    return FakeResult([(self.enabled,)])
                if sql == "SELECT DATABASE()":
                    return FakeResult([(self.database,)])
                return FakeResult([])

        def check(conn: MySQLConn) -> str | None:
            """Preflight a MySQL detector using the fake connection."""
            detector = NPlusOne("mysql://u:p@h/db")
            detector.conn = conn
            return detector.preflight()

        self.assertIsNone(check(MySQLConn()))
        for conn in (MySQLConn(enabled=0), MySQLConn(database=None), MySQLConn(error=RuntimeError("SELECT command denied"))):
            message = check(conn)
            self.assertIn("performance_schema", message)
            self.assertIn("GRANT SELECT", message)



class OpenTest(unittest.TestCase):
    """NPlusOne.open: the one place that connects, checks the setup and learns the idle statements."""

    @staticmethod
    def open_with(conn: FakeConn) -> tuple:
        """Call open for a Postgres DSN whose connect hands over the fake connection, without the idle wait."""
        def connect(self) -> None:
            """Use the fake connection."""
            self.conn = conn

        with mock.patch.object(NPlusOne, "connect", connect), mock.patch("crowdtest.nplus1.time.sleep"):
            return NPlusOne.open("postgresql://x@localhost/x")

    def test_no_database_is_a_skip_note(self) -> None:
        """Without a database there is no reader and the note says the check was skipped."""
        reader, notes = NPlusOne.open(None)
        self.assertIsNone(reader)
        self.assertTrue(all(is_off_note(note) for note in notes) and len(notes) == 1)

    def test_unsupported_database_is_a_skip_note_with_the_reason(self) -> None:
        """SQLite cannot be read, so open skips with the help text instead of raising."""
        reader, notes = NPlusOne.open("sqlite:///app.db")
        self.assertIsNone(reader)
        self.assertTrue(is_off_note(notes[0]) and "SQLite" in notes[0])

    def test_failed_preflight_is_a_skip_note(self) -> None:
        """A database without the statistics extension is skipped, and ready raises for doctor."""
        reader, notes = self.open_with(FakeConn(extension=False))
        self.assertIsNone(reader)
        self.assertTrue(is_off_note(notes[0]))
        with mock.patch.object(NPlusOne, "connect", lambda self: setattr(self, "conn", FakeConn(extension=False))), \
                self.assertRaises(SetupProblem):
            NPlusOne.ready("postgresql://x@localhost/x")

    def test_ready_reader_notes_the_idle_statements(self) -> None:
        """A usable database gives a reader, and statements that ran while idle are named in one note."""
        reader, notes = self.open_with(FakeConn(snapshots=[[], [(1, 5, "job")], [(1, 9, "job")]]))
        self.assertIsNotNone(reader)
        self.assertEqual(len(notes), 1)
        self.assertIn("ignored 1 statement", notes[0])

    def test_a_connection_lost_while_learning_is_a_stopped_note(self) -> None:
        """A failing snapshot turns the check off with a note, not a crash."""
        class DyingConn(FakeConn):
            """Answers the preflight reads, then loses the connection."""

            reads = 0

            def execute(self, sql: str) -> FakeResult:
                """Fail from the second statement read on."""
                self.reads += "pg_extension" not in sql
                if self.reads > 1:
                    raise RuntimeError("closed")
                return super().execute(sql)

        reader, notes = self.open_with(DyingConn())
        self.assertTrue(reader is None and is_off_note(notes[0]) and "closed" in notes[0])
