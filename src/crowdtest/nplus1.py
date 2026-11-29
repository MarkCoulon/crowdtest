"""Count the database statements behind each step, using Postgres pg_stat_statements or MySQL performance_schema, to spot N+1 queries."""
# Only the serial check pass uses this, so it can read the statistics before and after every request.

import time
from urllib.parse import unquote, urlsplit

from crowdtest import logs

SNAPSHOT_SQL = (
    "SELECT queryid, sum(calls), min(query) FROM pg_stat_statements "
    "WHERE queryid IS NOT NULL AND dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) "
    "AND query NOT ILIKE '%pg_stat_statements%' GROUP BY queryid"
)
SETUP_HELP = (
    "Postgres query counting needs pg_stat_statements. Run CREATE EXTENSION pg_stat_statements; in this database, "
    "set shared_preload_libraries = 'pg_stat_statements' in postgresql.conf and restart Postgres, "
    "and give the crowdtest role pg_read_all_stats (GRANT pg_read_all_stats TO <role>;)."
)
MYSQL_SNAPSHOT_SQL = (
    "SELECT DIGEST, SUM(COUNT_STAR), MIN(DIGEST_TEXT) FROM performance_schema.events_statements_summary_by_digest "
    "WHERE SCHEMA_NAME = DATABASE() AND DIGEST IS NOT NULL AND DIGEST_TEXT NOT LIKE '%performance_schema%' GROUP BY DIGEST"
)
MYSQL_SETUP_HELP = (
    "MySQL query counting needs performance_schema. Start the server with performance_schema=ON (the default on MySQL 8, off on MariaDB), "
    "name the database in the DSN (mysql://user:password@host:3306/dbname) and make it the one your app connects to, "
    "and give the crowdtest user SELECT on performance_schema (GRANT SELECT ON performance_schema.* TO <user>;)."
)
SQLITE_HELP = (
    "The N+1 check cannot read SQLite: it is a file inside your app, with no server to ask what ran. "
    "Run the app against Postgres or MySQL for the check (an N+1 comes from your query code, not the database)."
)
SKIPPED = "N+1 check skipped"
STOPPED = "N+1 check stopped"


class SetupProblem(Exception):
    """N+1 counting cannot be used with this database; the message says why and how to fix it."""


def skipped_note(reason: str) -> str:
    """The report note for an N+1 check that never started."""
    return f"{SKIPPED}: {reason}"


def stopped_note(error: object) -> str:
    """The report note for an N+1 check that lost its database connection part way."""
    return f"{STOPPED}: database connection failed ({error})"


def is_off_note(note: str) -> bool:
    """True for a note saying the N+1 check did not run (skipped or stopped)."""
    return note.startswith((SKIPPED, STOPPED))


def dialect_of(dsn: str) -> str:
    """postgres, mysql, or raise for a database crowdtest cannot read."""
    scheme = urlsplit(dsn).scheme.split("+")[0].lower() if "://" in dsn else ""
    if scheme in ("mysql", "mariadb"):
        return "mysql"
    bare_path = "://" not in dsn and "=" not in dsn  # a file path, not a Postgres URL or keyword DSN that happens to end in .db
    if scheme == "sqlite" or (bare_path and dsn.lower().endswith((".sqlite", ".sqlite3", ".db"))):
        raise RuntimeError(SQLITE_HELP)
    return "postgres"


class _MySQLConnection:
    """Gives a PyMySQL connection the execute(sql).fetchall() shape the Postgres driver has."""

    def __init__(self, connection) -> None:
        """Keep the connection."""
        self.connection = connection

    def execute(self, sql: str):
        """Run one statement and return its cursor."""
        cursor = self.connection.cursor()
        cursor.execute(sql)
        return cursor

    def close(self) -> None:
        """Close the connection."""
        self.connection.close()


class NPlusOne:
    """Reads call counts per statement and turns two readings into a per-step count."""

    def __init__(self, dsn: str) -> None:
        """Keep the DSN; nothing connects until connect()."""
        self.dsn = dsn
        self.dialect = dialect_of(dsn)
        self.noisy: set = set()
        self.ignored: list[str] = []
        self.conn = None

    @classmethod
    def ready(cls, dsn: str) -> "NPlusOne":
        """Connect and check the database can be read, or raise SetupProblem; the caller closes the reader."""
        try:
            reader = cls(dsn)
            reader.connect()
        except RuntimeError as error:  # our own message: unsupported database or missing driver
            raise SetupProblem(str(error)) from error
        except Exception as error:
            raise SetupProblem(f"could not connect to `database` ({error})") from error
        if problem := reader.preflight():
            reader.close()
            raise SetupProblem(problem)
        return reader

    @classmethod
    def open(cls, dsn: str | None) -> tuple["NPlusOne | None", list[str]]:
        """A ready reader that has learned the idle statements, and the notes for the report; no reader when the check is off."""
        if dsn is None:
            return None, [skipped_note("no `database:` set in crowdtest.yaml")]
        try:
            reader = cls.ready(dsn)
        except SetupProblem as problem:
            logs.logger.info("%s", skipped_note(str(problem)))
            return None, [skipped_note(str(problem))]
        try:
            reader.learn_idle()
        except Exception as error:
            reader.close()
            return None, [stopped_note(error)]
        return reader, [reader.idle_note()] if reader.ignored else []

    def connect(self) -> None:
        """Open the connection, importing the driver only now so the extras stay optional."""
        if self.dialect == "mysql":
            try:
                import pymysql
            except ImportError:
                raise RuntimeError("MySQL N+1 checks need PyMySQL. Install it with: pip install 'crowdtest[mysql]'") from None
            parts = urlsplit(self.dsn)
            self.conn = _MySQLConnection(pymysql.connect(
                host=parts.hostname, port=parts.port or 3306, user=unquote(parts.username or ""), password=unquote(parts.password or ""),
                database=parts.path.lstrip("/") or None, connect_timeout=5, autocommit=True))
            return
        try:
            import psycopg
        except ImportError:
            raise RuntimeError("N+1 checks need psycopg. Install it with: pip install 'crowdtest[postgres]'") from None
        self.conn = psycopg.connect(self.dsn, autocommit=True, connect_timeout=5)

    def close(self) -> None:
        """Close the connection if open."""
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def preflight(self) -> str | None:
        """None when statements can be read, otherwise one message saying how to fix it."""
        if self.dialect == "mysql":
            return self._preflight_mysql()
        try:
            installed = self.conn.execute("SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements'").fetchall()
            if not installed:
                return SETUP_HELP
            rows = self.conn.execute(SNAPSHOT_SQL).fetchall()
        except Exception as error:
            return f"{SETUP_HELP} Postgres said: {error}"
        if any(text == "<insufficient privilege>" for _, _, text in rows):
            return SETUP_HELP
        return None

    def _preflight_mysql(self) -> str | None:
        """MySQL version of preflight: performance_schema on, a database named, statements readable."""
        try:
            enabled = int(self.conn.execute("SELECT @@performance_schema").fetchall()[0][0])
            database = self.conn.execute("SELECT DATABASE()").fetchall()[0][0]
            self.conn.execute(MYSQL_SNAPSHOT_SQL).fetchall()
        except Exception as error:
            return f"{MYSQL_SETUP_HELP} MySQL said: {error}"
        return None if enabled and database else MYSQL_SETUP_HELP

    def snapshot(self) -> dict:
        """Call count and text for every statement of this database, by queryid (Postgres) or digest (MySQL)."""
        rows = self.conn.execute(MYSQL_SNAPSHOT_SQL if self.dialect == "mysql" else SNAPSHOT_SQL).fetchall()
        return {key: (int(calls), text) for key, calls, text in rows}

    def learn_idle(self, seconds: float = 1.0) -> None:
        """Watch the idle database; statements that still run (jobs, health checks) are ignored from now on."""
        first = self.snapshot()
        time.sleep(seconds)
        second = self.snapshot()
        self.noisy = {queryid for queryid, (calls, _) in second.items() if calls != first.get(queryid, (0, ""))[0]}
        self.ignored = [second[queryid][1] for queryid in sorted(self.noisy)]

    def idle_note(self) -> str:
        """One note naming the statements ignored because they ran while the app was idle."""
        shown = "; ".join(" ".join(text.split())[:60] for text in self.ignored[:2])
        return f"N+1 check ignored {len(self.ignored)} statement(s) that ran while the app was idle (background jobs): {shown}"

    def measure(self, before: dict, after: dict) -> tuple[int, str | None, int]:
        """(statements run, the most repeated statement, how often it ran) between two snapshots."""
        total, top_text, top_count = 0, None, 0
        for queryid, (calls, text) in after.items():
            if queryid in self.noisy:
                continue
            delta = calls - before.get(queryid, (0, ""))[0]
            if delta <= 0:
                continue
            total += delta
            if delta > top_count:
                top_text, top_count = text, delta
        return total, top_text, top_count
