"""Run store and results bundle I/O (N13).

The filesystem bundle is the source of truth; a small SQLite index mirrors run
metadata for fast listing. Every write is atomic (temp file + replace) so an
SSE reader or API request never sees a partially written JSON document.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from contracts.enums import RunStatus
from contracts.models import DecisionRecord, RunConfig, RunInfo
from contracts.results import (
    BundleFile,
    EnvInfo,
    ResultsBundleManifest,
    ResultsSummary,
)

_DB_LOCK = threading.Lock()


def results_root() -> Path:
    """Resolve the results directory from ``DELEGBENCH_RESULTS_DIR`` or ``results``."""

    configured = os.environ.get("DELEGBENCH_RESULTS_DIR")
    if configured:
        return Path(configured)
    return Path("results")


def iso_now() -> str:
    """Return a UTC ISO-8601 timestamp."""

    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def new_run_id() -> str:
    """Create a unique filesystem-safe run id."""

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{stamp}-{uuid.uuid4().hex[:8]}"


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def _json_text(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"


def _validated_run_info(info: RunInfo) -> RunInfo:
    return RunInfo.model_validate(info.model_dump(mode="json"))


class RunStore:
    """Filesystem-backed results bundle store with a SQLite run index."""

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else results_root()
        self.root.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "index.sqlite"

    def run_dir(self, run_id: str) -> Path:
        return self.root / run_id

    def events_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "events.ndjson"

    def decisions_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "decisions.ndjson"

    def summary_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "summary.json"

    def env_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "env.json"

    def manifest_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "bundle.json"

    def run_info_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "run.json"

    def _connect(self) -> sqlite3.Connection | None:
        try:
            connection = sqlite3.connect(self.db_path, timeout=5.0)
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    info_json TEXT NOT NULL
                )
                """
            )
            return connection
        except sqlite3.Error:
            return None

    def _index_run(self, info: RunInfo) -> None:
        with _DB_LOCK:
            connection = self._connect()
            if connection is None:
                return
            try:
                connection.execute(
                    """
                    INSERT INTO runs (run_id, status, created_at, info_json)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        status = excluded.status,
                        created_at = excluded.created_at,
                        info_json = excluded.info_json
                    """,
                    (
                        info.run_id,
                        info.status.value,
                        info.created_at,
                        json.dumps(info.model_dump(mode="json"), sort_keys=True),
                    ),
                )
                connection.commit()
            except sqlite3.Error:
                pass
            finally:
                connection.close()

    def create_run(
        self,
        config: RunConfig,
        *,
        run_id: str | None = None,
        demo_seed: bool = False,
        git_commit: str | None = None,
    ) -> RunInfo:
        """Create a queued run and its directory."""

        resolved_id = run_id or new_run_id()
        directory = self.run_dir(resolved_id)
        directory.mkdir(parents=True, exist_ok=True)
        info = RunInfo(
            run_id=resolved_id,
            config=config,
            status=RunStatus.QUEUED,
            created_at=iso_now(),
            started_at=None,
            finished_at=None,
            progress=0.0,
            git_commit=git_commit,
            error=None,
            demo_seed=demo_seed,
        )
        self.save_run(info)
        return info

    def save_run(self, info: RunInfo) -> None:
        """Persist a RunInfo record atomically."""

        validated = _validated_run_info(info)
        path = self.run_info_path(info.run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(path, _json_text(validated.model_dump(mode="json")))
        self._index_run(validated)

    def finalize_completed_run(self, info: RunInfo) -> ResultsBundleManifest:
        """Publish the bundle manifest and then the completed ``run.json``.

        The manifest digest for ``run.json`` is computed from the exact text
        that is subsequently written to disk. The manifest is visible before
        ``run.json`` flips to ``COMPLETED``, so once a poller observes the
        completed status the manifest is already present and matches every
        final bundle file.
        """

        if info.status is not RunStatus.COMPLETED:
            raise ValueError("finalize_completed_run requires status COMPLETED")
        validated = _validated_run_info(info)
        text = _json_text(validated.model_dump(mode="json"))
        manifest = self.write_manifest(info.run_id, run_info_text=text)
        try:
            _atomic_write_text(self.run_info_path(info.run_id), text)
        except Exception:
            with contextlib.suppress(OSError):
                self.manifest_path(info.run_id).unlink()
            raise
        self._index_run(validated)
        return manifest

    def get_run(self, run_id: str) -> RunInfo | None:
        path = self.run_info_path(run_id)
        if path.exists():
            try:
                return RunInfo.model_validate_json(path.read_text(encoding="utf-8"))
            except Exception:
                return None
        with _DB_LOCK:
            connection = self._connect()
            if connection is None:
                return None
            try:
                row = connection.execute(
                    "SELECT info_json FROM runs WHERE run_id = ?", (run_id,)
                ).fetchone()
            except sqlite3.Error:
                return None
            finally:
                connection.close()
        if row is None:
            return None
        try:
            return RunInfo.model_validate_json(str(row[0]))
        except Exception:
            return None

    def list_runs(self, *, limit: int = 50, offset: int = 0) -> tuple[list[RunInfo], int]:
        runs: list[RunInfo] = []
        for directory in sorted(self.root.iterdir() if self.root.exists() else []):
            if not directory.is_dir():
                continue
            path = directory / "run.json"
            if not path.exists():
                continue
            try:
                runs.append(RunInfo.model_validate_json(path.read_text(encoding="utf-8")))
            except Exception:
                continue
        runs.sort(key=lambda item: (item.created_at, item.run_id), reverse=True)
        total = len(runs)
        return runs[offset : offset + limit], total

    def save_env(self, run_id: str, env: EnvInfo) -> None:
        validated = EnvInfo.model_validate(env.model_dump(mode="json"))
        _atomic_write_text(
            self.env_path(run_id),
            _json_text(validated.model_dump(mode="json")),
        )

    def read_env(self, run_id: str) -> EnvInfo | None:
        path = self.env_path(run_id)
        if not path.exists():
            return None
        try:
            return EnvInfo.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def save_summary(self, run_id: str, summary: ResultsSummary) -> None:
        validated = ResultsSummary.model_validate(summary.model_dump(mode="json"))
        _atomic_write_text(
            self.summary_path(run_id),
            _json_text(validated.model_dump(mode="json")),
        )

    def read_summary(self, run_id: str) -> ResultsSummary | None:
        path = self.summary_path(run_id)
        if not path.exists():
            return None
        try:
            return ResultsSummary.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def write_decisions(self, run_id: str, decisions: list[DecisionRecord]) -> Path:
        path = self.decisions_path(run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        with temp.open("w", encoding="utf-8", newline="\n") as handle:
            for record in decisions:
                validated = DecisionRecord.model_validate(record.model_dump(mode="json"))
                handle.write(
                    json.dumps(
                        validated.model_dump(mode="json"),
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                        allow_nan=False,
                    )
                )
                handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        return path

    def _iter_decision_records(self, run_id: str) -> Iterator[DecisionRecord]:
        path = self.decisions_path(run_id)
        if not path.exists():
            return
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                text = line.strip()
                if not text:
                    continue
                try:
                    yield DecisionRecord.model_validate_json(text)
                except Exception:
                    continue

    def get_decisions(
        self,
        run_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
        system: str | None = None,
        attack_id: str | None = None,
    ) -> tuple[list[DecisionRecord], int]:
        filtered: list[DecisionRecord] = []
        for record in self._iter_decision_records(run_id):
            if system is not None and record.system != system:
                continue
            if attack_id is not None and record.attack_id != attack_id:
                continue
            filtered.append(record)
        total = len(filtered)
        return filtered[offset : offset + limit], total

    def write_manifest(
        self,
        run_id: str,
        *,
        run_info_text: str | None = None,
    ) -> ResultsBundleManifest:
        """Write ``bundle.json`` listing generated bundle files with digests.

        When ``run_info_text`` is provided it is used as the content of
        ``run.json`` for digesting, even if ``run.json`` is not on disk yet.
        This lets callers publish the manifest before atomically replacing
        ``run.json`` with the exact same text.
        """

        directory = self.run_dir(run_id)
        files: list[BundleFile] = []
        for name, fmt in (
            ("summary.json", "json"),
            ("env.json", "json"),
            ("events.ndjson", "ndjson"),
            ("decisions.ndjson", "ndjson"),
            ("run.json", "json"),
        ):
            if name == "run.json" and run_info_text is not None:
                raw = run_info_text.encode("utf-8")
            else:
                path = directory / name
                if not path.exists():
                    continue
                raw = path.read_bytes()
            files.append(
                BundleFile(
                    path=name,
                    format=fmt,  # type: ignore[arg-type]
                    size_bytes=len(raw),
                    sha256=hashlib.sha256(raw).hexdigest(),
                )
            )
        manifest = ResultsBundleManifest(schema_version=1, run_id=run_id, files=files)
        _atomic_write_text(
            self.manifest_path(run_id),
            _json_text(manifest.model_dump(mode="json")),
        )
        return manifest

    def read_manifest(self, run_id: str) -> ResultsBundleManifest | None:
        path = self.manifest_path(run_id)
        if not path.exists():
            return None
        try:
            return ResultsBundleManifest.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def read_events(self, run_id: str, *, from_seq: int = 0) -> list[dict[str, object]]:
        """Read stored events with ``seq >= from_seq`` in file order."""

        path = self.events_path(run_id)
        events: list[dict[str, object]] = []
        if not path.exists():
            return events
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                text = line.strip()
                if not text:
                    continue
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(parsed, dict):
                    continue
                seq = parsed.get("seq")
                if isinstance(seq, int) and seq >= from_seq:
                    events.append(parsed)
        return events
