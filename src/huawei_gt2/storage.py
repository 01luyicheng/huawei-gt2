"""SQLite 落库：健康数据持久化。

所有表均采用标准库 sqlite3，n 条记录按主键 upsert（INSERT ... ON CONFLICT），
重复写入同一记录会覆盖旧值（幂等），适合“同步并写入”的离线流程。

表：
- daily_totals：每日活动汇总（date 主键，来自 7/3 今日汇总）；
- heart_rate：心率时间序列（(ts, source) 唯一，来自 7/3 / 23/10 等）；
- sleep：睡眠分段（(start_ts, type) 唯一，来自 7/13）；
- workouts：运动记录（number 主键，来自 23/8 汇总，raw 存原始字节）。
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class HealthStore:
    """SQLite 健康数据存储（thread-unsafe，供单线程异步流程使用）。"""

    def __init__(self, path: str | Path | None = None) -> None:
        db_path = str(path) if path is not None else ":memory:"
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS daily_totals (
                date TEXT PRIMARY KEY,
                total_steps INTEGER,
                total_calories INTEGER,
                total_distance INTEGER,
                heart_rate INTEGER,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS heart_rate (
                ts INTEGER NOT NULL,
                rate INTEGER NOT NULL,
                source TEXT NOT NULL DEFAULT 'fitness',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (ts, source)
            );
            CREATE TABLE IF NOT EXISTS sleep (
                start_ts INTEGER NOT NULL,
                end_ts INTEGER,
                type INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (start_ts, type)
            );
            CREATE TABLE IF NOT EXISTS workouts (
                number INTEGER PRIMARY KEY,
                start_time INTEGER,
                end_time INTEGER,
                calories INTEGER,
                distance INTEGER,
                step_count INTEGER,
                total_time INTEGER,
                type INTEGER,
                status INTEGER,
                workout_load INTEGER,
                raw BLOB,
                updated_at TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    # -- daily_totals -------------------------------------------------------
    def upsert_daily_totals(
        self,
        date: str,
        total_steps: int | None = None,
        total_calories: int | None = None,
        total_distance: int | None = None,
        heart_rate: int | None = None,
    ) -> None:
        """写入/更新某日汇总（缺失字段不覆盖现有值）。"""
        now = _now_iso()
        self._conn.execute(
            """
            INSERT INTO daily_totals (date, total_steps, total_calories, total_distance, heart_rate, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(date) DO UPDATE SET
                total_steps = COALESCE(excluded.total_steps, daily_totals.total_steps),
                total_calories = COALESCE(excluded.total_calories, daily_totals.total_calories),
                total_distance = COALESCE(excluded.total_distance, daily_totals.total_distance),
                heart_rate = COALESCE(excluded.heart_rate, daily_totals.heart_rate),
                updated_at = excluded.updated_at
            """,
            (date, total_steps, total_calories, total_distance, heart_rate, now),
        )
        self._conn.commit()

    def get_daily_totals(self, date: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM daily_totals WHERE date = ?", (date,)
        ).fetchone()
        return dict(row) if row is not None else None

    def list_daily_totals(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM daily_totals ORDER BY date DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    # -- heart_rate ---------------------------------------------------------
    def upsert_heart_rate(self, ts: int, rate: int, source: str = "fitness") -> None:
        now = _now_iso()
        self._conn.execute(
            """
            INSERT INTO heart_rate (ts, rate, source, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ts, source) DO UPDATE SET
                rate = excluded.rate,
                updated_at = excluded.updated_at
            """,
            (ts, rate, source, now),
        )
        self._conn.commit()

    def list_heart_rate(self, limit: int = 1000) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM heart_rate ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    # -- sleep --------------------------------------------------------------
    def upsert_sleep(self, start_ts: int, type_: int, end_ts: int | None = None) -> None:
        now = _now_iso()
        self._conn.execute(
            """
            INSERT INTO sleep (start_ts, end_ts, type, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(start_ts, type) DO UPDATE SET
                end_ts = COALESCE(excluded.end_ts, sleep.end_ts),
                updated_at = excluded.updated_at
            """,
            (start_ts, end_ts, type_, now),
        )
        self._conn.commit()

    def list_sleep(self, limit: int = 1000) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM sleep ORDER BY start_ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    # -- workouts -----------------------------------------------------------
    def upsert_workout(
        self,
        number: int,
        start_time: int | None = None,
        end_time: int | None = None,
        calories: int | None = None,
        distance: int | None = None,
        step_count: int | None = None,
        total_time: int | None = None,
        type_: int | None = None,
        status: int | None = None,
        workout_load: int | None = None,
        raw: bytes | None = None,
    ) -> None:
        now = _now_iso()
        self._conn.execute(
            """
            INSERT INTO workouts (
                number, start_time, end_time, calories, distance, step_count,
                total_time, type, status, workout_load, raw, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(number) DO UPDATE SET
                start_time = COALESCE(excluded.start_time, workouts.start_time),
                end_time = COALESCE(excluded.end_time, workouts.end_time),
                calories = COALESCE(excluded.calories, workouts.calories),
                distance = COALESCE(excluded.distance, workouts.distance),
                step_count = COALESCE(excluded.step_count, workouts.step_count),
                total_time = COALESCE(excluded.total_time, workouts.total_time),
                type = COALESCE(excluded.type, workouts.type),
                status = COALESCE(excluded.status, workouts.status),
                workout_load = COALESCE(excluded.workout_load, workouts.workout_load),
                raw = COALESCE(excluded.raw, workouts.raw),
                updated_at = excluded.updated_at
            """,
            (
                number, start_time, end_time, calories, distance, step_count,
                total_time, type_, status, workout_load, raw, now,
            ),
        )
        self._conn.commit()

    def list_workouts(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM workouts ORDER BY number DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> HealthStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = ["HealthStore"]

