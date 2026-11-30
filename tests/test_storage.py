"""SQLite 健康数据存储（storage.py）的单元测试：schema、upsert 幂等、查询。"""

import sqlite3
from pathlib import Path

import pytest

from huawei_gt2.storage import HealthStore


@pytest.fixture()
def store(tmp_path) -> HealthStore:
    s = HealthStore(tmp_path / "health.sqlite")
    yield s
    s.close()


class TestSchema:
    def test_tables_created(self, store: HealthStore):
        tables = {
            row[0]
            for row in store._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        for name in ("daily_totals", "heart_rate", "sleep", "workouts"):
            assert name in tables, f"缺少表 {name}"

    def test_default_in_memory(self):
        store = HealthStore()
        try:
            store.upsert_daily_totals("2024-06-01", total_steps=1)
            assert store.get_daily_totals("2024-06-01") is not None
        finally:
            store.close()


class TestDailyTotals:
    def test_upsert_and_read(self, store: HealthStore):
        store.upsert_daily_totals(
            "2024-06-01", total_steps=8000, total_calories=300, total_distance=5000, heart_rate=72
        )
        row = store.get_daily_totals("2024-06-01")
        assert row is not None
        assert row["date"] == "2024-06-01"
        assert row["total_steps"] == 8000
        assert row["total_calories"] == 300
        assert row["total_distance"] == 5000
        assert row["heart_rate"] == 72
        assert row["updated_at"] is not None

    def test_missing_date_returns_none(self, store: HealthStore):
        assert store.get_daily_totals("2024-01-01") is None

    def test_upsert_is_idempotent(self, store: HealthStore):
        store.upsert_daily_totals("2024-06-01", total_steps=8000)
        store.upsert_daily_totals("2024-06-01", total_steps=8000)
        rows = store.list_daily_totals()
        assert len(rows) == 1
        assert rows[0]["total_steps"] == 8000

    def test_partial_update_keeps_existing_fields(self, store: HealthStore):
        store.upsert_daily_totals("2024-06-02", total_steps=8000)
        store.upsert_daily_totals("2024-06-02", total_calories=300)
        row = store.get_daily_totals("2024-06-02")
        assert row["total_steps"] == 8000
        assert row["total_calories"] == 300

    def test_list_ordered_by_date_desc(self, store: HealthStore):
        store.upsert_daily_totals("2024-06-01", total_steps=1)
        store.upsert_daily_totals("2024-06-02", total_steps=2)
        rows = store.list_daily_totals()
        assert [r["date"] for r in rows] == ["2024-06-02", "2024-06-01"]


class TestHeartRate:
    def test_upsert_and_read(self, store: HealthStore):
        store.upsert_heart_rate(1717296000, 80)
        store.upsert_heart_rate(1717296060, 82)
        rows = store.list_heart_rate()
        assert len(rows) == 2
        assert rows[0]["ts"] == 1717296060
        assert rows[0]["rate"] == 82

    def test_upsert_is_idempotent(self, store: HealthStore):
        store.upsert_heart_rate(1717296000, 80)
        store.upsert_heart_rate(1717296000, 85)
        rows = store.list_heart_rate()
        assert len(rows) == 1
        assert rows[0]["rate"] == 85


class TestSleep:
    def test_upsert_and_read(self, store: HealthStore):
        store.upsert_sleep(1717296000, type_=2, end_ts=1717306000)
        rows = store.list_sleep()
        assert len(rows) == 1
        assert rows[0]["type"] == 2
        assert rows[0]["end_ts"] == 1717306000

    def test_upsert_is_idempotent(self, store: HealthStore):
        store.upsert_sleep(1717296000, type_=2)
        store.upsert_sleep(1717296000, type_=2, end_ts=1717306000)
        rows = store.list_sleep()
        assert len(rows) == 1
        assert rows[0]["end_ts"] == 1717306000


class TestWorkouts:
    def test_upsert_and_read(self, store: HealthStore):
        raw = b"\x00\x01\x02\x03"
        store.upsert_workout(
            number=100,
            start_time=1717296000,
            end_time=1717300000,
            calories=400,
            distance=6000,
            step_count=9000,
            total_time=3600,
            type_=1,
            status=1,
            workout_load=120,
            raw=raw,
        )
        rows = store.list_workouts()
        assert len(rows) == 1
        row = rows[0]
        assert row["number"] == 100
        assert row["calories"] == 400
        assert row["step_count"] == 9000
        assert row["raw"] == raw

    def test_upsert_is_idempotent(self, store: HealthStore):
        store.upsert_workout(number=100, calories=400)
        store.upsert_workout(number=100, calories=410)
        rows = store.list_workouts()
        assert len(rows) == 1
        assert rows[0]["calories"] == 410

    def test_persistent_db_file(self, tmp_path: Path):
        path = tmp_path / "health.sqlite"
        store = HealthStore(path)
        try:
            assert path.exists()
            store.upsert_daily_totals("2024-06-01", total_steps=1)
        finally:
            store.close()
        # 新打开的连接应能读到已提交的数据
        again = HealthStore(path)
        try:
            row = again.get_daily_totals("2024-06-01")
            assert row is not None
            assert row["total_steps"] == 1
        finally:
            again.close()

    def test_raw_blob_roundtrip(self, store: HealthStore):
        raw = sqlite3.Binary(b"\x00\x01\xff")
        store.upsert_workout(number=7, raw=raw)
        assert store.list_workouts()[0]["raw"] == bytes(raw)
