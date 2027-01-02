"""Offline regression tests for CheckpointManager and LocalFileCheckpointStore hardening."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mcp_stress_test.models import ScanResult, ToolParameter, ToolSchema
from mcp_stress_test.scanner.checkpoint import (
    CheckpointManager,
    LocalFileCheckpointStore,
    _atomic_write_text,
)


@pytest.fixture
def sample_tool() -> ToolSchema:
    return ToolSchema(
        name="read_file",
        description="Read the contents of a file at the specified path.",
        parameters=[
            ToolParameter(
                name="path",
                type="string",
                description="File path to read",
                required=True,
            ),
        ],
    )


def _sample_scan_result() -> ScanResult:
    return ScanResult(
        tool_name="read_file",
        score=90.0,
        grade="A",
        threats_detected=[],
        scanner_version="test",
        scan_duration_ms=4.0,
    )


# =============================================================================
# Insight ac7d87c9: Path traversal & missing/empty integrity hash
# =============================================================================


class TestCheckpointPathTraversal:
    """Reject path-traversal identifiers in session and checkpoint operations."""

    @pytest.mark.parametrize(
        "bad_session_id",
        [
            "../outside",
            "..\\outside",
            "nested/session",
            "nested\\session",
            "/abs",
            "C:evil",
            ".",
            "..",
            "",
            "bad\x00id",
        ],
    )
    def test_rejects_traversal_session_id(self, tmp_path: Path, bad_session_id: str) -> None:
        storage_dir = tmp_path / "checkpoints"
        with pytest.raises(ValueError, match="Invalid session_id"):
            CheckpointManager(storage_dir=storage_dir, session_id=bad_session_id)

    @pytest.mark.parametrize(
        "bad_checkpoint_id",
        [
            "../outside",
            "..\\outside",
            "sub/cp",
            "sub\\cp",
            "/abs",
            "C:evil",
            ".",
            "..",
            "",
            "cp\x00evil",
        ],
    )
    def test_restore_and_delete_reject_traversal_checkpoint_id(
        self, tmp_path: Path, bad_checkpoint_id: str
    ) -> None:
        outside_file = tmp_path / "outside.json"
        outside_file.write_text(json.dumps({"secret": "do-not-touch"}), encoding="utf-8")

        storage_dir = tmp_path / "checkpoints"
        manager = CheckpointManager(storage_dir=storage_dir, session_id="safe_session")

        with pytest.raises(ValueError, match="Invalid checkpoint_id"):
            manager.restore_checkpoint(bad_checkpoint_id)

        with pytest.raises(ValueError, match="Invalid checkpoint_id"):
            manager.delete_checkpoint(bad_checkpoint_id)

        assert outside_file.exists()
        assert json.loads(outside_file.read_text(encoding="utf-8")) == {"secret": "do-not-touch"}

    def test_list_checkpoints_ignores_traversal_entries_in_session_file(
        self, tmp_path: Path, sample_tool: ToolSchema
    ) -> None:
        storage_dir = tmp_path / "checkpoints"
        manager = CheckpointManager(storage_dir=storage_dir, session_id="safe_session")
        cp = manager.create_checkpoint(tool=sample_tool, scan_results=[_sample_scan_result()])

        # Place a valid-looking checkpoint JSON outside storage_dir and inject a traversal ID.
        outside_cp = tmp_path / "outside.json"
        outside_cp.write_text(
            (storage_dir / f"{cp.checkpoint_id}.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        manager.state.checkpoints.append("../outside")

        listed = manager.list_checkpoints()
        assert [item.checkpoint_id for item in listed] == [cp.checkpoint_id]


class TestLocalFileCheckpointStoreIntegrity:
    """Reject tampered payloads when integrity_hash is missing, empty, or invalid."""

    @pytest.mark.parametrize("tampered_hash", ["", None, 123, "0" * 64])
    def test_thaw_rejects_missing_empty_or_wrong_hash(
        self, tmp_path: Path, tampered_hash: object
    ) -> None:
        store = LocalFileCheckpointStore(tmp_path / "windows")
        store.freeze("win1", {"invocation_count": 1})

        window_file = store._path("win1")
        record = json.loads(window_file.read_text(encoding="utf-8"))
        record["payload"]["invocation_count"] = 999
        record["integrity_hash"] = tampered_hash
        window_file.write_text(json.dumps(record), encoding="utf-8")

        with pytest.raises(ValueError, match="integrity"):
            store.thaw("win1")

    def test_thaw_rejects_omitted_integrity_hash_key(self, tmp_path: Path) -> None:
        store = LocalFileCheckpointStore(tmp_path / "windows")
        store.freeze("win_missing", {"invocation_count": 2})

        window_file = store._path("win_missing")
        record = json.loads(window_file.read_text(encoding="utf-8"))
        record["payload"]["invocation_count"] = 777
        del record["integrity_hash"]
        window_file.write_text(json.dumps(record), encoding="utf-8")

        with pytest.raises(ValueError, match="missing integrity hash"):
            store.thaw("win_missing")

    def test_thaw_rejects_truncated_json(self, tmp_path: Path) -> None:
        store = LocalFileCheckpointStore(tmp_path / "windows")
        store.freeze("win_trunc", {"invocation_count": 1})
        store._path("win_trunc").write_text('{"name": "win_trunc", "payload": {', encoding="utf-8")

        with pytest.raises(ValueError, match="invalid JSON"):
            store.thaw("win_trunc")


# =============================================================================
# Insight 7436023c: Restore verification, state persistence, cleanup, atomicity
# =============================================================================


class TestCheckpointRestoreAndCleanup:
    """Restore uses verified frozen windows, persists state, and cleanup handles zero."""

    def test_restore_uses_verified_frozen_window_over_tampered_checkpoint_json(
        self, tmp_path: Path, sample_tool: ToolSchema
    ) -> None:
        manager = CheckpointManager(storage_dir=tmp_path, session_id="sess1")
        manager.increment_invocation()
        manager.increment_invocation()
        cp = manager.create_checkpoint(tool=sample_tool, scan_results=[_sample_scan_result()])

        # Tamper with the unverified checkpoint JSON file while the frozen window stays intact.
        cp_file = tmp_path / f"{cp.checkpoint_id}.json"
        tampered = json.loads(cp_file.read_text(encoding="utf-8"))
        tampered["invocation_count"] = 999
        tampered["tool_state"]["description"] = "TAMPERED DESCRIPTION"
        cp_file.write_text(json.dumps(tampered), encoding="utf-8")

        restored = manager.restore_checkpoint(cp.checkpoint_id)
        assert restored.invocation_count == 2
        assert restored.tool_state["description"] == sample_tool.description
        assert manager.state.current_invocation == 2

    def test_restore_does_not_mutate_state_on_failed_verification(
        self, tmp_path: Path, sample_tool: ToolSchema
    ) -> None:
        manager = CheckpointManager(storage_dir=tmp_path, session_id="sess_verify")
        manager.increment_invocation()
        cp = manager.create_checkpoint(tool=sample_tool, scan_results=[])

        # Advance session to invocation 5.
        for _ in range(4):
            manager.increment_invocation()
        assert manager.state.current_invocation == 5

        # Tamper with the frozen window so verification fails.
        window_name = cp.metadata["window_name"]
        window_file = manager._store._path(window_name)  # type: ignore[union-attr]
        record = json.loads(window_file.read_text(encoding="utf-8"))
        record["payload"]["invocation_count"] = 999
        window_file.write_text(json.dumps(record), encoding="utf-8")

        with pytest.raises(ValueError, match="integrity check failed"):
            manager.restore_checkpoint(cp.checkpoint_id)

        # Session state in memory and on disk must remain at 5.
        assert manager.state.current_invocation == 5
        reloaded = CheckpointManager(storage_dir=tmp_path, session_id="sess_verify")
        assert reloaded.state.current_invocation == 5

    def test_restore_rejects_missing_frozen_window_when_store_backed(
        self, tmp_path: Path, sample_tool: ToolSchema
    ) -> None:
        manager = CheckpointManager(storage_dir=tmp_path, session_id="sess_missing_win")
        cp = manager.create_checkpoint(tool=sample_tool, scan_results=[])

        window_name = cp.metadata["window_name"]
        manager._store._path(window_name).unlink()  # type: ignore[union-attr]

        with pytest.raises(ValueError, match="Frozen window missing"):
            manager.restore_checkpoint(cp.checkpoint_id)

    def test_restore_persists_invocation_count_across_session_resume(
        self, tmp_path: Path, sample_tool: ToolSchema
    ) -> None:
        manager = CheckpointManager(storage_dir=tmp_path, session_id="sess_resume")
        manager.increment_invocation()
        manager.increment_invocation()
        cp = manager.create_checkpoint(tool=sample_tool, scan_results=[])

        for _ in range(5):
            manager.increment_invocation()
        assert manager.state.current_invocation == 7

        restored = manager.restore_checkpoint(cp.checkpoint_id)
        assert restored.invocation_count == 2
        assert manager.state.current_invocation == 2

        # Resuming with a new CheckpointManager instance must observe invocation 2.
        resumed = CheckpointManager(storage_dir=tmp_path, session_id="sess_resume")
        assert resumed.state.current_invocation == 2

    def test_cleanup_keep_latest_zero_deletes_all_checkpoints(
        self, tmp_path: Path, sample_tool: ToolSchema
    ) -> None:
        manager = CheckpointManager(storage_dir=tmp_path, session_id="sess_clean")
        for _ in range(3):
            manager.increment_invocation()
            manager.create_checkpoint(tool=sample_tool, scan_results=[])

        deleted = manager.cleanup(keep_latest=0)
        assert deleted == 3
        assert manager.list_checkpoints() == []
        assert manager.state.checkpoints == []

    def test_cleanup_rejects_negative_keep_latest(self, tmp_path: Path) -> None:
        manager = CheckpointManager(storage_dir=tmp_path, session_id="sess_neg")
        with pytest.raises(ValueError, match="non-negative"):
            manager.cleanup(keep_latest=-1)

    def test_truncated_session_and_checkpoint_files_do_not_crash_resume_or_list(
        self, tmp_path: Path, sample_tool: ToolSchema
    ) -> None:
        manager = CheckpointManager(storage_dir=tmp_path, session_id="sess_trunc")
        cp1 = manager.create_checkpoint(tool=sample_tool, scan_results=[])
        cp2 = manager.create_checkpoint(tool=sample_tool, scan_results=[])

        # Truncate cp1 JSON file; list_checkpoints must skip it and return cp2.
        (tmp_path / f"{cp1.checkpoint_id}.json").write_text('{"checkpoint_id": ', encoding="utf-8")
        listed = manager.list_checkpoints()
        assert [cp.checkpoint_id for cp in listed] == [cp2.checkpoint_id]
        latest = manager.get_latest_checkpoint()
        assert latest is not None
        assert latest.checkpoint_id == cp2.checkpoint_id

        # Truncate session state JSON file; resuming must not crash.
        (tmp_path / "session_sess_trunc.json").write_text('{"session_id": ', encoding="utf-8")
        recovered = CheckpointManager(storage_dir=tmp_path, session_id="sess_trunc")
        assert recovered.session_id == "sess_trunc"
        assert recovered.state.current_invocation == 0

    def test_atomic_write_preserves_existing_file_on_replace_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "state.json"
        target.write_text('{"ok": true}', encoding="utf-8")

        def _boom(src: Path, dst: Path) -> None:
            raise OSError("simulated crash during replace")

        monkeypatch.setattr(os, "replace", _boom)

        with pytest.raises(OSError, match="simulated crash"):
            _atomic_write_text(target, '{"ok": false}')

        assert target.read_text(encoding="utf-8") == '{"ok": true}'
        assert list(tmp_path.glob("*.tmp")) == []
