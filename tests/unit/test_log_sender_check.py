"""The check that runs before rsyslog on the sensors keeps the log complete after a power cut."""

from __future__ import annotations

import importlib.util
import json
import os
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[2] / "lab/ansible/roles/sensor_tls/files/afw-log-sender-check"
)
INDEX = """<OPB:1:qqueue:1:
+iQueueSize:2:{digits}:{size}:
>End
.
<Obj:1:strm:1:
+iCurrFNum:2:1:{write}:
+pszFName:1:11:afw_waf_fwd:
+iCurrOffs:2:1:5:
>End
.
<Obj:1:strm:1:
+iCurrFNum:2:1:{read}:
+pszFName:1:11:afw_waf_fwd:
+iCurrOffs:2:1:0:
>End
.
"""


@pytest.fixture
def check(monkeypatch):
    loader = SourceFileLoader("afw_log_sender_check", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    monkeypatch.setattr(module, "RESEND", 100)
    return lambda spool, what="start": module.main(what, spool, spool)


def queue(spool: Path, size: int, write: int, read: int, files: range, text: str = "lines") -> None:
    (spool / "afw_waf_fwd.qi").write_text(
        INDEX.format(digits=len(str(size)), size=size, write=write, read=read)
    )
    for n in files:
        (spool / f"afw_waf_fwd.{n:08d}").write_text(text)
    (spool / "imfile-state:1:a").write_text("position")


@pytest.mark.parametrize(
    ("write", "text"),
    [(7, ""), (8, "lines"), (7, "line")],
    ids=["files empty, as found on WAF01", "last file missing", "last file too short"],
)
def test_a_damaged_queue_is_set_aside_completely(check, tmp_path, write, text):
    queue(tmp_path, 5499, write=write, read=1, files=range(1, 8), text=text)
    check(tmp_path)
    assert not list(tmp_path.glob("afw_waf_fwd.*"))
    assert len(list(tmp_path.glob("damaged/*/afw_waf_fwd.*"))) == 8  # kept, not deleted
    assert (tmp_path / "imfile-state:1:a").exists()


@pytest.mark.parametrize(("size", "files"), [(5499, range(1, 9)), (0, range(0))])
def test_a_usable_queue_is_left_alone(check, tmp_path, size, files):
    queue(tmp_path, size, write=8, read=1, files=files)
    before = sorted(tmp_path.glob("*fwd*"))
    check(tmp_path)
    assert sorted(tmp_path.glob("*fwd*")) == before


def test_a_cut_off_index_is_damaged(check, tmp_path):
    (tmp_path / "afw_waf_fwd.qi").write_text("<OPB:1:qq")
    check(tmp_path)
    assert not (tmp_path / "afw_waf_fwd.qi").exists()


LINE = "a request of 20 byte\n"


def log(folder: Path, lines: int, position: int) -> Path:
    path = folder / "waf-access.log"
    path.write_text(LINE * lines)
    state = folder / f"imfile-state:{path.stat().st_ino}:0123"
    state.write_text(json.dumps({"filename": str(path), "prev_was_nl": 0, "curr_offs": position}))
    return state


def position(state: Path) -> int:
    return json.loads(state.read_text())["curr_offs"]


def test_after_a_power_cut_the_end_of_the_log_is_sent_again_from_a_whole_line(check, tmp_path):
    state = log(tmp_path, lines=50, position=50 * 21)
    check(tmp_path)
    assert 50 * 21 - 100 <= position(state) < 50 * 21 and position(state) % 21 == 0


def test_after_a_clean_stop_nothing_is_sent_again(check, tmp_path):
    state = log(tmp_path, lines=50, position=50 * 21)
    check(tmp_path, "stop")
    check(tmp_path)
    assert position(state) == 50 * 21
    check(tmp_path)  # the mark counts once: this start follows a power cut
    assert position(state) < 50 * 21


def test_a_crash_is_not_a_clean_stop(check, tmp_path, monkeypatch):
    state = log(tmp_path, lines=50, position=50 * 21)
    monkeypatch.setenv("SERVICE_RESULT", "signal")
    check(tmp_path, "stop")
    check(tmp_path)
    assert position(state) < 50 * 21


def test_a_log_that_lost_its_end_is_not_sent_from_the_start(check, tmp_path):
    state = log(tmp_path, lines=40, position=50 * 21)  # the position survived, ten lines did not
    check(tmp_path)
    assert 40 * 21 - 100 <= position(state) < 40 * 21


def test_short_logs_and_unusable_positions(check, tmp_path):
    state = log(tmp_path, lines=2, position=42)
    (tmp_path / "imfile-state:1:broken").write_text("")
    check(tmp_path)
    assert position(state) == 0
    assert (tmp_path / "imfile-state:1:broken").read_text() == ""


def test_a_leftover_from_an_interrupted_check_does_not_stop_the_next_one(check, tmp_path):
    state = log(tmp_path, lines=50, position=50 * 21)
    leftover = tmp_path / "afw-new-position"
    leftover.write_text("half")
    leftover.chmod(0o400)
    check(tmp_path)
    assert position(state) < 50 * 21 and not leftover.exists()
    assert state.stat().st_mode & 0o777 == 0o600


def test_only_the_newest_position_of_a_log_is_changed_and_the_journal_says_so(
    check, tmp_path, capsys
):
    state = log(tmp_path, lines=50, position=50 * 21)
    old = state.with_name(state.name.replace("0123", "9999"))
    old.write_text(json.dumps({"filename": str(tmp_path / "waf-access.log"), "curr_offs": 7}))
    os.utime(old, (1, 1))
    check(tmp_path)
    assert position(state) < 50 * 21 and position(old) == 7
    assert "waf-access.log is sent again from byte" in capsys.readouterr().err


@pytest.mark.parametrize("gone", [1, 4])
def test_a_gap_anywhere_in_the_queue_is_damage(check, tmp_path, gone):
    queue(tmp_path, 5499, write=8, read=1, files=range(1, 9))
    part = tmp_path / f"afw_waf_fwd.{gone:08d}"
    part.write_text("")
    check(tmp_path)
    assert not list(tmp_path.glob("afw_waf_fwd.*"))


def test_files_without_their_index_are_set_aside_and_only_two_queues_are_kept(check, tmp_path):
    for n in range(4):
        (tmp_path / "afw_waf_fwd.00000001").write_text(f"{n}")
        check(tmp_path)
    kept = sorted(tmp_path.glob("damaged/*/afw_waf_fwd.00000001"))
    assert [p.read_text() for p in kept] == ["2", "3"]


def test_a_full_disk_does_not_prevent_the_resend(check, tmp_path, monkeypatch, capsys):
    state = log(tmp_path, lines=50, position=50 * 21)
    queue(tmp_path, 5499, write=8, read=1, files=range(1, 8))

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "mkdir", full)
    check(tmp_path)
    assert position(state) < 50 * 21 and "No space left" in capsys.readouterr().err


def test_a_full_disk_does_not_keep_the_mark_of_a_clean_stop(check, tmp_path, monkeypatch):
    queue(tmp_path, 5499, write=8, read=1, files=range(1, 8))
    check(tmp_path, "stop")
    monkeypatch.setattr(Path, "rename", lambda *a: (_ for _ in ()).throw(OSError(28, "full")))
    check(tmp_path)
    assert not (tmp_path / "afw-stopped-cleanly").exists()


@pytest.mark.parametrize("content", ["[]", "1", "null", '{"filename": null, "curr_offs": 1}'])
def test_one_strange_position_file_does_not_stop_the_others(check, tmp_path, content):
    state = log(tmp_path, lines=50, position=50 * 21)
    (tmp_path / "imfile-state:1:newer").write_text(content)
    check(tmp_path)
    assert position(state) < 50 * 21


def test_the_new_position_belongs_to_the_user_rsyslog_runs_as(check, tmp_path, monkeypatch):
    given = []
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: given.append((uid, gid)))
    state = log(tmp_path, lines=50, position=50 * 21)
    owner = (state.stat().st_uid, state.stat().st_gid)
    check(tmp_path)
    assert given == [owner]


def test_a_file_shorter_than_the_position_read_from_it_is_damage(check, tmp_path):
    queue(tmp_path, 5499, write=8, read=1, files=range(1, 9))
    index = tmp_path / "afw_waf_fwd.qi"
    index.write_text(index.read_text().replace("+iCurrOffs:2:1:0:", "+iCurrOffs:2:2:70:"))
    check(tmp_path)
    assert not index.exists()
