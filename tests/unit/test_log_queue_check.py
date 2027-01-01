"""The check that runs before rsyslog on the sensors sets aside a queue damaged by a power cut."""

from __future__ import annotations

import importlib.util
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[2] / "lab/ansible/roles/sensor_tls/files/afw-log-queue-check"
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
def check():
    loader = SourceFileLoader("afw_log_queue_check", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module.main


def queue(spool: Path, size: int, write: int, read: int, files: range, text: str = "lines") -> None:
    (spool / "afw_waf_fwd.qi").write_text(
        INDEX.format(digits=len(str(size)), size=size, write=write, read=read)
    )
    for n in files:
        (spool / f"afw_waf_fwd.{n:08d}").write_text(text)
    (spool / "imfile-state:1:a").write_text("position")


@pytest.mark.parametrize(
    ("write", "text"),
    [(7, ""), (8, "lines")],
    ids=["files empty, as found on WAF01", "last file missing"],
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
    before = sorted(tmp_path.iterdir())
    check(tmp_path)
    assert sorted(tmp_path.iterdir()) == before


def test_a_cut_off_index_is_damaged(check, tmp_path):
    (tmp_path / "afw_waf_fwd.qi").write_text("<OPB:1:qq")
    check(tmp_path)
    assert not (tmp_path / "afw_waf_fwd.qi").exists()
