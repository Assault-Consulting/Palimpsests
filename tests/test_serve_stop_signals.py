# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""A serve asked to terminate closes its chain before the process ends.

SIGTERM is what a service manager or a container runtime sends for an
orderly stop; CTRL_BREAK is its nearest relative on Windows. uvicorn shuts
down on either and raises the signal again, which used to end the process
before the chain received ``WRITER_CLOSE``.
"""
from __future__ import annotations

import os
import pytest
import signal
import socket
import subprocess
import sys
import time

pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")

from palimpsests.audit.reader import AuditReader  # noqa: E402

WINDOWS = sys.platform == "win32"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start(tmp_path, port: int) -> subprocess.Popen:
    env = dict(os.environ)
    env.update({
        "PALIMPSESTS_CONFIG_DIR": str(tmp_path / "cfg"),
        "PALIMPSESTS_ALLOW_UNENCRYPTED_AUDIT": "1",
        "PALIMPSESTS_SERVE_API_KEY": "test",
        "PYTHONUNBUFFERED": "1",
    })
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
    proc = subprocess.Popen(
        [sys.executable, "-c",
         "from palimpsests.cli import main; main()", "serve", "--port", str(port)],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        creationflags=flags,
    )
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"the serve did not start: {proc.stderr.read()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return proc
        except OSError:
            time.sleep(0.2)
    proc.kill()
    raise AssertionError("the serve did not listen within a minute")


def _stop_and_read(tmp_path, signum: int) -> tuple[int, str]:
    proc = _start(tmp_path, _free_port())
    try:
        proc.send_signal(signum)
        _, err = proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
    return proc.returncode, err


def test_a_serve_asked_to_terminate_closes_its_chain(tmp_path) -> None:
    signum = signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM
    code, err = _stop_and_read(tmp_path, signum)
    assert "audit chain closed: " in err, err
    with AuditReader.open(tmp_path / "cfg" / "serve.pala") as reader:
        report = reader.verify()
        codes = [a.code for a in report.advisory.items]
    assert "boot_ended_without_close" not in codes
    assert f"audit chain closed: {_count(tmp_path)} record(s)" in err
    # the process still ends the way the signal ends it
    if WINDOWS:
        assert code != 0
    else:
        assert code == -signal.SIGTERM


def _count(tmp_path) -> int:
    with AuditReader.open(tmp_path / "cfg" / "serve.pala") as reader:
        return sum(1 for _ in reader.records())


@pytest.mark.skipif(WINDOWS, reason="an interrupt cannot be sent to one child on Windows")
def test_an_interrupt_still_closes_the_chain(tmp_path) -> None:
    code, err = _stop_and_read(tmp_path, signal.SIGINT)
    assert "audit chain closed: " in err, err
    assert _count(tmp_path) == 4
