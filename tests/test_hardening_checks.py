# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""Three things checked because a sibling project tripped on them.

Each was a real defect there. Here one needed a small fix (a directory
compared by name with ``..`` in it) and two held as they were (a child
process and the journal lock; a log read while its writer holds it).
The tests keep it so.
"""
from __future__ import annotations


def test_the_keys_directory_check_sees_through_dot_dot_even_unresolved(tmp_path, monkeypatch):
    from palimpsests.server import chain_config
    from pathlib import Path

    chain = tmp_path / "chain"
    chain.mkdir()
    assert chain_config._inside(chain / "missing" / "..", chain)
    assert chain_config._inside(chain / "missing" / ".." / "keys", chain)
    assert not chain_config._inside(chain / ".." / "keys", chain)

    def cannot(self, *a, **k):
        raise OSError("a loop of links")

    monkeypatch.setattr(Path, "resolve", cannot)    # the fallback, by name alone
    assert chain_config._inside(chain / "missing" / "..", chain)
    assert chain_config._inside(chain / "a" / ".." / "keys", chain)
    assert not chain_config._inside(chain / ".." / "keys", chain)


def test_a_child_process_does_not_keep_the_journal_lock(tmp_path):
    """A process started while the lock is held must not go on holding it
    after the parent lets go: the next writer takes it at once."""
    import subprocess
    import sys
    import time
    from palimpsests.audit._oslock import ExclusiveLock

    store = tmp_path / "chain.pala"
    lock = ExclusiveLock(store)
    lock.acquire(blocking=False)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
    try:
        lock.release()
        began = time.monotonic()
        again = ExclusiveLock(store)
        again.acquire(blocking=False)               # raises LockHeld if the child holds it
        again.release()
        assert time.monotonic() - began < 1.0
    finally:
        child.kill()
        child.wait()


def test_a_log_is_verified_while_its_writer_still_holds_it(tmp_path):
    """On every platform: the writer keeps the file open and locked, and
    a reader in the same and in another process still reads and checks
    what has been written so far."""
    import subprocess
    import sys
    from palimpsests.audit.pala_writer import PalaWriter
    from palimpsests.audit.reader import AuditReader

    path = tmp_path / "live.pala"
    writer = PalaWriter(path)
    try:
        writer.genesis()
        writer.boot()
        writer.model_load(b"\x11" * 32, b"\x22" * 32)
        head = writer.anchor()
        with AuditReader.open(path) as reader:
            assert reader.record_count >= 3
        done = subprocess.run(
            [sys.executable, "-m", "palimpsests.cli", "pala", "verify", str(path),
             "--anchor", head.hex()],
            capture_output=True, text=True,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        writer.model_load(b"\x33" * 32, b"\x22" * 32)   # and it goes on writing
    finally:
        writer.close()
