# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""A payload key is read only from a file that is plainly the key's own.

Writing was careful already (created exclusively, owner-only, synced).
Reading took whatever file bore the name. These hold the read side: a
link, a file others can read, a file of the wrong size and a file
swapped between being looked at and being opened are each left where
they are and not used, with a warning that says why.
"""
from __future__ import annotations

import logging
import os
import pytest
import stat
from palimpsests.audit.payload_keys import KEY_LEN, PayloadKeyStore

SEGMENT = bytes(range(32))
posix = pytest.mark.skipif(os.name != "posix", reason="file modes and links as POSIX has them")


def _store(tmp_path):
    store = PayloadKeyStore(tmp_path / "keys")
    key_id, key, created = store.for_segment(SEGMENT)
    assert created and len(key) == KEY_LEN
    return store, key_id, key, store.path_of(key_id)


def test_a_key_the_store_wrote_is_read_back_and_is_the_owners_alone(tmp_path):
    store, key_id, key, path = _store(tmp_path)
    assert store.load(key_id) == key
    assert store.for_segment(SEGMENT) == (key_id, key, False)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700


@posix
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660, 0o666, 0o644])
def test_a_key_file_others_can_read_or_write_is_not_used(tmp_path, caplog, mode):
    store, key_id, key, path = _store(tmp_path)
    os.chmod(path, mode)
    with caplog.at_level(logging.WARNING):
        assert store.load(key_id) is None
    assert "others can read or write it" in caplog.text and "chmod 600" in caplog.text
    assert path.read_bytes() == key                 # left where it is, as it is
    os.chmod(path, 0o600)
    assert store.load(key_id) == key                # and used again once it is the owner's alone


@posix
def test_a_link_is_not_followed_to_a_key(tmp_path, caplog):
    store, key_id, key, path = _store(tmp_path)
    elsewhere = tmp_path / "elsewhere.key"
    elsewhere.write_bytes(os.urandom(KEY_LEN))
    os.chmod(elsewhere, 0o600)
    path.unlink()
    path.symlink_to(elsewhere)
    with caplog.at_level(logging.WARNING):
        assert store.load(key_id) is None
    assert "it is a link" in caplog.text


@pytest.mark.parametrize("size", [0, 31, 33, 64])
def test_a_file_that_does_not_hold_exactly_32_bytes_is_not_used(tmp_path, caplog, size):
    store, key_id, _, path = _store(tmp_path)
    if os.name == "posix":
        os.chmod(path, 0o600)
    path.write_bytes(b"k" * size)
    with caplog.at_level(logging.WARNING):
        assert store.load(key_id) is None
    assert "does not hold exactly 32 bytes" in caplog.text


@posix
def test_a_file_swapped_between_the_look_and_the_open_is_not_used(tmp_path, caplog, monkeypatch):
    store, key_id, key, path = _store(tmp_path)
    real_open = os.open

    def swap_then_open(target, flags, *a, **k):
        if str(target) == str(path):
            other = path.with_name("swap")
            other.write_bytes(os.urandom(KEY_LEN))
            os.chmod(other, 0o600)
            os.replace(other, path)                 # the name now leads to another file
        return real_open(target, flags, *a, **k)

    monkeypatch.setattr(os, "open", swap_then_open)
    with caplog.at_level(logging.WARNING):
        assert store.load(key_id) is None
    assert "replaced between being looked at and being opened" in caplog.text


def test_a_directory_under_a_key_s_name_is_not_a_key(tmp_path, caplog):
    store, key_id, _, path = _store(tmp_path)
    path.unlink()
    path.mkdir()
    with caplog.at_level(logging.WARNING):
        assert store.load(key_id) is None
    assert "not a regular file" in caplog.text


@posix
def test_a_segment_whose_key_file_is_not_used_gets_a_new_key_under_a_new_id(tmp_path, caplog):
    """As before for a file of the wrong size: the id is not given again,
    the file stays, and the chain shows the new key by its id."""
    store, key_id, key, path = _store(tmp_path)
    os.chmod(path, 0o644)
    with caplog.at_level(logging.WARNING):
        new_id, new_key, created = store.for_segment(SEGMENT)
    assert created and new_id != key_id and new_key != key
    assert path.exists() and "is not used" in caplog.text
    assert stat.S_IMODE(os.stat(store.path_of(new_id)).st_mode) == 0o600
    # and from then on that one is the segment's key: no third is made
    assert store.for_segment(SEGMENT) == (new_id, new_key, False)

