"""Build standalone snapshots without writing to the source database or WAL."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import struct
import time

from .crypto.decrypt import PAGE_SZ, decrypt_page, is_plain_sqlite, verify_key


@contextmanager
def snapshot_lock(directory):
    path = Path(directory) / '.refresh.lock'
    if path.is_symlink():
        raise ValueError('Refusing symlink snapshot lock')
    with path.open('a+b') as stream:
        if os.name == 'nt':
            import msvcrt
            stream.seek(0, 2)
            if stream.tell() == 0:
                stream.write(b'0')
                stream.flush()
            deadline = time.monotonic() + 120
            while True:
                try:
                    stream.seek(0)
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError('Timed out waiting for snapshot refresh')
                    time.sleep(0.1)
        else:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == 'nt':
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream, fcntl.LOCK_UN)


def fingerprints(source):
    result = {}
    for root, directories, files in os.walk(source):
        directories[:] = [d for d in directories if d != '-journal']
        for name in sorted(files):
            if not name.endswith('.db'):
                continue
            path = Path(root) / name
            stats = []
            for part in (path, Path(str(path) + '-wal')):
                try:
                    stat = part.stat()
                    stats.append([stat.st_mtime_ns, stat.st_size])
                except FileNotFoundError:
                    stats.append(None)
            result[str(path.relative_to(source))] = stats
    return result


def checksum(data, endian, state=(0, 0)):
    s0, s1 = state
    for a, b in struct.iter_unpack(endian + 'II', data):
        s0 = (s0 + a + s1) & 0xffffffff
        s1 = (s1 + b + s0) & 0xffffffff
    return s0, s1


def committed_wal(stream, key):
    """Locate the last committed version of each page in an open WAL."""
    header = stream.read(32)
    if len(header) != 32:
        raise RuntimeError('Incomplete WAL header; retry refresh')
    magic, version, size, _, salt1, salt2, c0, c1 = struct.unpack('>8I', header)
    if magic not in (0x377f0682, 0x377f0683) or version != 3007000 or size != PAGE_SZ:
        raise RuntimeError('Unsupported WAL format')
    endian = '<' if magic == 0x377f0682 else '>'
    state = checksum(header[:24], endian)
    if state != (c0, c1):
        raise RuntimeError('Invalid WAL header checksum')
    committed = {}
    pending = {}
    database_size = None
    while True:
        offset = stream.tell()
        frame = stream.read(24)
        page = stream.read(size) if len(frame) == 24 else b''
        if len(frame) != 24 or len(page) != size:
            break  # An incomplete tail is not a committed transaction.
        number, commit, s1, s2, c0, c1 = struct.unpack('>6I', frame)
        if (s1, s2) != (salt1, salt2):
            break  # Old frames left behind when SQLite reuses the WAL.
        state = checksum(frame[:8] + page, endian, state)
        if state != (c0, c1) or number == 0:
            if key and offset == 32:
                raise RuntimeError('Unsupported or damaged encrypted WAL; snapshot was preserved')
            break
        pending[number] = offset + 24
        if commit:
            committed.update(pending)
            pending.clear()
            database_size = commit
            committed = {n: off for n, off in committed.items() if n <= commit}
    return committed, database_size


def build_database(source, output, keys, previous=None):
    from contextlib import ExitStack

    output.parent.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        main = stack.enter_context(source.open('rb'))
        first = main.read(PAGE_SZ)
        main.seek(0)
        key = None
        if not is_plain_sqlite(first):
            key = next((k for k in keys if verify_key(k, first)), None)
            if key is None:
                raise RuntimeError(f'No valid cached key for {source.name}; run init')
        offsets, size = {}, None
        wal_path = Path(str(source) + '-wal')
        if wal_path.exists() and wal_path.stat().st_size:
            wal = stack.enter_context(wal_path.open('rb'))
            offsets, size = committed_wal(wal, key)
        prior = None
        hashes = b''
        if key and previous and previous.is_file():
            index = Path(str(previous) + '.pages')
            if index.is_file():
                hashes = index.read_bytes()
                prior = stack.enter_context(previous.open('rb'))
        target = stack.enter_context(output.open('wb'))
        index = stack.enter_context(Path(str(output) + '.pages').open('wb'))
        length = size * PAGE_SZ if size is not None else os.fstat(main.fileno()).st_size
        for pos in range(0, length, PAGE_SZ):
            number = pos // PAGE_SZ + 1
            if number in offsets:
                wal.seek(offsets[number])
                page = wal.read(PAGE_SZ)
            else:
                main.seek(pos)
                page = main.read(min(PAGE_SZ, length - pos))
            if key:
                page = page.ljust(PAGE_SZ, b'\0')
                digest = hashlib.blake2b(page, key=key, digest_size=16).digest()
                index.write(digest)
                old = b''
                if prior and hashes[(number-1)*16:number*16] == digest:
                    prior.seek(pos)
                    old = prior.read(PAGE_SZ)
                page = old if len(old) == PAGE_SZ else decrypt_page(key, page, number)
            target.seek(pos)
            target.write(page)
        if not key:
            target.truncate(length)
    return 'decrypted' if key else 'copied'


@contextmanager
def publish_files(staging, output, changed, removed):
    """Restore old files if publishing any database or its metadata fails."""
    import tempfile
    from .storage import owner, private_directory

    applied = []
    uid, gid, _ = owner()
    with tempfile.TemporaryDirectory(prefix='.rollback-', dir=output) as temporary:
        backup = Path(temporary)
        for name in set(changed) | set(removed):
            target = output / name
            if output.resolve() not in target.resolve().parents or target.is_symlink():
                raise RuntimeError('Snapshot path escapes output directory or is a symlink')
            private_directory(target.parent)
            if target.exists():
                saved = backup / name
                saved.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.link(target, saved)
                except OSError:
                    shutil.copy2(target, saved)
        try:
            for name in changed:
                if uid is not None:
                    os.chown(staging / name, uid, gid)
                os.replace(staging / name, output / name)
                applied.append(name)
            for name in removed:
                (output / name).unlink(missing_ok=True)
                applied.append(name)
            yield
        except BaseException:
            for name in reversed(applied):
                saved = backup / name
                if saved.exists():
                    os.replace(saved, output / name)
                else:
                    (output / name).unlink(missing_ok=True)
            raise
