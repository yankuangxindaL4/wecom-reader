"""Build standalone SQLite snapshots without writing to the source database or WAL."""

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import struct

from ..crypto.decrypt import PAGE_SZ, decrypt_page, is_plain_sqlite, verify_key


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
