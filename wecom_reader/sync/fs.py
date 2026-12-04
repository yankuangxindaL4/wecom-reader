"""OS filesystem primitives: user-owned paths, permissions, locks, and atomic writes."""

from contextlib import contextmanager
import csv
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def owner():
    """Only trust sudo identity when actually running as root."""
    if os.name == 'posix' and os.geteuid() == 0 and os.environ.get('SUDO_UID'):
        import pwd
        user = pwd.getpwuid(int(os.environ['SUDO_UID']))
        return user.pw_uid, user.pw_gid, Path(user.pw_dir)
    return None, None, Path.home()


def default_root(kind):
    uid, _, home = owner()
    if os.name == 'nt':
        base = Path(os.environ.get('LOCALAPPDATA') or home / 'AppData/Local')
        return base / 'wecom-reader' / kind
    variable = 'XDG_CACHE_HOME' if kind == 'cache' else 'XDG_DATA_HOME'
    value = os.environ.get(variable, '')
    # sudo may supply root's XDG paths; always use the invoking user's home.
    base = Path(value) if uid is None and os.path.isabs(value) else home / ('.cache' if kind == 'cache' else '.local/share')
    return base / 'wecom-reader'


def key_directory():
    return Path(os.environ.get('WXWORK_KEY_DIR') or default_root('cache') / 'keys').expanduser().resolve()


def private_directory(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f'Refusing symlink directory: {path}')
    missing = []
    parent = path
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    uid, gid, _ = owner()
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        if uid is not None:
            os.chown(directory, uid, gid)
    if os.name == 'nt':
        result = subprocess.run(['whoami', '/user', '/fo', 'csv', '/nh'],
                                check=True, capture_output=True, text=True)
        sid = next(csv.reader(io.StringIO(result.stdout.strip())))[1]
        subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r', f'*{sid}:(OI)(CI)F'],
                       check=True, capture_output=True)
    else:
        path.chmod(0o700)
        if uid is not None:
            os.chown(path, uid, gid)


def read_json(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f'Refusing symlink file: {path}')
    try:
        with path.open(encoding='utf-8') as stream:
            value = json.load(stream)
    except FileNotFoundError:
        return {}
    except (ValueError, UnicodeError):
        raise RuntimeError(f'Invalid metadata file: {path}') from None
    if not isinstance(value, dict) or value.get('version') != 1:
        raise RuntimeError(f'Unsupported metadata file: {path}')
    return value


def write_json(path, value):
    path = Path(path)
    private_directory(path.parent)
    descriptor, temporary = tempfile.mkstemp(prefix='.pending-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            json.dump({'version': 1, **value}, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        uid, gid, _ = owner()
        if uid is not None:
            os.chown(temporary, uid, gid)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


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


@contextmanager
def publish_files(staging, output, changed, removed):
    """Restore old files if publishing any database or its metadata fails."""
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
