"""Account discovery, key cache, and snapshot refresh lifecycle."""

from contextlib import closing
import hashlib
import logging
import os
from pathlib import Path
import sqlite3
import tempfile
import time
from typing import Optional
import uuid

from ..crypto.decrypt import verify_key
from ..crypto.key_extract import _collect_db_files, extract_key
from ..db import connect_readonly
from .fs import (
    default_root,
    key_directory,
    owner,
    private_directory,
    publish_files,
    read_json,
    snapshot_lock,
    write_json,
)
from .snapshot import build_database, fingerprints


class SnapshotStore:
    """Manage cached keys and full/incremental decrypted database snapshots."""

    FRESHNESS_SECONDS = 300
    MANIFEST = '.wecom-snapshot.json'

    def __init__(
        self,
        db_dir: Optional[str] = None,
        decrypted_dir: Optional[str] = None,
        key_map: Optional[dict] = None,
        *,
        key_dir: Optional[str] = None,
        account: Optional[str] = None,
    ):
        self._db_dir = db_dir or os.environ.get('WXWORK_DB_DIR')
        self._decrypted_dir = decrypted_dir or os.environ.get('WXWORK_DECRYPTED_DIR')
        self._key_map = key_map
        self._key_dir = Path(key_dir).expanduser().resolve() if key_dir else key_directory()
        self._account_selector = account
        self._resolved = False
        self._account: Optional[str] = None
        self._generation: Optional[str] = None

    @staticmethod
    def _account_id(source):
        return hashlib.sha256(os.path.normcase(os.path.realpath(source)).encode()).hexdigest()[:24]

    @staticmethod
    def _activity(source):
        source = Path(source)
        times = [p.stat().st_mtime_ns for p in (source / 'session.db', source / 'session.db-wal') if p.is_file()]
        if not times:
            times = [p.stat().st_mtime_ns for p in source.glob('*.db') if p.is_file()]
        return max(times, default=0)

    def _accounts(self):
        """Discover local accounts plus explicitly initialized source directories."""
        _, _, home = owner()
        profile = Path(os.environ.get('USERPROFILE') or home)
        sources = {str(p.resolve()) for p in (profile / 'Documents/WXWork').glob('*/Data') if p.is_dir()}
        for path in self._key_dir.glob('*.json'):
            record = read_json(path)
            source = record.get('db_dir')
            if isinstance(source, str):
                sources.add(os.path.realpath(source))
        return [{'account': self._account_id(p), 'db_dir': p, 'activity': self._activity(p)} for p in sources]

    def _select_source(self, db_dir):
        account = self._account_selector
        if db_dir:
            source = os.path.realpath(os.path.expanduser(db_dir))
            if account and account != self._account_id(source):
                raise ValueError('--account does not match --db-dir')
            return source
        candidates = self._accounts()
        if account:
            candidates = [r for r in candidates if r['account'] == account]
            if not candidates:
                raise ValueError('Unknown account; run status to list accounts')
        else:
            candidates = [r for r in candidates if os.path.isdir(r['db_dir'])]
        selected = max(candidates, key=lambda r: (r['activity'], r['account']), default=None)
        return selected['db_dir'] if selected else None

    def _resolve(self):
        if self._resolved:
            return
        explicit_output = self._decrypted_dir
        manifest = read_json(Path(explicit_output).expanduser() / self.MANIFEST) if explicit_output else {}
        source = self._db_dir or (self._key_map or {}).get('_db_dir')
        if not source and not self._account_selector and explicit_output:
            # A portable explicit snapshot remains usable without the original source.
            source = manifest.get('db_dir')
            standalone = not manifest and Path(explicit_output).is_dir() and any(Path(explicit_output).glob('*.db'))
        else:
            standalone = False
        if not standalone:
            source = self._select_source(source)
        if not source and not explicit_output and not self._account_selector:
            snapshots = list((default_root('data') / 'decrypted').glob('*/' + self.MANIFEST))
            records = [(read_json(p), p.parent) for p in snapshots]
            if records:
                manifest, output = max(records, key=lambda item: item[0].get('updated_at', 0))
                source, explicit_output = manifest.get('db_dir'), str(output)
        self._db_dir = os.path.realpath(source) if source else None
        self._account = self._account_id(self._db_dir) if self._db_dir else None
        output = Path(explicit_output).expanduser() if explicit_output else (
            default_root('data') / 'decrypted' / (self._account or 'unselected'))
        self._decrypted_dir = str(output.resolve())
        self._resolved = True
        self._check_paths()

    def _check_paths(self):
        if self._db_dir:
            try:
                inside = os.path.commonpath([self._db_dir, self._decrypted_dir]) in (self._db_dir, self._decrypted_dir)
            except ValueError:
                inside = False
            if inside:
                raise ValueError('Decrypted output directory must be outside the source Data directory and must not contain it')
        manifest = self._manifest()
        if manifest and self._account and manifest.get('account') != self._account:
            raise ValueError('Snapshot belongs to another account; choose a different --decrypted-dir')

    def _manifest(self):
        return read_json(Path(self._decrypted_dir) / self.MANIFEST)

    def _cache_path(self):
        return Path(self._key_dir) / f'{self._account}.json'

    def _cache(self):
        if not self._account:
            return {}
        record = read_json(self._cache_path())
        if record and record.get('db_dir') != self._db_dir:
            raise RuntimeError('Key cache source does not match selected account')
        return record

    @property
    def db_dir(self) -> Optional[str]:
        self._resolve()
        return self._db_dir

    @property
    def decrypted_dir(self) -> str:
        self._resolve()
        return self._decrypted_dir

    @property
    def generation(self) -> Optional[str]:
        return self._generation

    def status(self) -> dict:
        """Inspect metadata without scanning memory or refreshing snapshots."""
        self._resolve()
        manifest = self._manifest()
        cache = self._cache()
        result = {
            'account': self._account,
            'db_dir': self._db_dir,
            'decrypted_dir': self._decrypted_dir,
            'key_dir': str(self._key_dir),
            'key_cached': bool(cache.get('keys')),
            'key_updated_at': cache.get('updated_at'),
            'snapshot_updated_at': manifest.get('updated_at'),
            'snapshot_checked_at': manifest.get('checked_at'),
            'freshness_seconds': self.FRESHNESS_SECONDS,
            'decrypted': os.path.isdir(self._decrypted_dir),
            'accounts': self._accounts(),
            'databases': {},
        }
        for path in Path(self._decrypted_dir).glob('*.db'):
            try:
                with closing(connect_readonly(str(path))) as conn:
                    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            except Exception:
                tables = []
            result['databases'][path.name] = {'size_mb': round(path.stat().st_size / 1024 / 1024, 1), 'tables': tables}
        return result

    def init(self, timeout: int = 120, verbose: bool = False) -> dict:
        """Extract and persist verified keys; does not decrypt any database."""
        self._resolve()
        if timeout <= 0:
            raise ValueError('Memory scan timeout must be greater than zero')
        if not self._db_dir or not os.path.isdir(self._db_dir):
            raise RuntimeError('Cannot find WeCom data directory. Set --db-dir to the Data directory.')
        key_map = self._key_map if self._key_map is not None else extract_key(
            db_dir=self._db_dir, timeout=timeout, verbose=verbose)
        try:
            keys = sorted({bytes.fromhex(v) for k, v in key_map.items() if not k.startswith('_')})
        except (ValueError, TypeError):
            raise RuntimeError('Invalid key map') from None
        files, _ = _collect_db_files(self._db_dir)
        verified = [key for key in keys if any(verify_key(key, page) for *_, page in files)]
        if not verified:
            raise RuntimeError('No verified keys extracted; existing cache was preserved')
        record = {'account': self._account, 'db_dir': self._db_dir,
                  'keys': [key.hex() for key in verified], 'updated_at': time.time(),
                  'generation': uuid.uuid4().hex}
        write_json(self._cache_path(), record)
        # Cache generation invalidates every snapshot for this account without touching them.
        return {'success': True, 'account': self._account, 'db_dir': self._db_dir,
                'key_count': len(verified), 'key_file': str(self._cache_path()),
                'decrypted_dir': self._decrypted_dir}

    def ensure_fresh(self):
        self._resolve()
        manifest = self._manifest()
        if not self._db_dir or not os.path.isdir(self._db_dir):
            if any(Path(self._decrypted_dir).glob('*.db')):
                self._generation = manifest.get('generation')
                return  # Explicit legacy/imported snapshots and offline snapshots.
            raise RuntimeError('No source or snapshot found; run init with --db-dir first')
        cache = self._cache()
        self._generation = manifest.get('generation')
        age = time.time() - manifest.get('checked_at', 0)
        if manifest and 0 <= age < self.FRESHNESS_SECONDS and manifest.get('key_generation') == cache.get('generation'):
            return
        self.refresh()

    def refresh(self) -> dict:
        """Immediately check source changes and refresh using cached keys only."""
        self._resolve()
        if not self._db_dir or not os.path.isdir(self._db_dir):
            raise RuntimeError('Source directory is unavailable; cannot refresh')
        self._check_paths()
        output = Path(self._decrypted_dir)
        private_directory(output)
        with snapshot_lock(output):
            self._check_paths()
            manifest = self._manifest()
            cache = self._cache()
            try:
                values = cache.get('keys', []) if self._key_map is None else [v for k, v in self._key_map.items() if not k.startswith('_')]
                keys = [bytes.fromhex(v) for v in values]
            except (ValueError, TypeError):
                raise RuntimeError('Invalid key cache; run init') from None
            before = fingerprints(self._db_dir)
            if not before:
                raise RuntimeError('No source databases found; snapshot was preserved')
            changed = [name for name, stats in before.items()
                       if manifest.get('files', {}).get(name) != stats or not (output / name).is_file()]
            # Revalidate keys after explicit init, even when source bytes did not change.
            if manifest.get('key_generation') != cache.get('generation'):
                changed = list(before)
            removed = set(manifest.get('files', {})) - set(before)
            counts = {'decrypted': 0, 'copied': 0, 'failed': 0}
            with tempfile.TemporaryDirectory(prefix='.refresh-', dir=output) as temporary:
                staging = Path(temporary)
                for name in changed:
                    kind = build_database(Path(self._db_dir) / name, staging / name, keys, output / name)
                    counts[kind] += 1
                    with closing(connect_readonly(str(staging / name))) as conn:
                        try:
                            check = conn.execute('PRAGMA quick_check').fetchall()
                        except sqlite3.OperationalError as error:
                            if name != 'crm.db' or str(error) != 'no such tokenizer: fts5word':
                                raise
                            logging.getLogger(__name__).warning(
                                'Skipping integrity check for crm.db: no such tokenizer: fts5word; '
                                'this database has not been fully validated'
                            )
                            continue
                        if check != [('ok',)]:
                            raise RuntimeError(f'Invalid decrypted database: {name}; old snapshot was preserved')
                if before != fingerprints(self._db_dir):
                    raise RuntimeError('Source changed during refresh; retry refresh (old snapshot preserved)')
                now = time.time()
                generation = uuid.uuid4().hex if changed or removed else manifest.get('generation', uuid.uuid4().hex)
                with publish_files(staging, output, changed + [n + '.pages' for n in changed],
                                   removed | {n + '.pages' for n in removed}):
                    write_json(output / self.MANIFEST, {
                        'account': self._account, 'db_dir': self._db_dir, 'files': before,
                        'checked_at': now, 'updated_at': now if changed or removed else manifest.get('updated_at', now),
                        'key_generation': cache.get('generation'), 'generation': generation,
                    })
            self._generation = generation
            return {'success': True, 'account': self._account, 'db_dir': self._db_dir,
                    'decrypted_dir': self._decrypted_dir, 'updated': len(changed), 'removed': len(removed), **counts}

    def db_path(self, name: str) -> Optional[str]:
        self.ensure_fresh()
        path = os.path.join(self._decrypted_dir, name)
        return path if os.path.isfile(path) else None
