"""Durable per-input batch state. Only verified artifacts may be reused."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import uuid


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode('ascii')).hexdigest()


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def unchanged(path, snapshot, *, follow=False):
    try:
        info = os.stat(path, follow_symlinks=follow)
        return snapshot is not None and stat.S_ISREG(info.st_mode) and identity(info) == snapshot[1]
    except FileNotFoundError:
        return snapshot is None  # Optional engine library absent throughout.
    except OSError:
        return False


def input_snapshot(path, *, follow=False):
    """Identify one regular file, rejecting concurrent edits during hashing."""
    h = hashlib.sha256()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | (0 if follow else os.O_NOFOLLOW))
        with os.fdopen(fd, 'rb') as stream:
            initial = os.fstat(stream.fileno())
            if not stat.S_ISREG(initial.st_mode):
                return None
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                h.update(chunk)
            before = identity(initial)
            if before != identity(os.fstat(stream.fileno())):
                return None
        snapshot = (h.hexdigest(), before)
        if unchanged(path, snapshot, follow=follow):
            return snapshot
    except OSError:
        return None
    return None


def engine_snapshot(tool, runner):
    """Bind the runner, executable and adjacent engine, including library absence."""
    files = {}
    required = (tool, runner, Path(__file__).resolve(), runner.with_name('mint_batch_supervisor.py'))
    for path in (*required, tool.parent / 'libmint_engine.dylib', tool.parent / 'libmint_engine.so'):
        snapshot = input_snapshot(path, follow=True)
        if snapshot is None and (path in required or not unchanged(path, None)):
            raise ValueError(f'cannot fingerprint {path}')
        files[str(path)] = snapshot
    return files


def attempt_prefix(index, source):
    return f"{index:06d}-" + hashlib.sha256(os.fsencode(source)).hexdigest()[:16] + "-"


class Checkpoint:
    def __init__(self, directory, config, inputs, resume):
        self.directory = directory
        self.command = config['command']
        self.artifacts = {}
        path = directory / 'checkpoint.sqlite3'
        if resume and (not path.is_file() or path.is_symlink()):
            raise ValueError('checkpoint missing or invalid')
        self.db = sqlite3.connect(path)
        self.db.execute('PRAGMA synchronous=FULL')
        if resume:
            try:
                if self.db.execute('PRAGMA quick_check').fetchone() != ('ok',):
                    raise ValueError('checkpoint integrity check failed')
                stored = dict(self.db.execute('SELECT key, value FROM meta'))
                if set(stored) != {'schema', 'config', 'inputs'} or stored['schema'] != '1':
                    raise ValueError('unsupported checkpoint metadata')
                if json.loads(stored['config']) != config or json.loads(stored['inputs']) != inputs:
                    raise ValueError('checkpoint parameters or input list differ')
                rows = self.db.execute('SELECT idx, input_hash, engine_hash, result, output_hash, stderr_hash FROM jobs').fetchall()
                if len(rows) > len(inputs) or any(not isinstance(row[0], int) or row[0] < 0 or row[0] >= len(inputs) for row in rows):
                    raise ValueError('invalid checkpoint job index')
                for index, input_hash, engine_hash, data, output_hash, stderr_hash in rows:
                    value = json.loads(data)
                    hashes = (input_hash, engine_hash, output_hash, stderr_hash)
                    if any(item is not None and (not isinstance(item, str) or len(item) != 64 or any(c not in '0123456789abcdef' for c in item)) for item in hashes):
                        raise ValueError('invalid checkpoint hash')
                    if not isinstance(value, dict) or value.get('input') != inputs[index] or value.get('status') not in ('ok', 'failed', 'timeout', 'cancelled', 'output_limit'):
                        raise ValueError('invalid checkpoint job result')
                    for key in ('output', 'stderr'):
                        name = value.get(key)
                        if name is not None and (not isinstance(name, str) or not name or Path(name).name != name):
                            raise ValueError('invalid checkpoint artifact name')
            except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError) as error:
                self.db.close()
                raise ValueError('invalid checkpoint: ' + str(error)) from error
            self.rows = {row[0]: row[1:] for row in rows}
        else:
            self.db.execute('CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            self.db.execute('CREATE TABLE jobs (idx INTEGER PRIMARY KEY, input_hash TEXT, engine_hash TEXT NOT NULL, result TEXT NOT NULL, output_hash TEXT, stderr_hash TEXT)')
            self.db.executemany('INSERT INTO meta VALUES (?, ?)', [('schema','1'), ('config',json.dumps(config, sort_keys=True)), ('inputs',json.dumps(inputs))])
            self.db.commit()
            self.rows = {}

    def verify_artifacts(self, index, result, hashes):
        snapshots = []
        for key, digest in zip(('output', 'stderr'), hashes):
            name = result.get(key)
            if not name or not digest:
                return False
            path = self.directory / name
            snapshot = input_snapshot(path)
            if not snapshot or snapshot[0] != digest:
                return False
            snapshots.append((path, snapshot))
        self.artifacts[index] = snapshots
        return True

    def artifacts_unchanged(self, index):
        return index in self.artifacts and all(unchanged(path, snapshot) for path, snapshot in self.artifacts[index])

    def reusable(self, index, source, current, engine_hash):
        row = self.rows.get(index)
        if not row:
            return None
        input_hash, old_engine, data, _, _ = row
        if not current or current != input_hash or old_engine != engine_hash:
            return None
        result = json.loads(data)
        if result.get('status') != 'ok' or result.get('exit_code') != 0:
            return None
        if self.command == 'decompile' and result.get('analysis_status') not in ('complete', 'partial'):
            return None
        # Even duplicate inputs must refer to the same job and attempt on both streams.
        suffix = '.json' if self.command == 'json' else '.txt'
        output = result.get('output') or ''
        if not output.startswith(attempt_prefix(index, source)) or not output.endswith(suffix):
            return None
        if result.get('stderr') != output[:-len(suffix)] + '.stderr.txt':
            return None
        return result if self.verify_artifacts(index, result, row[-2:]) else None

    def save(self, index, source_hash, engine_hash, result, hashes=(None, None)):
        self.artifacts.pop(index, None)
        if result['status'] == 'ok' or (result['output'] or '').endswith('.diagnostic.txt'):
            self.verify_artifacts(index, result, hashes)
        row = (index, source_hash, engine_hash, json.dumps(result, sort_keys=True), *hashes)
        self.db.execute('INSERT OR REPLACE INTO jobs VALUES (?, ?, ?, ?, ?, ?)', row)
        self.db.commit()

    def close(self):
        self.db.close()


def attempt_id():
    return uuid.uuid4().hex
