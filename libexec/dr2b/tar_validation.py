"""Strict non-extracting tar validator. Exact inventory must come from an independent bounded collector."""
import hashlib
import posixpath
import tarfile
from dataclasses import dataclass

LIMIT = 512 * 1024 * 1024
MAX_MEMBERS = 100000
ZERO = b'\0' * 512

class InvalidArchive(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise InvalidArchive(message)

def canonical(name):
    # GNU/BusyBox tar may append one slash to a directory, or prefix ./.
    if name.startswith('./'):
        name = name[2:]
    if name.endswith('/'):
        name = name[:-1]
    require(bool(name) and not name.startswith('/') and '\\' not in name, 'invalid path')
    require(all(x not in ('', '.', '..') for x in name.split('/')), 'invalid path component')
    require(all(ord(c) >= 32 and ord(c) != 127 for c in name), 'control character')
    return name

@dataclass(frozen=True)
class Entry:
    kind: str
    mode: int
    uid: int
    gid: int
    size: int = 0
    mtime: int = 0
    sha256: str = ''
    link: str = ''

class BoundedReader:
    def __init__(self, source):
        self.source = source
        self.total = 0
    def read(self, n):
        result = self.source.read(n)
        self.total += len(result)
        require(self.total <= LIMIT, 'archive size limit')
        return result
    def exact(self, n):
        chunks = []
        remaining = n
        while remaining:
            part = self.read(remaining)
            require(bool(part), 'truncated archive')
            chunks.append(part)
            remaining -= len(part)
        return b''.join(chunks)

def validate(stream, expected, allowed_links=frozenset()):
    require(0 < len(expected) <= MAX_MEMBERS, 'inventory size')
    require(all(canonical(n) == n for n in expected), 'noncanonical inventory')
    reader = BoundedReader(stream)
    observed = {}
    extensions = {}
    while True:
        block = reader.exact(512)
        if block == ZERO:
            require(not extensions, 'orphan GNU extension')
            require(reader.exact(512) == ZERO, 'missing second EOF block')
            # Consume to actual EOF, reject appended archives or arbitrary data.
            while True:
                tail = reader.read(256 * 1024)
                if not tail:
                    break
                require(not any(tail), 'nonzero trailing data')
            break
        try:
            item = tarfile.TarInfo.frombuf(block, 'utf-8', 'strict')
        except (tarfile.TarError, UnicodeError, ValueError):
            raise InvalidArchive('invalid tar header') from None
        if item.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            # BusyBox emits GNU extension records for paths/links >100 bytes.
            # Only bounded, canonical extension metadata directly preceding a member.
            require(item.name == '././@LongLink' and item.type not in extensions,
                    'invalid or duplicate GNU extension')
            require(101 < item.size <= 1024, 'GNU extension size')
            raw = reader.exact(item.size)
            require(raw.endswith(b'\0') and b'\0' not in raw[:-1], 'GNU extension termination')
            require(not any(reader.exact((-item.size) % 512)), 'GNU extension padding')
            try: value = raw[:-1].decode('utf-8', 'strict')
            except UnicodeError: raise InvalidArchive('invalid GNU extension encoding') from None
            require(len(raw[:-1]) > 100, 'unnecessary GNU extension')
            extensions[item.type] = (value, raw[:-1])
            continue
        if tarfile.GNUTYPE_LONGNAME in extensions:
            value, raw = extensions[tarfile.GNUTYPE_LONGNAME]
            require(block[:100].rstrip(b'\0') == raw[:100].rstrip(b'\0'), 'GNU name prefix mismatch')
            item.name = value
        if tarfile.GNUTYPE_LONGLINK in extensions:
            value, raw = extensions[tarfile.GNUTYPE_LONGLINK]
            require(item.type == tarfile.SYMTYPE and block[157:257].rstrip(b'\0') == raw[:100].rstrip(b'\0'), 'GNU link prefix/type mismatch')
            item.linkname = value
        extensions.clear()
        name = canonical(item.name)
        require(name in expected and name not in observed, 'unexpected or duplicate member')
        require(len(observed) < MAX_MEMBERS, 'member limit')
        require(0 <= item.size <= LIMIT, 'member size limit')
        require(item.uid >= 0 and item.gid >= 0 and item.mtime >= 0, 'invalid metadata')
        if item.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
            digest = hashlib.sha256()
            left = item.size
            while left:
                part = reader.exact(min(left, 256 * 1024))
                digest.update(part)
                left -= len(part)
            padding = (-item.size) % 512
            require(not any(reader.exact(padding)), 'nonzero member padding')
            entry = Entry('file', item.mode, item.uid, item.gid, item.size, item.mtime, digest.hexdigest())
        elif item.type == tarfile.DIRTYPE:
            require(item.size == 0, 'directory payload')
            entry = Entry('dir', item.mode, item.uid, item.gid, mtime=item.mtime)
        elif item.type == tarfile.SYMTYPE:
            require(name in allowed_links and item.size == 0, 'unapproved symlink')
            link = item.linkname
            require(bool(link) and '\\' not in link and all(ord(c) >= 32 and ord(c) != 127 for c in link), 'invalid link')
            entry = Entry('link', item.mode, item.uid, item.gid, mtime=item.mtime, link=link)
        else:
            # No device, FIFO, socket, hardlink, sparse or PAX headers.
            raise InvalidArchive('unsupported tar type')
        require(entry == expected[name], 'inventory mismatch')
        observed[name] = entry
    require(reader.total % 512 == 0, 'misaligned archive tail')
    require(observed == expected, 'missing member')
    # Symlink ancestors are never valid for another member. Resolve only in archive namespace.
    for name in observed:
        ancestor = posixpath.dirname(name)
        while ancestor:
            require(ancestor not in observed or observed[ancestor].kind == 'dir', 'non-directory ancestor')
            ancestor = posixpath.dirname(ancestor)
    for name, entry in observed.items():
        if entry.kind != 'link':
            continue
        target = name
        visited = set()
        for _ in range(32):
            require(target not in visited, 'symlink cycle')
            visited.add(target)
            pieces = target.split('/')
            for i in range(1, len(pieces)+1):
                prefix = '/'.join(pieces[:i])
                node = observed.get(prefix)
                if node is None:
                    continue
                if node.kind == 'link':
                    raw = node.link
                    resolved = posixpath.normpath(raw.lstrip('/') if raw.startswith('/') else posixpath.join(posixpath.dirname(prefix), raw))
                    target = posixpath.normpath(posixpath.join(resolved, *pieces[i:]))
                    require(target not in ('.','..') and not target.startswith('../') and not target.startswith('/'), 'symlink escape')
                    break
                require(i == len(pieces) or node.kind == 'dir', 'non-directory link ancestor')
            else:
                require(target in observed and observed[target].kind != 'link', 'unresolved target')
                break
        else:
            raise InvalidArchive('symlink depth')
    return len(observed)
