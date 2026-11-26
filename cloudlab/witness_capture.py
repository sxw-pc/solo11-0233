"""Capture offline policy-history witness pages and verify external signatures."""
import hashlib
import hmac
import json

from .store import canonical


def import_page(db, page_id, rows, received_at):
    db.execute('CREATE TABLE IF NOT EXISTS witness_pages (id TEXT PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS witness_rows (page_id TEXT,line_no INTEGER,branch TEXT,service TEXT,seq INTEGER,root TEXT,witness TEXT,PRIMARY KEY(page_id,line_no))')
    keys = {'branch', 'service', 'seq', 'root', 'witness'}
    if not isinstance(rows, list) or any(not isinstance(r, dict) or set(r) != keys or not isinstance(r['seq'], int) for r in rows):
        raise ValueError('invalid_witness_page')
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    old = db.execute('SELECT digest FROM witness_pages WHERE id=?', (page_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('witness_page_conflict')
        return 'replayed'
    with db:
        db.execute('INSERT INTO witness_pages VALUES (?,?,?)', (page_id, digest, received_at))
        for i, r in enumerate(rows, 1):
            db.execute('INSERT INTO witness_rows VALUES (?,?,?,?,?,?,?)', (page_id, i, r['branch'], r['service'], r['seq'], r['root'], r['witness']))
    return 'captured'


def sign_claim(witness, key, root, service, branch, at):
    """An external witness signs exactly the content and time it observed.
    A signature over one root says nothing about any competing root."""
    payload = canonical({'witness': witness, 'root': root, 'service': service,
                         'branch': branch, 'at': at})
    return hmac.new(key.encode('utf-8'), payload.encode('utf-8'),
                    hashlib.sha256).hexdigest()


def attach_signature(db, witness, key, root, service, branch, at, received_at,
                     signature=None):
    """Record a witness signature after checking it binds this witness, root
    and timestamp. A bad or rebound signature is refused, not stored."""
    db.execute('CREATE TABLE IF NOT EXISTS witness_signatures ('
               'witness TEXT,root TEXT,service TEXT,branch TEXT,at INTEGER,'
               'signature TEXT NOT NULL,received_at INTEGER NOT NULL,'
               'PRIMARY KEY(witness,root,service,branch,at))')
    supplied = signature if signature is not None else sign_claim(
        witness, key, root, service, branch, at)
    expected = sign_claim(witness, key, root, service, branch, at)
    if not hmac.compare_digest(expected, supplied):
        raise ValueError('invalid_witness_signature')
    old = db.execute('SELECT signature FROM witness_signatures WHERE witness=? AND root=? AND service=? AND branch=? AND at=?',
                     (witness, root, service, branch, at)).fetchone()
    if old:
        if not hmac.compare_digest(old[0], supplied):
            raise ValueError('witness_signature_conflict')
        return 'replayed'
    with db:
        db.execute('INSERT INTO witness_signatures VALUES (?,?,?,?,?,?,?)',
                   (witness, root, service, branch, at, supplied, received_at))
    return 'signed'


def verify_signature(db, witness, key, root, service, branch, at):
    """Re-check a stored signature against the exact content and time.
    Re-signing the same root again never verifies a different root."""
    row = db.execute('SELECT signature FROM witness_signatures WHERE witness=? AND root=? AND service=? AND branch=? AND at=?',
                     (witness, root, service, branch, at)).fetchone()
    if not row:
        return False
    return hmac.compare_digest(
        row[0], sign_claim(witness, key, root, service, branch, at))


def verified_roots(db, service, witness_keys):
    """Return roots carrying at least one signature that verifies against
    the supplied witness->key registry, content and time included."""
    try:
        rows = db.execute('SELECT witness,root,service,branch,at FROM witness_signatures WHERE service=?',
                          (service,)).fetchall()
    except Exception:
        return set()
    roots = set()
    for row in rows:
        key = witness_keys.get(row['witness'])
        if key is not None and verify_signature(
                db, row['witness'], key, row['root'], row['service'],
                row['branch'], row['at']):
            roots.add(row['root'])
    return roots
