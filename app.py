import csv
import io
import json
import os
import secrets
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from uuid import uuid4

from flask import Flask, Response, abort, g, redirect, render_template, request, session, url_for

from analyzers import KINDS, digests, extract, triage
from demo import demo_artifacts

ROOT = Path(__file__).resolve().parent
MAX_EVENTS = 10_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, created TEXT NOT NULL, notes TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    name TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL, acquired TEXT NOT NULL,
    md5 TEXT NOT NULL, sha256 TEXT NOT NULL, metadata TEXT NOT NULL,
    count INTEGER NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    evidence_id TEXT NOT NULL REFERENCES evidence(id), timestamp TEXT NOT NULL,
    category TEXT NOT NULL, summary TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_evidence ON events(evidence_id, timestamp);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
    timestamp TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL
);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def create_app(data_dir=None):
    app = Flask(__name__)
    base = Path(data_dir or os.environ.get('CASETRACE_DATA', ROOT / 'instance')).resolve()
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    vault = base / 'evidence'
    vault.mkdir(mode=0o700, exist_ok=True)
    database = base / 'cases.sqlite3'
    app.config.update(MAX_CONTENT_LENGTH=64 * 1024 * 1024, SECRET_KEY=secrets.token_bytes(32),
                      SESSION_COOKIE_SAMESITE='Strict', TRUSTED_HOSTS=['localhost', '127.0.0.1', '[::1]'])

    def connect():
        connection = sqlite3.connect(database)
        connection.row_factory = sqlite3.Row
        connection.execute('PRAGMA foreign_keys=ON')
        return connection

    with closing(connect()) as connection:
        connection.executescript(SCHEMA)

    def db():
        if 'db' not in g:
            g.db = connect()
        return g.db

    @app.teardown_appcontext
    def cleanup(_error):
        connection = g.pop('db', None)
        if connection is not None:
            connection.close()

    @app.before_request
    def validate_form():
        if request.method == 'POST':
            token = session.get('csrf', '')
            if not token or not secrets.compare_digest(token.encode(), request.form.get('csrf', '').encode()):
                abort(400, 'Invalid form token. Reload the page and retry.')
        elif 'csrf' not in session:
            session['csrf'] = secrets.token_hex(24)

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Content-Security-Policy'] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    def case(case_id):
        record = db().execute('SELECT * FROM cases WHERE id=?', (case_id,)).fetchone()
        if record is None:
            abort(404)
        return record

    def audit(case_id, action, detail):
        db().execute('INSERT INTO audit(case_id,timestamp,action,detail) VALUES (?,?,?,?)',
                     (case_id, now(), action, detail))

    def create_case(title, notes):
        case_id = uuid4().hex
        db().execute('INSERT INTO cases VALUES (?,?,?,?)', (case_id, title, now(), notes))
        audit(case_id, 'Case created', title)
        return case_id

    def ingest(case_id, stream, filename, kind, source, staged):
        evidence_id = uuid4().hex
        path = vault / evidence_id
        with path.open('xb') as target:
            staged.append(path)
            shutil.copyfileobj(stream, target)
        path.chmod(0o400)
        md5, sha256 = digests(path)
        metadata = triage(path, filename)
        try:
            import yara
        except ImportError:
            metadata['YARA'] = 'Optional yara-python dependency unavailable'
        else:
            try:
                rules = Path(os.environ.get('CASETRACE_YARA_RULES', ROOT / 'default.yar'))
                names = [match.rule for match in yara.compile(filepath=str(rules)).match(str(path), timeout=5)]
                metadata['YARA'] = names or 'No matches'
            except (yara.Error, OSError) as exc:
                metadata['YARA'] = f'Scan failed ({type(exc).__name__})'

        try:
            events = list(islice(extract(path, filename, kind), MAX_EVENTS + 1))
            status = 'Parsed'
            if len(events) > MAX_EVENTS:
                events.pop()
                status = f'Parsed with a {MAX_EVENTS:,}-row limit'
        except Exception as exc:
            app.logger.info('Artifact parser rejected %s (%s)', evidence_id, type(exc).__name__)
            events = []
            detail = str(exc)[:250] if isinstance(exc, ValueError) else type(exc).__name__
            status = 'Analysis failed: ' + detail

        db().execute('INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                     (evidence_id, case_id, filename, kind, source, now(), md5, sha256,
                      json.dumps(metadata), len(events), status))
        db().executemany('INSERT INTO events VALUES (?,?,?,?,?)',
                         ((evidence_id, *row) for row in events))
        audit(case_id, 'Evidence acquired', f'{filename} | SHA-256 {sha256}')
        audit(case_id, 'Analysis completed', f'{filename} | {status} | {len(events)} events')

    def timeline(case_id, category=''):
        return db().execute(
            'SELECT events.*, evidence.name FROM events JOIN evidence ON evidence.id=events.evidence_id '
            'WHERE evidence.case_id=? AND (? = \'\' OR events.category=?) '
            'ORDER BY timestamp, events.rowid', (case_id, category, category))

    def evidence_rows(case_id):
        return [dict(row, metadata=json.loads(row['metadata'])) for row in db().execute(
            'SELECT * FROM evidence WHERE case_id=? ORDER BY acquired', (case_id,))]

    @app.get('/')
    def home():
        cases = db().execute('SELECT * FROM cases ORDER BY created DESC').fetchall()
        return render_template('home.html', cases=cases)

    @app.post('/cases')
    def new_case():
        title = request.form.get('title', '').strip()
        if not title or len(title) > 120:
            abort(400, 'Case name must contain 1 to 120 characters.')
        with db():
            case_id = create_case(title, request.form.get('notes', '').strip()[:4000])
        return redirect(url_for('workspace', case_id=case_id), 303)

    @app.post('/demo')
    def demo():
        staged = []
        try:
            with db():
                case_id = create_case('Removable media investigation',
                                      'Synthetic case. Correlate the recorded logon, device recognition, '
                                      'browser visit, and process creation. Treat the relationships as hypotheses.')
                for filename, kind, content in demo_artifacts():
                    ingest(case_id, io.BytesIO(content), filename, kind, 'Synthetic exercise', staged)
        except Exception:
            for path in staged:
                path.unlink(missing_ok=True)
            raise
        return redirect(url_for('workspace', case_id=case_id), 303)

    @app.post('/cases/<case_id>/notes')
    def update_notes(case_id):
        case(case_id)
        notes = request.form.get('notes', '').strip()[:4000]
        with db():
            db().execute('UPDATE cases SET notes=? WHERE id=?', (notes, case_id))
            audit(case_id, 'Investigation notes updated', notes or 'Notes cleared')
        return redirect(url_for('workspace', case_id=case_id, _anchor='notes'), 303)

    @app.get('/cases/<case_id>')
    def workspace(case_id):
        record = case(case_id)
        category = request.args.get('category', '')
        rows = timeline(case_id, category).fetchmany(501)
        categories = db().execute(
            'SELECT DISTINCT category FROM events JOIN evidence ON evidence.id=events.evidence_id '
            'WHERE case_id=? ORDER BY category', (case_id,)).fetchall()
        return render_template('case.html', case=record, kinds=KINDS, evidence=evidence_rows(case_id),
                               events=rows[:500], more=len(rows)>500, category=category,
                               categories=categories, audit=history(case_id))

    @app.post('/cases/<case_id>/evidence')
    def upload(case_id):
        case(case_id)
        kind = request.form.get('kind')
        incoming = request.files.get('artifact')
        if kind not in KINDS or not incoming or not incoming.filename:
            abort(400, 'Select an artifact and a supported parser.')
        filename = incoming.filename.replace('\\', '/').rsplit('/', 1)[-1]
        if not filename or len(filename) > 255:
            abort(400, 'Invalid evidence filename.')
        source = request.form.get('source', '').strip()[:400]
        staged = []
        try:
            with db():
                ingest(case_id, incoming.stream, filename, kind, source, staged)
        except Exception:
            for path in staged:
                path.unlink(missing_ok=True)
            raise
        return redirect(url_for('workspace', case_id=case_id, _anchor='evidence'), 303)

    def check(row):
        try:
            actual_md5, actual_sha256 = digests(vault / row['id'])
        except OSError:
            return 'Missing or unreadable'
        if (actual_md5, actual_sha256) == (row['md5'], row['sha256']):
            return 'Verified'
        return f'Mismatch | observed MD5 {actual_md5} | observed SHA-256 {actual_sha256}'

    @app.post('/cases/<case_id>/verify/<evidence_id>')
    def verify(case_id, evidence_id):
        row = db().execute('SELECT * FROM evidence WHERE case_id=? AND id=?',
                           (case_id, evidence_id)).fetchone()
        if row is None:
            abort(404)
        with db():
            audit(case_id, 'Integrity check', f"{row['name']} | {check(row)}")
        return redirect(url_for('workspace', case_id=case_id, _anchor='activity'), 303)

    def history(case_id):
        return db().execute('SELECT * FROM audit WHERE case_id=? ORDER BY id DESC', (case_id,)).fetchall()

    @app.get('/cases/<case_id>/report')
    def report(case_id):
        record = case(case_id)
        evidence = evidence_rows(case_id)
        for row in evidence:
            row['integrity'] = check(row)
        return render_template('report.html', case=record, evidence=evidence, events=timeline(case_id),
                               audit=history(case_id), generated=now())

    @app.get('/cases/<case_id>/timeline.csv')
    def export(case_id):
        case(case_id)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(('timestamp_utc', 'category', 'event', 'details', 'evidence', 'evidence_id'))
        for row in timeline(case_id, request.args.get('category', '')):
            cells = [row[key] for key in ('timestamp', 'category', 'summary', 'detail', 'name', 'evidence_id')]
            writer.writerow(["'" + cell if cell.lstrip().startswith(('=', '+', '-', '@')) or
                             cell.startswith(('\t', '\r', '\n')) else cell for cell in cells])
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition': 'attachment; filename=timeline.csv'})

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5000)
