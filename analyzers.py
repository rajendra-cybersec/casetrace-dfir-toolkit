"""Read acquired artifacts without opening URLs or executing samples."""
import csv
import hashlib
import json
import mimetypes
import sqlite3
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

UTC = timezone.utc
CHROMIUM_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
WINDOWS_EVENTS = {
    '4624': 'Successful logon', '4625': 'Failed logon',
    '4688': 'Process created', '4720': 'Account created',
    '1102': 'Audit log cleared', '7045': 'Service installed',
    '6416': 'External device recognized',
}
EXECUTABLE = {'.exe', '.scr', '.com', '.bat', '.cmd', '.ps1', '.js', '.vbs', '.msi', '.dll', '.lnk'}
DOCUMENT = {'.pdf', '.doc', '.docx', '.txt', '.jpg', '.png', '.xlsx'}

KINDS = {
    'file': 'File triage',
    'windows': 'Windows events (.evtx or PowerShell CSV)',
    'usb': 'USB event export (CSV)',
    'chromium': 'Chromium History database',
    'firefox': 'Firefox places.sqlite',
    'volatility': 'Volatility 3 windows.pslist JSON',
    'autopsy': 'Autopsy timeline (normalized CSV)',
}


def digests(path):
    md5 = hashlib.md5(usedforsecurity=False)
    sha256 = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            md5.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest()


def triage(path, filename):
    extensions = [suffix.lower() for suffix in Path(filename).suffixes]
    extension = extensions[-1] if extensions else ''
    with path.open('rb') as stream:
        prefix = stream.read(32)
    signatures = {
        b'MZ': 'MZ executable signature', b'\x7fELF': 'ELF',
        b'%PDF-': 'PDF', b'PK\x03\x04': 'ZIP container',
        b'SQLite format 3\x00': 'SQLite', b'ElfFile\x00': 'EVTX',
    }
    signature = next((label for magic, label in signatures.items() if prefix.startswith(magic)), 'Unknown')
    findings = []
    if extension in EXECUTABLE:
        findings.append('Executable or script extension')
    if extension in EXECUTABLE and any(suffix in DOCUMENT for suffix in extensions[:-1]):
        findings.append('Document extension precedes executable extension')
    if prefix.startswith(b'MZ') and extension not in {'.exe', '.dll', '.scr', '.sys', '.ocx', '.cpl'}:
        findings.append('MZ signature with an unexpected filename extension')
    if '\u202e' in filename:
        findings.append('Filename contains a right-to-left override character')
    return {
        'bytes': path.stat().st_size, 'extensions': extensions,
        'filename MIME estimate': mimetypes.guess_type(filename)[0],
        'signature': signature, 'first 32 bytes (hex)': prefix.hex(), 'findings': findings,
    }


def utc(value):
    dt = datetime.fromisoformat(str(value).strip().replace('Z', '+00:00').replace(' UTC', '+00:00'))
    if dt.utcoffset() is None:
        raise ValueError('Timestamps must include an explicit UTC offset.')
    return dt.astimezone(UTC).isoformat(timespec='microseconds')


def event(timestamp, category, summary, detail):
    return [utc(timestamp), category, str(summary)[:4000], str(detail)[:8000]]


def csv_rows(path, required):
    with path.open(encoding='utf-8-sig', newline='') as stream:
        rows = csv.DictReader(stream)
        if not set(required).issubset(rows.fieldnames or []):
            raise ValueError('Required CSV columns: ' + ', '.join(required))
        for row in rows:
            if None in row or any(row[field] is None for field in required):
                raise ValueError('A CSV row has an incorrect number of fields.')
            yield row


def windows(path, filename):
    def windows_event(timestamp, code, detail):
        label = WINDOWS_EVENTS.get(code, 'Recorded event')
        category = 'USB / PnP' if code == '6416' else 'Windows'
        return event(timestamp, category, f'{code} · {label}', detail)

    if filename.lower().endswith('.evtx'):
        try:
            from Evtx.Evtx import Evtx
        except ImportError as exc:
            raise ValueError('Install optional python-evtx support to read EVTX.') from exc
        ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        with Evtx(str(path)) as log:
            for record in log.records():
                root = ET.fromstring(record.xml())
                timestamp = root.find('e:System/e:TimeCreated', ns)
                if timestamp is None or 'SystemTime' not in timestamp.attrib:
                    continue
                code = root.findtext('e:System/e:EventID', default='?', namespaces=ns)
                yield windows_event(timestamp.attrib['SystemTime'], code, ET.tostring(root, encoding='unicode'))
        return

    for row in csv_rows(path, ('TimeCreated', 'Id', 'Message')):
        yield windows_event(row['TimeCreated'], row['Id'], row['Message'])


def browser(path, kind):
    # The acquired file sits alone in an isolated directory. Acquire a consistent
    # SQLite snapshot before import if the original profile has a live WAL.
    connection = sqlite3.connect(path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.enable_load_extension(False)
        expected = ('visits', 'urls') if kind == 'chromium' else ('moz_historyvisits', 'moz_places')
        schema = dict(connection.execute(
            'SELECT name, type FROM sqlite_schema WHERE name IN (?, ?)', expected))
        if any(schema.get(name) != 'table' for name in expected):
            raise ValueError('The expected browser history tables were not found.')
        budget = iter(range(5000))
        connection.set_progress_handler(lambda: next(budget, None) is None, 1000)
        if kind == 'chromium':
            sql = ('SELECT v.visit_time, u.url, u.title FROM visits v JOIN urls u '
                   'ON v.url=u.id WHERE v.visit_time > 0 ORDER BY v.visit_time DESC LIMIT 10001')
            epoch = CHROMIUM_EPOCH
        else:
            sql = ('SELECT v.visit_date, p.url, p.title FROM moz_historyvisits v JOIN moz_places p '
                   'ON v.place_id=p.id WHERE v.visit_date > 0 ORDER BY v.visit_date DESC LIMIT 10001')
            epoch = UNIX_EPOCH
        for value, url, title in connection.execute(sql):
            yield event((epoch + timedelta(microseconds=value)).isoformat(),
                        'Browser visit', title or url, url)
    finally:
        connection.close()


def extract(path, filename, kind):
    if kind == 'windows':
        yield from windows(path, filename)
    elif kind in {'chromium', 'firefox'}:
        yield from browser(path, kind)
    elif kind == 'usb':
        for row in csv_rows(path, ('timestamp', 'action', 'device_id', 'source')):
            yield event(row['timestamp'], 'USB / PnP', row['action'],
                        f"{row['device_id']} | {row['source']} | {row.get('detail', '')}")
    elif kind == 'autopsy':
        for row in csv_rows(path, ('timestamp', 'event', 'description')):
            yield event(row['timestamp'], 'Autopsy', row['event'], row['description'])
    elif kind == 'volatility':
        rows = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(rows, list) or any(not isinstance(row, dict) or
                                             not {'PID', 'ImageFileName', 'CreateTime'} <= row.keys()
                                             for row in rows):
            raise ValueError('Expected Volatility windows.pslist JSON with PID, ImageFileName and CreateTime.')
        for row in rows:
            for key, action in [('CreateTime', 'created'), ('ExitTime', 'exited')]:
                value = row.get(key)
                if value in (None, '', 'N/A', 'NotApplicable', 'Unreadable'):
                    continue
                yield event(value, 'Memory process', f"{row['ImageFileName']} {action}",
                            f"PID {row['PID']} | PPID {row.get('PPID', '?')}")
