"""Fictional artifacts with a common UTC timeline."""
import json
import sqlite3
from datetime import datetime

from analyzers import CHROMIUM_EPOCH


def demo_artifacts():
    yield 'security.csv', 'windows', (
        'TimeCreated,Id,Message\n'
        '2026-12-09T08:12:00Z,4625,Failed logon for lab-user on LAB-04\n'
        '2026-12-09T08:13:10Z,4624,Successful logon for lab-user on LAB-04\n'
        '2026-12-09T08:17:40Z,4688,Process recorded as update-check.exe\n'
    ).encode()
    yield 'usb.csv', 'usb', (
        'timestamp,action,device_id,source,detail\n'
        '2026-12-09T08:15:00Z,Device recognized,DEMO-1432,PnP export,Removable media\n'
        '2026-12-09T08:20:00Z,Device removed,DEMO-1432,PnP export,Removable media\n'
    ).encode()
    db = sqlite3.connect(':memory:')
    try:
        db.executescript('CREATE TABLE urls(id INTEGER, url TEXT, title TEXT); '
                         'CREATE TABLE visits(url INTEGER, visit_time INTEGER);')
        timestamp = datetime.fromisoformat('2026-12-09T08:16:12+00:00')
        delta = timestamp - CHROMIUM_EPOCH
        micros = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
        db.execute('INSERT INTO urls VALUES (1, ?, ?)', ('https://download.example.invalid/', 'Download portal'))
        db.execute('INSERT INTO visits VALUES (1, ?)', (micros,))
        yield 'History', 'chromium', db.serialize()
    finally:
        db.close()
    yield 'processes.json', 'volatility', json.dumps([
        {'PID': 3212, 'PPID': 2800, 'ImageFileName': 'update-check.exe',
         'CreateTime': '2026-12-09T08:17:41Z', 'ExitTime': None}
    ]).encode()
    yield 'timeline.csv', 'autopsy', (
        'timestamp,event,description\n'
        '2026-12-09T08:17:24Z,File recorded,Acquired filesystem timeline lists Invoice.pdf.exe\n'
    ).encode()
    yield 'Invoice.pdf.exe', 'file', b'CASETRACE_SYNTHETIC_EVIDENCE\nThis sample contains plain text.\n'
