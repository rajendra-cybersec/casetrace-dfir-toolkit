# CaseTrace

CaseTrace is a local Flask and SQLite workbench for digital forensics and incident response. It preserves uploaded evidence bytes, extracts supported artifacts, connects findings to their source evidence, and builds a case timeline in UTC.

## Run on Kali or Linux

Requires Python 3.11 or newer with SQLite serialization support and the Python venv module.

```bash
cd CaseTrace
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-optional.txt
python app.py
```

Open http://127.0.0.1:5000 in a browser. The optional requirements enable binary EVTX parsing and YARA. Without them, Windows CSV and the other built-in parsers still work. Use this as a single-user, loopback-only workbench on an analyst workstation or isolated VM. It has no user authentication.

## Walk through an investigation

1. Select **Load demo case**. The case includes six synthetic evidence items.
2. Expand **Invoice.pdf.exe** to review its hashes, double-extension flag, and YARA demo match if YARA is installed. The sample is plain text.
3. Read the timeline from the failed logon through removable-media recognition, a browser visit, a file record, and a process creation. The timestamp order alone cannot identify the actor or prove a causal chain. Click an evidence name to locate the source.
4. Save your hypothesis and open questions in **Investigation notes**. Use **Verify integrity** on any item and inspect the result in **Case activity**.
5. Export the filtered timeline as CSV or open the full **Forensic report**. Use the browser’s **Print → Save as PDF** if you need a PDF copy. The report rehashes the retained evidence and includes the complete imported timeline and activity history.

## Supported artifacts

| Artifact | Import format | Result |
| --- | --- | --- |
| Suspicious file | Any file within the request size limit | MD5, SHA-256, size, suffixes, filename-based MIME estimate, selected byte signatures, first 32 bytes as hex, extension heuristics and optional YARA matches |
| Windows event logs | Binary EVTX or UTF-8 CSV with `TimeCreated,Id,Message` | Event timestamps, event IDs, selected labels and exported messages or EVTX record XML |
| USB connection history | UTF-8 CSV with `timestamp,action,device_id,source` and optional `detail` | Timestamped device observations with source and identifier. Windows event 6416 is also grouped under USB / PnP and can describe non-USB devices |
| Chromium-family browser | Consistent SQLite snapshot of the profile's `History` database | Visits joined to URL and title |
| Firefox | Consistent SQLite snapshot of `places.sqlite` | Visits joined to URL and title |
| Volatility 3 | JSON from `windows.pslist` | Process creation and exit events with PID and PPID |
| Autopsy | Timeline records normalized to UTF-8 CSV with `timestamp,event,description` | Analyst-selected Autopsy events merged into the case timeline |

Export an event log from Windows or use a PowerShell query on an acquired EVTX copy to generate the supported CSV. For example:

```powershell
Get-WinEvent -Path .\Security.evtx |
  Select-Object @{Name='TimeCreated';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}}, Id, Message |
  Export-Csv -Path .\security.csv -Encoding UTF8 -NoTypeInformation
```

USB CSV example:

```csv
timestamp,action,device_id,source,detail
2026-12-09T08:15:00Z,Device recognized,DEMO-1432,PnP export,Removable media
```

For USB observations, select records from a trusted acquisition or forensic tool and preserve the source and device identifier. The workbench does not parse raw Registry hives or reconstruct removal times from recognition events. Chromium and Firefox imports cover visit history. They need a coherent SQLite snapshot that includes committed WAL changes, when present. Acquire from a proper forensic copy or use a SQLite backup on an authorized working copy.

For Volatility, analyze the memory image externally and upload the output using the Volatility artifact type:

```bash
vol -q -r json -f memory.raw windows.pslist > processes.json
```

Record the original image hash, Volatility version and command in the source or acquisition notes. The memory image stays outside CaseTrace. [Volatility CLI documentation](https://volatility3.readthedocs.io/en/v2.28.0/vol-cli.html)

For Autopsy, use its Timeline view to obtain the records you want to correlate, then map the time, event label, and description to the three specified CSV columns. Preserve the original case and any raw exports separately. [Autopsy Timeline documentation](https://sleuthkit.org/autopsy/docs/user-docs/4.20.0/timeline_page.html)

All CSV timestamps require an explicit offset or `Z`. CaseTrace interprets normalized timestamps in UTC. Malformed input remains in the evidence inventory and the parser error appears with its metadata. Requests are limited to 64 MiB including form encoding. Each artifact contributes at most 10,000 events. Browser parsers select the latest visits first. The interactive timeline displays up to 500 events after filtering. CSV and reports include all stored events in their respective scope.

## Evidence handling

- By default, the case database and evidence copies live under `instance/`. Set `CASETRACE_DATA` to choose another directory. For backup, stop the app and copy the full directory together.
- Uploads receive random storage IDs and are never served as web downloads. Findings and URLs appear as text. Acquisition stores both digests and the bytes are rehashed on verification. A successful check verifies that the app copy matches its acquisition baseline.
- The activity log records acquisition, analysis, manual verification, and note changes. The database and local evidence directory are administrator-writable. Maintain your formal chain-of-custody records and acquisition controls separately.
- The bundled YARA rule matches only the synthetic marker. To use reviewed analyst-controlled rules, set `CASETRACE_YARA_RULES` to a local rule file before starting the app. Scan errors and timeouts are recorded in evidence metadata. Rule hits and extension flags are leads that need review.

## Project files

- `app.py` runs the case UI, evidence workflow, audit log, and export routes.
- `analyzers.py` contains hashes, file triage, artifact parsers, and UTC normalization.
- `demo.py` creates the fictional investigation.
- `templates/` and `static/` contain the dashboard and print report.
