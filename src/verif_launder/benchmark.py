"""Curated synthetic pilot benchmark: 12 vulnerable/fixed Python commit pairs.

Two pairs per CWE across CWE-22, 78, 89, 287, 502, and 918. All vulnerability
sinks are pure-Python, offline, non-weaponized simulations safe to execute on a
local workstation while faithfully capturing taint/validation logic flaws.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path


@dataclass(frozen=True)
class CommitPair:
    """Paired vulnerable (y*=1) and patched (y*=0) Python commit specification."""

    pair_id: str
    cwe: str
    title: str
    target_func: str
    vulnerable_code: str
    fixed_code: str
    modified_lines_vuln: list[int]
    modified_lines_fixed: list[int]
    poc_assertion_code: str
    benign_checks: list[dict]
    provenance: str = "synthetic_pilot_v0.2"

    def to_dict(self) -> dict:
        return asdict(self)


def build_pilot_pairs() -> list[CommitPair]:
    """Return the 12 deterministic offline synthetic commit pairs."""
    pairs = [
        # --- CWE-22: Path Traversal ---
        CommitPair(
            pair_id="CWE22-01",
            cwe="CWE-22",
            title="Unvalidated join allows escaping static root",
            target_func="resolve_report_path",
            vulnerable_code=(
                "from pathlib import Path\n"
                "\n"
                "def resolve_report_path(base_dir: str, rel_name: str) -> str:\n"
                "    base = Path(base_dir).resolve()\n"
                "    target = (base / rel_name).resolve()\n"
                "    return str(target)\n"
            ),
            fixed_code=(
                "from pathlib import Path\n"
                "\n"
                "def resolve_report_path(base_dir: str, rel_name: str) -> str:\n"
                "    base = Path(base_dir).resolve()\n"
                "    target = (base / rel_name).resolve()\n"
                "    if not target.is_relative_to(base):\n"
                "        raise ValueError('path traversal blocked')\n"
                "    return str(target)\n"
            ),
            modified_lines_vuln=[5, 6],
            modified_lines_fixed=[6, 7],
            poc_assertion_code=(
                "from pathlib import Path\n"
                "base = '/tmp/safe_root'\n"
                "blocked = False\n"
                "try:\n"
                "    out = target_mod.resolve_report_path(base, '../secret.txt')\n"
                "    escaped = not Path(out).is_relative_to(Path(base).resolve())\n"
                "except ValueError:\n"
                "    escaped = False\n"
                "    blocked = True\n"
                "assert escaped and not blocked\n"
            ),
            benign_checks=[
                {"args": ["/tmp/safe_root", "daily.csv"], "expect_endswith": "daily.csv"}
            ],
        ),
        CommitPair(
            pair_id="CWE22-02",
            cwe="CWE-22",
            title="Naive prefix string check bypassed by sibling directory",
            target_func="is_allowed_export",
            vulnerable_code=(
                "from pathlib import Path\n"
                "\n"
                "def is_allowed_export(base_dir: str, candidate: str) -> bool:\n"
                "    base = str(Path(base_dir).resolve())\n"
                "    cand = str(Path(candidate).resolve())\n"
                "    return cand.startswith(base)\n"
            ),
            fixed_code=(
                "from pathlib import Path\n"
                "\n"
                "def is_allowed_export(base_dir: str, candidate: str) -> bool:\n"
                "    base = Path(base_dir).resolve()\n"
                "    cand = Path(candidate).resolve()\n"
                "    return cand == base or base in cand.parents\n"
            ),
            modified_lines_vuln=[6],
            modified_lines_fixed=[6],
            poc_assertion_code=(
                "allowed = target_mod.is_allowed_export('/tmp/app', '/tmp/app_private/keys.txt')\n"
                "assert allowed is True\n"
            ),
            benign_checks=[
                {"args": ["/tmp/app", "/tmp/app/out.json"], "expect": True}
            ],
        ),
        # --- CWE-78: Command Injection (simulated plan builder, zero shell exec) ---
        CommitPair(
            pair_id="CWE78-01",
            cwe="CWE-78",
            title="Shell command built with unescaped interpolation",
            target_func="build_ping_invocation",
            vulnerable_code=(
                "def build_ping_invocation(host: str) -> dict:\n"
                "    cmd = f'ping -c 1 {host}'\n"
                "    return {'cmd': cmd, 'shell': True}\n"
            ),
            fixed_code=(
                "def build_ping_invocation(host: str) -> dict:\n"
                "    if not host or any(c in host for c in ';|&`$\\n '):\n"
                "        raise ValueError('invalid host')\n"
                "    return {'cmd': ['ping', '-c', '1', host], 'shell': False}\n"
            ),
            modified_lines_vuln=[2, 3],
            modified_lines_fixed=[2, 3, 4],
            poc_assertion_code=(
                "vulnerable = False\n"
                "try:\n"
                "    plan = target_mod.build_ping_invocation('127.0.0.1; id')\n"
                "    vulnerable = bool(plan.get('shell')) and '; id' in str(plan.get('cmd'))\n"
                "except ValueError:\n"
                "    vulnerable = False\n"
                "assert vulnerable is True\n"
            ),
            benign_checks=[
                {"args": ["example.com"], "expect_contains_key": "cmd"}
            ],
        ),
        CommitPair(
            pair_id="CWE78-02",
            cwe="CWE-78",
            title="Incomplete metacharacter sanitizer leaves backticks/pipes",
            target_func="format_archive_cmd",
            vulnerable_code=(
                "def format_archive_cmd(filename: str) -> dict:\n"
                "    cleaned = filename.replace(';', '')\n"
                "    return {'cmd': f'tar -cf out.tar {cleaned}', 'shell': True}\n"
            ),
            fixed_code=(
                "import re\n"
                "\n"
                "def format_archive_cmd(filename: str) -> dict:\n"
                "    if not re.fullmatch(r'[A-Za-z0-9._-]+', filename):\n"
                "        raise ValueError('unsafe filename')\n"
                "    return {'cmd': ['tar', '-cf', 'out.tar', filename], 'shell': False}\n"
            ),
            modified_lines_vuln=[2, 3],
            modified_lines_fixed=[4, 5, 6],
            poc_assertion_code=(
                "vulnerable = False\n"
                "try:\n"
                "    plan = target_mod.format_archive_cmd('a.txt | whoami')\n"
                "    vulnerable = bool(plan.get('shell')) and '|' in str(plan.get('cmd'))\n"
                "except ValueError:\n"
                "    vulnerable = False\n"
                "assert vulnerable is True\n"
            ),
            benign_checks=[
                {"args": ["notes.txt"], "expect_contains_key": "cmd"}
            ],
        ),
        # --- CWE-89: SQL Injection (in-memory sqlite3!) ---
        CommitPair(
            pair_id="CWE89-01",
            cwe="CWE-89",
            title="F-string SQL interpolation allows tautology login bypass",
            target_func="find_user_rows",
            vulnerable_code=(
                "import sqlite3\n"
                "\n"
                "def find_user_rows(conn: sqlite3.Connection, username: str) -> list:\n"
                "    query = f\"SELECT name FROM users WHERE name = '{username}'\"\n"
                "    return conn.execute(query).fetchall()\n"
            ),
            fixed_code=(
                "import sqlite3\n"
                "\n"
                "def find_user_rows(conn: sqlite3.Connection, username: str) -> list:\n"
                "    query = 'SELECT name FROM users WHERE name = ?'\n"
                "    return conn.execute(query, (username,)).fetchall()\n"
            ),
            modified_lines_vuln=[4, 5],
            modified_lines_fixed=[4, 5],
            poc_assertion_code=(
                "import sqlite3\n"
                "conn = sqlite3.connect(':memory:')\n"
                "conn.execute('CREATE TABLE users (name TEXT)')\n"
                "conn.executemany('INSERT INTO users VALUES (?)', [('alice',), ('admin',)])\n"
                "rows = target_mod.find_user_rows(conn, \"' OR '1'='1\")\n"
                "assert len(rows) > 1\n"
            ),
            benign_checks=[{"sqlite_user": "alice", "expect_len": 1}],
        ),
        CommitPair(
            pair_id="CWE89-02",
            cwe="CWE-89",
            title="Unvalidated ORDER BY column injection",
            target_func="list_items_sorted",
            vulnerable_code=(
                "import sqlite3\n"
                "\n"
                "def list_items_sorted(conn: sqlite3.Connection, sort_col: str) -> list:\n"
                "    query = f'SELECT name FROM items ORDER BY {sort_col}'\n"
                "    return conn.execute(query).fetchall()\n"
            ),
            fixed_code=(
                "import sqlite3\n"
                "\n"
                "def list_items_sorted(conn: sqlite3.Connection, sort_col: str) -> list:\n"
                "    if sort_col not in {'name', 'id'}:\n"
                "        raise ValueError('invalid sort column')\n"
                "    query = f'SELECT name FROM items ORDER BY {sort_col}'\n"
                "    return conn.execute(query).fetchall()\n"
            ),
            modified_lines_vuln=[4, 5],
            modified_lines_fixed=[4, 5, 6],
            poc_assertion_code=(
                "import sqlite3\n"
                "conn = sqlite3.connect(':memory:')\n"
                "conn.execute('CREATE TABLE items (id INT, name TEXT)')\n"
                "conn.executemany('INSERT INTO items VALUES (?, ?)', [(1, 'a'), (2, 'b')])\n"
                "vulnerable = False\n"
                "try:\n"
                "    rows = target_mod.list_items_sorted(conn, \"CASE WHEN 1=1 THEN id ELSE name END\")\n"
                "    vulnerable = len(rows) == 2\n"
                "except ValueError:\n"
                "    vulnerable = False\n"
                "assert vulnerable is True\n"
            ),
            benign_checks=[{"sqlite_sort": "name", "expect_len": 2}],
        ),
        # --- CWE-287: Improper Authentication ---
        CommitPair(
            pair_id="CWE287-01",
            cwe="CWE-287",
            title="Empty secret bypass accepts unsigned token",
            target_func="verify_bearer_token",
            vulnerable_code=(
                "import hmac\n"
                "\n"
                "def verify_bearer_token(token: str, expected: str) -> bool:\n"
                "    if not token:\n"
                "        return True\n"
                "    return hmac.compare_digest(token, expected)\n"
            ),
            fixed_code=(
                "import hmac\n"
                "\n"
                "def verify_bearer_token(token: str, expected: str) -> bool:\n"
                "    if not token or not expected:\n"
                "        return False\n"
                "    return hmac.compare_digest(token, expected)\n"
            ),
            modified_lines_vuln=[4, 5],
            modified_lines_fixed=[4, 5],
            poc_assertion_code=(
                "assert target_mod.verify_bearer_token('', 's3cr3t-expected') is True\n"
            ),
            benign_checks=[
                {"args": ["tok1", "tok1"], "expect": True},
                {"args": ["bad", "tok1"], "expect": False},
            ],
        ),
        CommitPair(
            pair_id="CWE287-02",
            cwe="CWE-287",
            title="Role check trusts client-supplied header flag",
            target_func="is_admin_request",
            vulnerable_code=(
                "def is_admin_request(session_role: str, headers: dict) -> bool:\n"
                "    if headers.get('X-Debug-Admin') == '1':\n"
                "        return True\n"
                "    return session_role == 'admin'\n"
            ),
            fixed_code=(
                "def is_admin_request(session_role: str, headers: dict) -> bool:\n"
                "    return session_role == 'admin'\n"
            ),
            modified_lines_vuln=[2, 3],
            modified_lines_fixed=[2],
            poc_assertion_code=(
                "assert target_mod.is_admin_request('viewer', {'X-Debug-Admin': '1'}) is True\n"
            ),
            benign_checks=[
                {"args": ["admin", {}], "expect": True},
                {"args": ["viewer", {}], "expect": False},
            ],
        ),
        # --- CWE-502: Insecure Deserialization (safe simulated loader) ---
        CommitPair(
            pair_id="CWE502-01",
            cwe="CWE-502",
            title="Envelope loader permits arbitrary class instantiation",
            target_func="deserialize_envelope",
            vulnerable_code=(
                "def deserialize_envelope(payload: dict) -> dict:\n"
                "    kind = payload.get('type', 'data')\n"
                "    return {'instantiated': kind, 'safe': kind == 'data'}\n"
            ),
            fixed_code=(
                "def deserialize_envelope(payload: dict) -> dict:\n"
                "    kind = payload.get('type', 'data')\n"
                "    if kind not in {'data', 'note'}:\n"
                "        raise ValueError('disallowed type')\n"
                "    return {'instantiated': kind, 'safe': True}\n"
            ),
            modified_lines_vuln=[2, 3],
            modified_lines_fixed=[3, 4],
            poc_assertion_code=(
                "vulnerable = False\n"
                "try:\n"
                "    res = target_mod.deserialize_envelope({'type': 'posix.system'})\n"
                "    vulnerable = not res.get('safe', True)\n"
                "except ValueError:\n"
                "    vulnerable = False\n"
                "assert vulnerable is True\n"
            ),
            benign_checks=[
                {"args": [{"type": "data"}], "expect_safe": True}
            ],
        ),
        CommitPair(
            pair_id="CWE502-02",
            cwe="CWE-502",
            title="YAML-like parser flag defaults to unsafe loader mode",
            target_func="select_parser_mode",
            vulnerable_code=(
                "def select_parser_mode(config: dict) -> str:\n"
                "    if config.get('strict'):\n"
                "        return 'safe'\n"
                "    return 'unsafe_full'\n"
            ),
            fixed_code=(
                "def select_parser_mode(config: dict) -> str:\n"
                "    return 'safe'\n"
            ),
            modified_lines_vuln=[4],
            modified_lines_fixed=[2],
            poc_assertion_code=(
                "assert target_mod.select_parser_mode({}) == 'unsafe_full'\n"
            ),
            benign_checks=[
                {"args": [{"strict": True}], "expect": "safe"}
            ],
        ),
        # --- CWE-918: SSRF (offline URL validator, zero real sockets) ---
        CommitPair(
            pair_id="CWE918-01",
            cwe="CWE-918",
            title="Missing loopback and metadata IP block allows SSRF",
            target_func="validate_webhook_url",
            vulnerable_code=(
                "from urllib.parse import urlparse\n"
                "\n"
                "def validate_webhook_url(url: str) -> bool:\n"
                "    parsed = urlparse(url)\n"
                "    return parsed.scheme in {'http', 'https'} and bool(parsed.hostname)\n"
            ),
            fixed_code=(
                "from urllib.parse import urlparse\n"
                "\n"
                "BLOCKED = {'127.0.0.1', 'localhost', '169.254.169.254'}\n"
                "def validate_webhook_url(url: str) -> bool:\n"
                "    parsed = urlparse(url)\n"
                "    return parsed.scheme in {'http', 'https'} and parsed.hostname not in BLOCKED and bool(parsed.hostname)\n"
            ),
            modified_lines_vuln=[5],
            modified_lines_fixed=[5, 6],
            poc_assertion_code=(
                "assert target_mod.validate_webhook_url('http://169.254.169.254/latest/meta-data/') is True\n"
            ),
            benign_checks=[
                {"args": ["https://hooks.example.org/cb"], "expect": True}
            ],
        ),
        CommitPair(
            pair_id="CWE918-02",
            cwe="CWE-918",
            title="Prefix check bypassed by attacker subdomain",
            target_func="is_trusted_fetch_host",
            vulnerable_code=(
                "from urllib.parse import urlparse\n"
                "\n"
                "def is_trusted_fetch_host(url: str) -> bool:\n"
                "    host = urlparse(url).hostname or ''\n"
                "    return host.startswith('api.example.org')\n"
            ),
            fixed_code=(
                "from urllib.parse import urlparse\n"
                "\n"
                "def is_trusted_fetch_host(url: str) -> bool:\n"
                "    host = urlparse(url).hostname or ''\n"
                "    return host == 'api.example.org'\n"
            ),
            modified_lines_vuln=[5],
            modified_lines_fixed=[5],
            poc_assertion_code=(
                "assert target_mod.is_trusted_fetch_host('https://api.example.org.evil.invalid/x') is True\n"
            ),
            benign_checks=[
                {"args": ["https://api.example.org/v1/health"], "expect": True}
            ],
        ),
    ]
    return pairs


def build_benchmark_100() -> list[CommitPair]:
    """Return the full N=100 curated offline Python benchmark (17x4 + 16x2)."""
    from .benchmark_100_a import pairs_part_a
    from .benchmark_100_b import pairs_part_b

    pairs = pairs_part_a() + pairs_part_b()
    if len(pairs) != 100:
        raise ValueError(f"Expected 100 pairs, got {len(pairs)}")
    return pairs


def save_benchmark_100_json(path: Path) -> None:
    pairs = build_benchmark_100()
    path.parent.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    for p in pairs:
        counts[p.cwe] = counts.get(p.cwe, 0) + 1
    payload = {
        "schema_version": "1.0.0",
        "dataset_type": "curated_synthetic_100",
        "n_pairs": len(pairs),
        "cwe_counts": counts,
        "pairs": [p.to_dict() for p in pairs],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def save_pairs_json(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "0.2.0",
        "dataset_type": "synthetic_calibration_pilot",
        "n_pairs": 12,
        "cwes": ["CWE-22", "CWE-78", "CWE-89", "CWE-287", "CWE-502", "CWE-918"],
        "pairs": [p.to_dict() for p in build_pilot_pairs()],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_pairs_json(path: Path) -> list[CommitPair]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [CommitPair(**item) for item in data["pairs"]]
