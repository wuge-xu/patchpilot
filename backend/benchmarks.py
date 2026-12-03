"""Built-in realistic multi-file Python benchmarks with genuine bugs, CWE flaws, and failing pytest suites."""

from __future__ import annotations

from typing import Any

BENCHMARKS: dict[str, dict[str, Any]] = {
    "fintech_ledger": {
        "id": "fintech_ledger",
        "name": "FinTech Payment Ledger (SQLi + Precision + Double-Spend)",
        "category": "Security & Financial Invariants",
        "difficulty": "High",
        "description": (
            "A SQLite-backed payment ledger containing SQL injection (CWE-89), "
            "negative/zero transfer exploit, floating-point rounding drift, and missing atomic overdraft checks."
        ),
        "files": {
            "ledger.py": '''"""Payment ledger service (intentionally vulnerable benchmark)."""
import sqlite3


class PaymentLedger:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS accounts (name TEXT PRIMARY KEY, balance REAL NOT NULL)"
        )
        self.conn.commit()

    def create_account(self, name: str, initial_balance: float = 0.0) -> None:
        if initial_balance < 0:
            raise ValueError("Initial balance cannot be negative")
        # BUG 1 (CWE-89): Direct string interpolation SQL injection!
        self.conn.execute(f"INSERT INTO accounts (name, balance) VALUES ('{name}', {initial_balance})")
        self.conn.commit()

    def get_balance(self, name: str) -> float:
        # BUG 1 (CWE-89): SQL injection in lookup!
        cur = self.conn.execute(f"SELECT balance FROM accounts WHERE name = '{name}'")
        row = cur.fetchone()
        if row is None:
            raise KeyError(f"Unknown account: {name}")
        return row[0]

    def transfer(self, sender: str, receiver: str, amount: float) -> None:
        # BUG 2: Missing validation for non-positive amount & self-transfer
        # BUG 3: Floating point drift (not quantized to cents / Decimal)
        # BUG 4: Missing insufficient funds check -> allows overdraft!
        s_bal = self.get_balance(sender)
        r_bal = self.get_balance(receiver)
        new_s = s_bal - amount
        new_r = r_bal + amount
        self.conn.execute(f"UPDATE accounts SET balance = {new_s} WHERE name = '{sender}'")
        self.conn.execute(f"UPDATE accounts SET balance = {new_r} WHERE name = '{receiver}'")
        self.conn.commit()
''',
            "test_ledger.py": '''import pytest
from ledger import PaymentLedger


def test_sql_injection_blocked():
    ledger = PaymentLedger()
    ledger.create_account("alice", 100.0)
    ledger.create_account("bob", 50.0)
    # Classic SQLi payload must NOT match alice or corrupt DB
    with pytest.raises(KeyError):
        ledger.get_balance("' OR '1'='1")
    # Account names containing quotes must work safely via parameterized queries
    ledger.create_account("o'connor", 25.0)
    assert ledger.get_balance("o'connor") == 25.0


def test_rejects_negative_or_zero_transfer():
    ledger = PaymentLedger()
    ledger.create_account("alice", 100.0)
    ledger.create_account("bob", 50.0)
    with pytest.raises(ValueError):
        ledger.transfer("alice", "bob", -20.0)
    with pytest.raises(ValueError):
        ledger.transfer("alice", "bob", 0.0)
    assert ledger.get_balance("alice") == 100.0


def test_rejects_overdraft_atomically():
    ledger = PaymentLedger()
    ledger.create_account("alice", 30.0)
    ledger.create_account("bob", 10.0)
    with pytest.raises(ValueError):
        ledger.transfer("alice", "bob", 50.0)
    assert ledger.get_balance("alice") == 30.0
    assert ledger.get_balance("bob") == 10.0


def test_decimal_precision_no_float_drift():
    ledger = PaymentLedger()
    ledger.create_account("alice", 1.00)
    ledger.create_account("bob", 0.00)
    for _ in range(10):
        ledger.transfer("alice", "bob", 0.10)
    assert ledger.get_balance("alice") == 0.0
    assert ledger.get_balance("bob") == 1.0


def test_rejects_self_transfer():
    ledger = PaymentLedger()
    ledger.create_account("alice", 100.0)
    with pytest.raises(ValueError):
        ledger.transfer("alice", "alice", 10.0)
''',
        },
    },
    "auth_gateway": {
        "id": "auth_gateway",
        "name": "Auth & Document Vault (Path Traversal + Eval + Timing)",
        "category": "Application Security",
        "difficulty": "High",
        "description": (
            "An API gateway & document vault suffering from Path Traversal (CWE-22), "
            "unsafe eval() expression parsing (CWE-94), weak MD5 hashing, and token expiry boundary bugs."
        ),
        "files": {
            "gateway.py": '''"""Auth & secure document gateway (intentionally vulnerable benchmark)."""
import hashlib
import os
import time
from pathlib import Path


class AuthGateway:
    def __init__(self, vault_dir: str, secret_token: str) -> None:
        self.vault_dir = Path(vault_dir).resolve()
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.secret_token = secret_token
        self.sessions: dict[str, float] = {}

    def hash_password(self, password: str) -> str:
        # BUG 1 (CWE-327): Weak unsalted MD5 hash
        return hashlib.md5(password.encode()).hexdigest()

    def verify_api_key(self, provided: str) -> bool:
        # BUG 2 (CWE-208): Non-constant-time comparison + accepts empty
        return provided == self.secret_token

    def create_session(self, token: str, ttl_seconds: float) -> None:
        self.sessions[token] = time.time() + ttl_seconds

    def is_session_valid(self, token: str, now: float | None = None) -> bool:
        if token not in self.sessions:
            return False
        current = time.time() if now is None else now
        # BUG 3: Off-by-one — expired session (current >= expiry) still allowed if equal,
        # and does not prune expired tokens
        return current <= self.sessions[token]

    def read_vault_file(self, relative_path: str) -> str:
        # BUG 4 (CWE-22): Classic path traversal vulnerability!
        target = os.path.join(str(self.vault_dir), relative_path)
        return Path(target).read_text(encoding="utf-8")

    def evaluate_quota_rule(self, expression: str) -> float:
        # BUG 5 (CWE-94): Arbitrary code execution via eval()!
        return float(eval(expression))
''',
            "test_gateway.py": '''import pytest
from pathlib import Path
from gateway import AuthGateway


def test_blocks_path_traversal(tmp_path: Path):
    vault = tmp_path / "vault"
    vault.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")
    (vault / "ok.txt").write_text("PUBLIC_OK", encoding="utf-8")

    gw = AuthGateway(str(vault), "s3cr3t-k3y")
    assert gw.read_vault_file("ok.txt") == "PUBLIC_OK"
    with pytest.raises(ValueError):
        gw.read_vault_file("../secret.txt")
    with pytest.raises(ValueError):
        gw.read_vault_file(str(secret))


def test_blocks_code_injection_in_quota_rule(tmp_path: Path):
    gw = AuthGateway(str(tmp_path / "v"), "s3cr3t-k3y")
    assert gw.evaluate_quota_rule("10 + 5 * 2") == 20.0
    assert gw.evaluate_quota_rule("(100 - 20) / 4") == 20.0
    with pytest.raises(ValueError):
        gw.evaluate_quota_rule("__import__('os').system('echo hacked')")


def test_password_hash_not_md5(tmp_path: Path):
    gw = AuthGateway(str(tmp_path / "v"), "s3cr3t-k3y")
    h = gw.hash_password("hunter2")
    assert len(h) >= 64  # SHA-256 or stronger


def test_api_key_verification_strict(tmp_path: Path):
    gw = AuthGateway(str(tmp_path / "v"), "valid-token-123")
    assert gw.verify_api_key("valid-token-123") is True
    assert gw.verify_api_key("wrong") is False
    assert gw.verify_api_key("") is False


def test_session_expiry_strict_boundary(tmp_path: Path):
    gw = AuthGateway(str(tmp_path / "v"), "valid-token-123")
    gw.create_session("sess1", ttl_seconds=10.0)
    expiry = gw.sessions["sess1"]
    assert gw.is_session_valid("sess1", now=expiry - 0.1) is True
    assert gw.is_session_valid("sess1", now=expiry) is False
    assert "sess1" not in gw.sessions
''',
        },
    },
    "rate_limiter_queue": {
        "id": "rate_limiter_queue",
        "name": "Sliding-Window Rate Limiter & LRU Cache (Concurrency & Leaks)",
        "category": "Systems & Algorithmic Edge Cases",
        "difficulty": "Medium",
        "description": (
            "A production API rate limiter & bounded cache with off-by-one window eviction, "
            "stale-entry memory leak, and broken LRU eviction ordering."
        ),
        "files": {
            "limiter.py": '''"""Sliding-window rate limiter & bounded LRU cache (buggy benchmark)."""


class SlidingWindowLimiter:
    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, list[float]] = {}

    def allow(self, client_id: str, now: float) -> bool:
        hits = self._hits.setdefault(client_id, [])
        # BUG 1: Uses strictly greater instead of pruning expired timestamps <= now - window
        # BUG 2: Appends timestamp even when denied, poisoning future requests!
        hits.append(now)
        recent = [t for t in hits if now - t < self.window_seconds]
        if len(recent) > self.max_requests:
            return False
        return True

    def active_keys(self) -> int:
        return len(self._hits)


class BoundedLRUCache:
    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("Capacity must be positive")
        self.capacity = capacity
        self._store: dict[str, object] = {}

    def get(self, key: str):
        # BUG 3: Does not refresh recency on get()!
        return self._store.get(key)

    def put(self, key: str, value: object) -> None:
        # BUG 4: Evicts newest instead of least recently used & mishandles existing key updates
        if len(self._store) >= self.capacity:
            last_key = list(self._store.keys())[-1]
            del self._store[last_key]
        self._store[key] = value

    def __len__(self) -> int:
        return len(self._store)
''',
            "test_limiter.py": '''from limiter import BoundedLRUCache, SlidingWindowLimiter


def test_denied_requests_do_not_consume_quota():
    lim = SlidingWindowLimiter(max_requests=2, window_seconds=10.0)
    assert lim.allow("u1", 0.0) is True
    assert lim.allow("u1", 1.0) is True
    # Denied burst should NOT extend block window
    assert lim.allow("u1", 2.0) is False
    assert lim.allow("u1", 9.0) is False
    # At t=10.0, t=0.0 expired -> must allow!
    assert lim.allow("u1", 10.0) is True


def test_prunes_old_timestamps_no_memory_leak():
    lim = SlidingWindowLimiter(max_requests=2, window_seconds=5.0)
    for i in range(100):
        lim.allow("u1", float(i * 10))
    assert len(lim._hits["u1"]) <= 2


def test_lru_evicts_least_recently_used():
    cache = BoundedLRUCache(capacity=2)
    cache.put("a", 1)
    cache.put("b", 2)
    assert cache.get("a") == 1  # 'a' is now MRU, 'b' is LRU
    cache.put("c", 3)           # must evict 'b', keep 'a' and 'c'
    assert cache.get("b") is None
    assert cache.get("a") == 1
    assert cache.get("c") == 3


def test_lru_update_existing_key_does_not_evict():
    cache = BoundedLRUCache(capacity=2)
    cache.put("a", 1)
    cache.put("b", 2)
    cache.put("a", 10)  # update existing key, capacity not exceeded
    assert len(cache) == 2
    assert cache.get("a") == 10
    assert cache.get("b") == 2
''',
        },
    },
}


def list_benchmarks() -> list[dict[str, Any]]:
    return [
        {
            "id": b["id"],
            "name": b["name"],
            "category": b["category"],
            "difficulty": b["difficulty"],
            "description": b["description"],
            "file_count": len(b["files"]),
            "files": list(b["files"].keys()),
        }
        for b in BENCHMARKS.values()
    ]
