import hashlib
import hmac
import os
from typing import Dict, List

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

app = FastAPI()

ATTEST_KEY = os.environ.get("ATTEST_KEY",)

# Maps run_id -> list of raw UTF-8 entry bytes
logs: Dict[str, List[bytes]] = {}


def largest_power_of_two_less_than(n: int) -> int:
    """Return k such that k is a power of 2 and k < n <= 2*k (RFC 6962 §2.1)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def mth(entries: List[bytes]) -> bytes:
    """Compute the 32-byte RFC 6962 §2.1 Merkle Tree Hash."""
    n = len(entries)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + entries[0]).digest()
    k = largest_power_of_two_less_than(n)
    left = mth(entries[:k])
    right = mth(entries[k:])
    return hashlib.sha256(b"\x01" + left + right).digest()


def audit_path(m: int, entries: List[bytes]) -> List[bytes]:
    """Compute the RFC 6962 §2.1.1 Merkle audit path for 0-based index m."""
    n = len(entries)
    if n == 1:
        return []
    k = largest_power_of_two_less_than(n)
    if m < k:
        return audit_path(m, entries[:k]) + [mth(entries[k:])]
    return audit_path(m - k, entries[k:]) + [mth(entries[:k])]


class ResetRequest(BaseModel):
    run_id: str


class AppendRequest(BaseModel):
    run_id: str
    data: str


@app.post("/reset")
def reset_log(body: ResetRequest):
    logs[body.run_id] = []
    return {"ok": True}


@app.post("/append")
def append_entry(body: AppendRequest):
    entries = logs.setdefault(body.run_id, [])
    raw = body.data.encode("utf-8")
    index = len(entries)
    entries.append(raw)
    leaf_hash = mth([raw]).hex()
    root_hash = mth(entries).hex()
    return {
        "index": index,
        "leaf_hash": leaf_hash,
        "root": root_hash,
    }


@app.get("/proof")
def get_proof(run_id: str = Query(...), index: int = Query(...)):
    entries = logs.get(run_id)
    if entries is None or index < 0 or index >= len(entries):
        raise HTTPException(status_code=404, detail="Index out of range")
    leaf_hash = mth([entries[index]]).hex()
    root_hash = mth(entries).hex()
    path = [node.hex() for node in audit_path(index, entries)]
    return {
        "leaf_hash": leaf_hash,
        "root": root_hash,
        "audit_path": path,
    }


@app.get("/attest")
def attest(nonce: str = Query(...)):
    mac = hmac.new(
        ATTEST_KEY.encode("utf-8"),
        nonce.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"proof": mac}

