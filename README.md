# Merkle Vault

An append-only, content-addressed log implementing **RFC 6962** (Certificate Transparency) Merkle Hash Trees, inclusion audit paths, and HMAC-SHA256 endpoint attestation using FastAPI.

## Hashing Rules (RFC 6962 §2.1)

All digests use `SHA-256` and are returned as 64-character lowercase hex strings:

- **Empty log (`0` entries):** `SHA-256("")`
- **Leaf hash (`1` entry):** `SHA-256(0x00 || utf8(data))`
- **Internal node (`n > 1` entries):** `SHA-256(0x01 || left || right)`, splitting at `k`, the largest power of two strictly less than `n` (`k < n <= 2k`)
- **Audit path (§2.1.1):** Ordered from deepest sibling near the leaf up to the highest sibling near the root

## API Endpoints

| Method & Path | Input | Response |
| --- | --- | --- |
| `POST /reset` | `{"run_id": "<id>"}` | `{"ok": true}` |
| `POST /append` | `{"run_id": "<id>", "data": "<str>"}` | `{"index": 0, "leaf_hash": "<hex>", "root": "<hex>"}` |
| `GET /proof` | `?run_id=<id>&index=<i>` | `{"leaf_hash": "<hex>", "root": "<hex>", "audit_path": ["<hex>", ...]}` (`404` if out of range) |
| `GET /attest` | `?nonce=<n>` | `{"proof": "<hmac-sha256 hex>"}` using `ATTEST_KEY` |

## Run Locally

```bash
pip install -r requirements.txt
ATTEST_KEY=your-secret-key uvicorn app:app --host 127.0.0.1 --port 8000
```

On Windows PowerShell:

```powershell
$env:ATTEST_KEY="your-secret-key"
uvicorn app:app --host 127.0.0.1 --port 8000
```

Run with a single worker because log state is stored in memory per `run_id`.
