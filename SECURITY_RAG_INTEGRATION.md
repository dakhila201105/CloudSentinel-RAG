# Secure OWASP RAG add-on for CloudSentinel

This folder is an **add-on implementation**, not a claim that the GitHub repository
has already been fully migrated or integrated. It intentionally keeps public OWASP
documents separate from private user/security records.

## Security model

- The vector collection contains only curated public OWASP guidance.
- Login, audit, threat and honeypot logs are never embedded or persisted in Chroma.
- Per-request event context is minimized and redacted before it reaches the LLM.
- Retrieved text and event fields are untrusted data; prompt-injection instructions
  inside them must never be followed.
- The model callable is plain text generation only. Do not enable tools, function
  calling, database access, shell access, or security-control actions.
- The model cannot approve users, block accounts, modify sessions, or change scores.
- Human administrators remain responsible for decisions.
- Keep the Chroma directory private and out of Git. Do not commit `instance/`,
  `.env`, credentials, database files, or raw logs.

## Install

```powershell
pip install -r requirements-rag.txt
```

The embedding model is downloaded by SentenceTransformers on first use. In restricted
or offline environments, pre-provision the model from an approved source and pin its
revision. Do not download arbitrary embedding models at runtime.

## Build the OWASP knowledge base

```powershell
python -m scripts.ingest_owasp
```

Only HTTPS pages from `cheatsheetseries.owasp.org` and `owasp.org` are accepted.
Redirects are disabled, responses are size-limited, and the sources are explicitly
listed in `security/rag/ingest.py`. Review source changes before adding URLs.

## LLM adapter contract

Implement an adapter in your chosen provider integration with this signature:

```python
def llm_generate(system_prompt: str, user_prompt: str) -> str:
    # Send only the two text prompts to your approved model provider.
    # Disable tools/function calling and do not attach database or app credentials.
    # Set a strict timeout and response-token limit.
    ...
```

Do not put provider API keys in source code. Load them from environment variables or
a secret manager. Never send passwords, OTPs, session cookies, access tokens, full
request bodies, or unnecessary personal data to the provider.

## Flask integration pattern

Integrate only after confirming the actual model names and admin authorization helper
in the target app. The endpoint must:
1. Require an authenticated administrator (server-side role check).
2. Accept a stable user identifier and fetch only the minimum required records.
3. Build an allow-listed event dictionary from known fields; never serialize ORM
   objects wholesale.
4. Call `explain(event, store, llm_generate)`.
5. Return a JSON explanation; never perform writes or change risk scores.

Example (adapt names to the real application):

```python
from flask import jsonify, request
from flask_login import login_required, current_user
from security.rag.assistant import explain
from security.rag.store import OwaspStore

owasp_store = OwaspStore()

@app.post("/admin/security-assistant/rag")
@login_required
def security_assistant_rag():
    if getattr(current_user, "role", None) != "admin":
        return jsonify({"error": "Forbidden"}), 403

    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    if not username or len(username) > 80:
        return jsonify({"error": "Invalid username"}), 400

    # Replace with a query using the actual schema. Do not pass an ORM object.
    rows = LoginLog.query.filter_by(username_attempted=username).limit(50).all()
    event = {
        "username": username,
        "records": [{
            "timestamp": row.timestamp.isoformat() if row.timestamp else None,
            "success": bool(row.success),
            "risk_level": str(row.risk_level or "")[:20],
            "risk_score": row.risk_score,
            "decision": str(row.decision or "")[:40],
            # Include only coarse indicators. Avoid raw request bodies, tokens,
            # full IP addresses, device fingerprints and precise geolocation.
        } for row in rows],
    }
    report = explain(event, owasp_store, llm_generate)
    return jsonify(report)
```

`llm_generate` is intentionally left provider-specific. Connect it only after selecting
a provider and confirming its privacy/data-retention terms.

## Production hardening still required

- Add CSRF protection if the app uses cookie-based sessions.
- Apply rate limits and request-size limits to the endpoint.
- Add tenant/user-level authorization if admins are scoped.
- Audit assistant invocations without recording raw prompts or secrets.
- Restrict access to the Chroma directory and encrypt disks/backups.
- Pin dependency and embedding-model versions; scan dependencies.
- Add tests for authorization, CSRF, prompt injection, malformed model output,
  provider timeouts, and data-redaction edge cases.
- Review OWASP source licensing/terms and refresh cadence.
- Do not treat semantic similarity as proof of a vulnerability.
