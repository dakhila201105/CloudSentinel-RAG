# CloudSentinel RAG

CloudSentinel security monitoring with an OWASP-grounded Retrieval-Augmented Generation assistant.

## Optional OWASP RAG reference assistant

The OWASP knowledge index is an optional local add-on. It stores only curated public OWASP pages under `instance/owasp_chroma/`, which is ignored by Git. It does not ingest login logs or user records, and it is not wired into authentication or access decisions.

Install the optional dependencies and build the local index:

```powershell
python -m pip install -r requirements-rag.txt
python -m scripts.ingest_owasp
```

The first run needs network access to the allow-listed OWASP pages and downloads the sentence-transformer embedding model. The explanation API is provider-neutral; a model adapter must be supplied by the host application before it can generate explanations. See `SECURITY_RAG_INTEGRATION.md` for the privacy boundary and adapter contract.
