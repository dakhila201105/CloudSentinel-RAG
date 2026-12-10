"""Run manually to refresh the local OWASP-only knowledge collection."""
from security.rag.ingest import DEFAULT_SOURCES, load_source
from security.rag.store import OwaspStore

def main():
    store = OwaspStore()
    total = 0
    for url in DEFAULT_SOURCES:
        chunks = load_source(url)
        total += store.upsert(chunks)
        print(f"Indexed {len(chunks)} chunks from {url}")
    print(f"Upserted {total} OWASP chunks.")

if __name__ == "__main__":
    main()
