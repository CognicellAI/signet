-- Existing installations retain their legacy visibility until reviewed pack admission.
CREATE TABLE IF NOT EXISTS pack_disclosures (
    operation TEXT PRIMARY KEY REFERENCES manifests(operation) ON DELETE CASCADE,
    manifest_sha256 TEXT NOT NULL
);
