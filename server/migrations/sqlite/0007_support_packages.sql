-- Packages Quick Support : exécutable sans installation propre à une
-- organisation, publié par un lien public (docs/adr/0006-packages-generes.md).

CREATE TABLE support_packages (
    id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    -- Parc dont les permissions s'appliquent aux sessions Quick Support.
    fleet_id TEXT NOT NULL REFERENCES fleets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    -- Code embarqué dans l'exécutable, et secret du lien public /qs/<code>.
    code TEXT NOT NULL UNIQUE,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    downloads INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX support_packages_entity ON support_packages(entity_id);
