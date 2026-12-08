-- Packages de déploiement : installeurs du host personnalisés pour un parc,
-- téléchargeables par un lien public (docs/adr/0006-packages-generes.md).

CREATE TABLE deploy_packages (
    id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    fleet_id TEXT NOT NULL REFERENCES fleets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    -- Jeton d'enrôlement multi-usage dédié, embarqué dans chaque fichier
    -- généré : gardé en clair (le lien public donne le même pouvoir).
    token_id TEXT NOT NULL UNIQUE REFERENCES enrollment_tokens(id) ON DELETE CASCADE,
    enroll_token TEXT NOT NULL,
    -- Secret du lien public `/dl/<link>`.
    link TEXT NOT NULL UNIQUE,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    -- NULL : sans expiration (jusqu'à la révocation).
    expires_at INTEGER,
    downloads INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX deploy_packages_entity ON deploy_packages(entity_id);
