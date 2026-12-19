CREATE TABLE IF NOT EXISTS metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    day TEXT NOT NULL,
    initial TEXT
);
INSERT OR IGNORE INTO metadata VALUES (1, '0', NULL);

CREATE TABLE IF NOT EXISTS teams (
    id TEXT PRIMARY KEY NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('team', 'feed', 'scanner', 'ops')),
    caller TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1))
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS current_token ON tokens (role, caller) WHERE active = 1;

CREATE TABLE IF NOT EXISTS deployments (
    id TEXT PRIMARY KEY NOT NULL,
    team TEXT NOT NULL REFERENCES teams (id),
    criticality INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 5),
    windows TEXT NOT NULL,
    last_scan TEXT
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('plain', 'wren', 'heron', 'crane')),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    version_key TEXT NOT NULL,
    day TEXT NOT NULL,
    yanked TEXT,
    PRIMARY KEY (ecosystem, package, version_key)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS installed (
    deployment TEXT NOT NULL REFERENCES deployments (id),
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    version_key TEXT NOT NULL,
    PRIMARY KEY (deployment, ecosystem, package),
    FOREIGN KEY (ecosystem, package, version_key) REFERENCES releases (ecosystem, package, version_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS installed_by_package ON installed (ecosystem, package);

CREATE TABLE IF NOT EXISTS advisories (
    id TEXT PRIMARY KEY NOT NULL,
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('plain', 'wren', 'heron', 'crane')),
    package TEXT NOT NULL,
    ranges TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 100),
    likelihood INTEGER NOT NULL CHECK (likelihood BETWEEN 0 AND 1000),
    published TEXT NOT NULL,
    exploited TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS advisory_by_package ON advisories (ecosystem, package);

CREATE TABLE IF NOT EXISTS exposures (
    deployment TEXT NOT NULL REFERENCES deployments (id),
    advisory TEXT NOT NULL REFERENCES advisories (id),
    opened TEXT NOT NULL,
    fix_by TEXT NOT NULL,
    PRIMARY KEY (deployment, advisory)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS plans (
    day TEXT PRIMARY KEY NOT NULL,
    response TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS retries (
    role TEXT NOT NULL,
    caller TEXT NOT NULL,
    key TEXT NOT NULL,
    path TEXT NOT NULL,
    body TEXT NOT NULL,
    status INTEGER NOT NULL,
    response TEXT NOT NULL,
    PRIMARY KEY (role, caller, key)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS freezes (
    deployment TEXT NOT NULL REFERENCES deployments (id),
    first_day TEXT NOT NULL,
    last_day TEXT NOT NULL,
    recorded_day TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS freezes_by_deployment ON freezes (deployment);
