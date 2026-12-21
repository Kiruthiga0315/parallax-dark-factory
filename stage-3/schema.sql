CREATE TABLE IF NOT EXISTS metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    day TEXT NOT NULL,
    initial TEXT,
    history_floor TEXT
);
INSERT OR IGNORE INTO metadata VALUES (1, '0', NULL, '0');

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
    requires TEXT NOT NULL,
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

-- Each interval is inclusive at its start and exclusive at its end. Multiple
-- writes on one day leave only that day's last state visible.
CREATE TABLE IF NOT EXISTS deployment_history (
    id TEXT NOT NULL REFERENCES deployments (id),
    since TEXT NOT NULL,
    until TEXT,
    criticality INTEGER NOT NULL,
    windows TEXT NOT NULL,
    last_scan TEXT,
    PRIMARY KEY (id, since)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS deployment_history_open ON deployment_history (id) WHERE until IS NULL;

CREATE TABLE IF NOT EXISTS installed_history (
    deployment TEXT NOT NULL REFERENCES deployments (id),
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    since TEXT NOT NULL,
    until TEXT,
    version TEXT NOT NULL,
    version_key TEXT NOT NULL,
    PRIMARY KEY (deployment, ecosystem, package, since),
    FOREIGN KEY (ecosystem, package, version_key) REFERENCES releases (ecosystem, package, version_key)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS installed_history_open
    ON installed_history (deployment, ecosystem, package) WHERE until IS NULL;

CREATE TABLE IF NOT EXISTS exposure_history (
    deployment TEXT NOT NULL REFERENCES deployments (id),
    advisory TEXT NOT NULL REFERENCES advisories (id),
    since TEXT NOT NULL,
    until TEXT,
    opened TEXT NOT NULL,
    fix_by TEXT NOT NULL,
    PRIMARY KEY (deployment, advisory, since)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS exposure_history_open
    ON exposure_history (deployment, advisory) WHERE until IS NULL;

-- Reset and import seed or restore history explicitly while history_floor is NULL.
CREATE TRIGGER IF NOT EXISTS record_deployment AFTER UPDATE ON deployments
WHEN (SELECT history_floor FROM metadata) IS NOT NULL
 AND (NEW.criticality IS NOT OLD.criticality OR NEW.windows IS NOT OLD.windows OR NEW.last_scan IS NOT OLD.last_scan)
BEGIN
    UPDATE deployment_history SET until = (SELECT day FROM metadata)
    WHERE id = NEW.id AND until IS NULL AND since <> (SELECT day FROM metadata);
    INSERT INTO deployment_history
    VALUES (NEW.id, (SELECT day FROM metadata), NULL, NEW.criticality, NEW.windows, NEW.last_scan)
    ON CONFLICT (id, since) DO UPDATE
    SET criticality = excluded.criticality, windows = excluded.windows, last_scan = excluded.last_scan;
END;

CREATE TRIGGER IF NOT EXISTS insert_installed AFTER INSERT ON installed
WHEN (SELECT history_floor FROM metadata) IS NOT NULL
BEGIN
    INSERT INTO installed_history
    VALUES (NEW.deployment, NEW.ecosystem, NEW.package, (SELECT day FROM metadata), NULL, NEW.version, NEW.version_key);
END;

CREATE TRIGGER IF NOT EXISTS update_installed AFTER UPDATE ON installed
WHEN (SELECT history_floor FROM metadata) IS NOT NULL
BEGIN
    UPDATE installed_history SET until = (SELECT day FROM metadata)
    WHERE deployment = NEW.deployment AND ecosystem = NEW.ecosystem AND package = NEW.package
      AND until IS NULL AND since <> (SELECT day FROM metadata);
    INSERT INTO installed_history
    VALUES (NEW.deployment, NEW.ecosystem, NEW.package, (SELECT day FROM metadata), NULL, NEW.version, NEW.version_key)
    ON CONFLICT (deployment, ecosystem, package, since) DO UPDATE
    SET version = excluded.version, version_key = excluded.version_key;
END;

CREATE TRIGGER IF NOT EXISTS delete_installed AFTER DELETE ON installed
WHEN (SELECT history_floor FROM metadata) IS NOT NULL
BEGIN
    DELETE FROM installed_history
    WHERE deployment = OLD.deployment AND ecosystem = OLD.ecosystem AND package = OLD.package
      AND until IS NULL AND since = (SELECT day FROM metadata);
    UPDATE installed_history SET until = (SELECT day FROM metadata)
    WHERE deployment = OLD.deployment AND ecosystem = OLD.ecosystem AND package = OLD.package AND until IS NULL;
END;

CREATE TRIGGER IF NOT EXISTS insert_exposure AFTER INSERT ON exposures
WHEN (SELECT history_floor FROM metadata) IS NOT NULL
BEGIN
    INSERT INTO exposure_history
    VALUES (NEW.deployment, NEW.advisory, (SELECT day FROM metadata), NULL, NEW.opened, NEW.fix_by);
END;

CREATE TRIGGER IF NOT EXISTS delete_exposure AFTER DELETE ON exposures
WHEN (SELECT history_floor FROM metadata) IS NOT NULL
BEGIN
    DELETE FROM exposure_history
    WHERE deployment = OLD.deployment AND advisory = OLD.advisory
      AND until IS NULL AND since = (SELECT day FROM metadata);
    UPDATE exposure_history SET until = (SELECT day FROM metadata)
    WHERE deployment = OLD.deployment AND advisory = OLD.advisory AND until IS NULL;
END;
