-- A User may pin their ordinary Devices to one Exit (ADR 0016). NULL means
-- automatic path selection (ADR 0008). Deleting the pinned Node clears the
-- pin, so the User falls back to automatic selection rather than losing the
-- foreign key's row.
ALTER TABLE users ADD COLUMN exit_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL;
