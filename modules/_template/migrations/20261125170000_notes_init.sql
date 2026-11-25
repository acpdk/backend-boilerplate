CREATE SCHEMA notes;
GRANT USAGE ON SCHEMA notes TO app;

CREATE TABLE notes.notes (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL,
    author_id uuid,
    body_sealed bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notes_org ON notes.notes (org_id, created_at DESC);

ALTER TABLE notes.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON notes.notes USING (org_id = kernel.current_org());

GRANT SELECT, INSERT, DELETE ON notes.notes TO app;
