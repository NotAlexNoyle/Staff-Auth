-- When each user's sessions were last revoked, so panel tokens issued before then are refused
CREATE TABLE session_revocations
(
    uuid       UUID PRIMARY KEY,
    revoked_at TIMESTAMPTZ NOT NULL
);
