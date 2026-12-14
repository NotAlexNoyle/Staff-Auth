-- Each user's last full sign-in: the Minecraft server lets that account join from that IP until it expires
CREATE TABLE minecraft_sign_ins
(
    uuid           UUID PRIMARY KEY,
    minecraft_uuid UUID        NOT NULL,
    ip             TEXT        NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL
);
