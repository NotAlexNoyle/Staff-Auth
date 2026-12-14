-- Deleted users' UUIDs (the subject apps know them by), so adding the same Minecraft account again restores it
CREATE TABLE former_users
(
    minecraft_uuid UUID PRIMARY KEY,
    uuid           UUID NOT NULL
);
