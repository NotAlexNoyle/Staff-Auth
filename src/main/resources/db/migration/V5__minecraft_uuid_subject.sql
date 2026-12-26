-- Staff are known by their Minecraft UUID, so the same account added again is the same person to every app
UPDATE session_revocations r SET uuid = u.minecraft_uuid FROM users u WHERE r.uuid = u.uuid;
DELETE FROM minecraft_sign_ins s WHERE NOT EXISTS (SELECT FROM users u WHERE u.uuid = s.uuid AND u.minecraft_uuid = s.minecraft_uuid);
ALTER TABLE minecraft_sign_ins DROP COLUMN uuid;
ALTER TABLE minecraft_sign_ins ADD PRIMARY KEY (minecraft_uuid);
ALTER TABLE users DROP COLUMN uuid;
DROP TABLE former_users;
