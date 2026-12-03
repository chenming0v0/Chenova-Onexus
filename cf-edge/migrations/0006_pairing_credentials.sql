-- SPDX-License-Identifier: AGPL-3.0-only
ALTER TABLE devices ADD COLUMN device_code TEXT;
ALTER TABLE devices ADD COLUMN pairing_salt TEXT;
ALTER TABLE devices ADD COLUMN pairing_hash TEXT;
UPDATE devices SET device_code=upper(hex(randomblob(5))) WHERE device_code IS NULL;
CREATE UNIQUE INDEX devices_device_code ON devices(device_code);
DROP TRIGGER session_created;
CREATE TRIGGER session_created AFTER INSERT ON sessions BEGIN
 INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at,requested_grant)
 VALUES(NEW.target_id,NEW.session_id,NEW.revision,CASE NEW.state WHEN 'accepted' THEN 'session_accepted' ELSE 'session_requested' END,NEW.updated_at,NEW.updated_at+300,NEW.requested_grant);
 INSERT INTO events(recipient,session_id,session_revision,event_type,created_at,expires_at,requested_grant)
 SELECT NEW.initiator_id,NEW.session_id,NEW.revision,'session_accepted',NEW.updated_at,NEW.updated_at+300,NEW.requested_grant WHERE NEW.state='accepted';
END;
