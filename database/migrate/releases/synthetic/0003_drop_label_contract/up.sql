-- Contract: reader 1 is retired, so label can go. Its values are archived first.
ALTER TABLE user_data.device_labels DROP COLUMN label;
