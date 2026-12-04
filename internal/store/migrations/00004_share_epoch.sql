-- +goose Up
-- A share's key generation: it goes up when the owner gives the share a new key (after removing someone), and
-- clients name it when writing, so a device still holding the old key can't add items nobody else can read.
ALTER TABLE shares ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE shares DROP COLUMN epoch;
