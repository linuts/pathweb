-- A diamond can record the first address that answered at its offset without
-- being rewritten into that address. Other traces may still be timing out.

ALTER TABLE nodes ADD COLUMN answered_as TEXT;
