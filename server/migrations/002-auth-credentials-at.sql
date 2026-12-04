-- credentials_at guarda milissegundos, como os demais timestamps de auth.
-- O estado inicial o declarou integer, faixa insuficiente para Date.now().
ALTER TABLE users ALTER COLUMN credentials_at TYPE bigint;
