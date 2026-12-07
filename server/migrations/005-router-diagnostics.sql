-- Persistência opcional do modelo e identidade observados no último diagnóstico.
ALTER TABLE routers
  ADD COLUMN IF NOT EXISTS observed_model text,
  ADD COLUMN IF NOT EXISTS observed_identity text;
