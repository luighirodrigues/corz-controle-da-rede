-- Detalhe estruturado da auditoria de segurança. Usado hoje pelas tentativas de acesso
-- negadas (rota, método, status, motivo, IDs pedidos e contagem de repetições). Coluna
-- anulável: as linhas existentes continuam válidas e os demais eventos não mudam.

ALTER TABLE security_audit
  ADD COLUMN IF NOT EXISTS detail jsonb;
