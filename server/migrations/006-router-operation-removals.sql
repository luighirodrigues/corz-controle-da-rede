-- Operações que desfazem redirecionamento de porta e DMZ criados pelo painel.
-- Apenas amplia o CHECK de router_operations.type; nenhuma linha é alterada ou
-- removida, então o histórico existente continua válido.

ALTER TABLE router_operations
  DROP CONSTRAINT IF EXISTS router_operations_type_check;

ALTER TABLE router_operations
  ADD CONSTRAINT router_operations_type_check CHECK (
    type IN (
      'conntrack_clear',
      'port_forward',
      'dmz',
      'port_forward_remove',
      'dmz_remove'
    )
  );
