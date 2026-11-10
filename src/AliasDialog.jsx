import { useEffect, useRef, useState } from 'react';
import { LoaderCircle } from 'lucide-react';
import { api } from './api';
import { ErrorBox, Modal } from './components';

/** Dialog to name a device (IP). `client` is an item of /clients; an empty name removes the alias. */
export default function AliasDialog({ client, onClose, onSaved }) {
  const [name, setName] = useState(client.alias ?? '');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const input = useRef(null);
  // Modal opens the <dialog> in its own effect, which runs before this one; autoFocus would fire too early.
  useEffect(() => { input.current?.focus(); input.current?.select(); }, []);
  async function save(value) {
    setBusy(true); setError(null);
    try { onSaved(await api('/client-alias', { method: 'PUT', body: { client: client.id, name: value } })); }
    catch (failure) { setError(failure); setBusy(false); }
  }
  return <Modal title="Dar nome ao dispositivo" onClose={onClose} busy={busy}>
    <form className="form-stack" onSubmit={(event) => { event.preventDefault(); save(name.trim()); }}>
      <p className="modal-description"><strong>{client.id}</strong>{client.originalName ? <><br/>Nome no resolvedor: {client.originalName}</> : null}</p>
      <label>
        Nome
        <input value={name} onChange={(event) => setName(event.target.value)} maxLength={64} autoComplete="off" ref={input} disabled={busy} aria-describedby="alias-help"/>
      </label>
      <div id="alias-help">
        <span className="field-hint">Fica só no painel e vale para todos os usuários.</span>
        <span className="field-hint">O nome fica ligado ao IP. Se o roteador trocar o IP do aparelho, use reserva de IP no DHCP.</span>
      </div>
      <ErrorBox error={error}/>
      <div className="modal-actions">
        {client.alias ? <button type="button" className="button button-secondary alias-remove" onClick={() => save('')} disabled={busy}>Remover nome</button> : null}
        <button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>Cancelar</button>
        <button className="button button-primary" disabled={busy}>{busy ? <><LoaderCircle className="spin" size={16}/>Salvando…</> : 'Salvar'}</button>
      </div>
    </form>
  </Modal>;
}
