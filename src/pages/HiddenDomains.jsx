import { useState } from 'react';
import { LoaderCircle, Plus, X } from 'lucide-react';
import { api } from '../api';
import { useResource } from '../hooks';
import { ErrorBox, Loading, Modal } from '../components';

function Editor({ items, admin, onClose, onSaved }) {
  const [draft, setDraft] = useState(items);
  const [value, setValue] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const changed = JSON.stringify(draft) !== JSON.stringify(items);
  function add(event) {
    event.preventDefault();
    const domain = value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
    if (!domain) return;
    if (draft.includes(domain)) { setError('Este domínio já está na lista.'); return; }
    setError(null); setDraft([...draft, domain]); setValue('');
  }
  async function save() {
    setBusy(true); setError(null);
    try { const result = await api('/hidden-domains', { method: 'PUT', body: { items: draft } }); onSaved(result.items); }
    catch (failure) { setError(failure); } finally { setBusy(false); }
  }
  return <>
    <p className="modal-description">Consultas a estes domínios (e subdomínios) ficam fora das pizzas, porque são tráfego de sistema. Vale para todos os usuários.</p>
    <ul className="hidden-list" aria-label="Domínios ocultos">
      {draft.length ? draft.map((domain) => <li key={domain}>{domain}{admin ? <button type="button" className="icon-button" aria-label={`Remover ${domain}`} onClick={() => setDraft(draft.filter((item) => item !== domain))} disabled={busy}><X size={14}/></button> : null}</li>) : <li>Nenhum domínio oculto.</li>}
    </ul>
    {admin ? <form className="hidden-add" onSubmit={add}><label className="sr-only" htmlFor="hidden-domain-input">Domínio a ocultar</label><input id="hidden-domain-input" value={value} onChange={(event) => setValue(event.target.value)} placeholder="exemplo.com" maxLength={253} autoComplete="off" autoCapitalize="none" spellCheck="false" disabled={busy}/><button className="button button-secondary" disabled={busy || !value.trim()}><Plus size={16}/>Adicionar</button></form> : null}
    <ErrorBox error={error}/>
    <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>{admin ? 'Cancelar' : 'Fechar'}</button>{admin ? <button type="button" className="button button-primary" onClick={save} disabled={busy || !changed}>{busy ? <><LoaderCircle className="spin" size={16}/>Salvando…</> : 'Salvar'}</button> : null}</div>
  </>;
}

export default function HiddenDomains({ admin, onClose, onSaved }) {
  const resource = useResource('/hidden-domains');
  return <Modal title="Domínios ocultos" onClose={onClose}>
    <ErrorBox error={resource.error} onRetry={resource.retry}/>
    {!resource.data && resource.loading ? <Loading/> : resource.data ? <Editor items={resource.data.items} admin={admin} onClose={onClose} onSaved={onSaved}/> : null}
  </Modal>;
}
