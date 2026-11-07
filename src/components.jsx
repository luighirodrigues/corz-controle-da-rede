import { useEffect, useId, useRef } from 'react';
import { AlertCircle, ArrowLeft, ArrowRight, LoaderCircle, Search, X, ShieldCheck, Globe } from 'lucide-react';
import { number } from './api';

export function Logo() {
  return <div className="brand"><img className="brand-logo" src="/corz-branco.avif" alt="Corz"/><span className="brand-caption">Controle da rede</span></div>;
}

export function Loading({ label = 'Carregando dados…' }) {
  return <div className="loading-state" role="status"><LoaderCircle className="spin" size={22}/><span>{label}</span></div>;
}

export function ErrorBox({ error, onRetry }) {
  if (!error) return null;
  return <div className="alert alert-error" role="alert"><AlertCircle size={19}/><div>{typeof error === 'string' ? error : error.message}</div>{onRetry ? <button className="text-button" onClick={onRetry}>Tentar novamente</button> : null}</div>;
}

export function Empty({ title = 'Nenhum domínio encontrado', children, icon: Icon = Globe }) {
  return <div className="empty-state"><span className="empty-icon"><Icon size={25}/></span><h3>{title}</h3>{children ? <p>{children}</p> : null}</div>;
}

export function Modal({ title, children, onClose, busy = false, wide = false }) {
  const dialogRef = useRef(null);
  const titleId = useId();
  useEffect(() => {
    const dialog = dialogRef.current;
    dialog.showModal();
    return () => { if (dialog.open) dialog.close(); };
  }, []);
  return <dialog ref={dialogRef} className={`modal ${wide ? 'modal-wide' : ''}`} aria-labelledby={titleId} onCancel={(event) => { event.preventDefault(); if (!busy) onClose(); }} onClick={(event) => { if (event.target === dialogRef.current && !busy) onClose(); }}>
    <div className="modal-heading"><h2 id={titleId}>{title}</h2><button className="icon-button" aria-label="Fechar janela" onClick={onClose} disabled={busy}><X size={20}/></button></div>
    {children}
  </dialog>;
}

/** Chart card shared by Dashboard and Por usuário. `resource` is a useResource result. */
export function Card({ title, subtitle, action, resource, empty, wide = false, children }) {
  return <section className={`insight-card ${wide ? 'insight-card-wide' : ''}`} aria-busy={resource.loading}>
    <div className="insight-heading"><div><h2>{title}</h2>{subtitle ? <p>{subtitle}</p> : null}</div>{action}</div>
    {resource.error ? <ErrorBox error={resource.error} onRetry={resource.retry}/> : !resource.data ? <Loading/> : empty ? <div className="insight-empty">{empty}</div> : children}
  </section>;
}

export function SearchField({ value, onChange, placeholder = 'Buscar domínio…', label = 'Buscar domínio' }) {
  const id = useId();
  return <div className="search-field"><label className="sr-only" htmlFor={id}>{label}</label><Search size={17}/><input id={id} value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} type="search" autoComplete="off"/></div>;
}

export const hoursValid = (filters) => /^\d{2}:\d{2}$/.test(filters.hourFrom ?? '') && /^\d{2}:\d{2}$/.test(filters.hourTo ?? '') && filters.hourFrom !== filters.hourTo;

export function Filters({ filters, onChange, clients = [], individual = false, showClient = true, showHours = false, children = null }) {
  const id = useId();
  return <div className="filter-bar">
    <div className="filter-control"><label htmlFor={`${id}-range`}>Período</label><select id={`${id}-range`} value={filters.range} onChange={(event) => onChange({ ...filters, range: event.target.value })}><option value="24h">Últimas 24 horas</option><option value="7d">Últimos 7 dias</option><option value="30d">Últimos 30 dias</option><option value="custom">Personalizado</option></select></div>
    {filters.range === 'custom' ? <><div className="filter-control"><label htmlFor={`${id}-from`}>De</label><input id={`${id}-from`} type="date" value={filters.from} onChange={(event) => onChange({ ...filters, from: event.target.value })}/></div><div className="filter-control"><label htmlFor={`${id}-to`}>Até</label><input id={`${id}-to`} type="date" value={filters.to} onChange={(event) => onChange({ ...filters, to: event.target.value })}/></div></> : null}
    {showClient ? <div className="filter-control filter-client"><label htmlFor={`${id}-client`}>{individual ? 'Usuário / dispositivo' : 'Dispositivo'}</label><select id={`${id}-client`} value={filters.client} onChange={(event) => onChange({ ...filters, client: event.target.value })}><option value="">{individual ? 'Selecione um dispositivo' : 'Todos os dispositivos'}</option>{clients.map((client) => <option key={client.id} value={client.id}>{client.name && client.name !== client.id ? `${client.name} (${client.id})` : client.id}</option>)}</select></div> : null}
    {showHours ? <>
      <div className="filter-control filter-hours"><label htmlFor={`${id}-hour-from`}>Das</label><input id={`${id}-hour-from`} type="time" value={filters.hourFrom ?? ''} onChange={(event) => onChange({ ...filters, hourFrom: event.target.value })}/></div>
      <div className="filter-control filter-hours"><label htmlFor={`${id}-hour-to`}>Até</label><input id={`${id}-hour-to`} type="time" value={filters.hourTo ?? ''} onChange={(event) => onChange({ ...filters, hourTo: event.target.value })}/></div>
      {filters.hourFrom || filters.hourTo ? <button type="button" className="text-button" onClick={() => onChange({ ...filters, hourFrom: '', hourTo: '' })}>Limpar horário</button> : null}
      {(filters.hourFrom || filters.hourTo) && !hoursValid(filters) ? <span className="hours-hint" role="status">Informe dois horários diferentes.</span> : null}
    </> : null}
    {children}
  </div>;
}

export function Pagination({ page, total, pageSize, onChange }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return <div className="pagination"><span>{total ? `${number((page - 1) * pageSize + 1)}–${number(Math.min(page * pageSize, total))} de ${number(total)} domínios` : '0 domínios'}</span><div><button className="icon-button" aria-label="Página anterior" disabled={page <= 1} onClick={() => onChange(page - 1)}><ArrowLeft size={17}/></button><span>Página {page} de {pages}</span><button className="icon-button" aria-label="Próxima página" disabled={page >= pages} onClick={() => onChange(page + 1)}><ArrowRight size={17}/></button></div></div>;
}

export function BlockDialog({ item, onClose, onConfirm, busy, error }) {
  const unblock = item.action === 'unblock';
  return <Modal title={unblock ? 'Desbloquear domínio' : 'Bloquear domínio'} onClose={onClose} busy={busy}>
    <div className={`confirmation-icon ${unblock ? 'confirmation-allow' : ''}`}><ShieldCheck size={26}/></div>
    <p className="confirmation-domain">{item.domain}</p>
    <p className="modal-description">{unblock ? 'Remover este bloqueio?' : 'Bloquear este domínio e todos os seus subdomínios?'}</p>
    <ErrorBox error={error}/>
    <div className="modal-actions"><button className="button button-secondary" disabled={busy} onClick={onClose}>Cancelar</button><button className={`button ${unblock ? 'button-success' : 'button-danger'}`} disabled={busy} onClick={() => onConfirm()}>{busy ? <><LoaderCircle className="spin" size={16}/>Aplicando…</> : unblock ? 'Desbloquear' : 'Bloquear'}</button></div>
  </Modal>;
}
