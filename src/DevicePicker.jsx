import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { ChevronDown, Monitor, Pencil, Search, X } from 'lucide-react';
import { presence } from './api';

const plain = (text) => String(text ?? '').normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

export function initials(client) {
  const words = String(client.name ?? '').split(/[\s._-]+/).filter(Boolean);
  const letters = words.length > 1 ? words[0][0] + words[1][0] : (words[0] ?? '').slice(0, 2);
  return letters.toUpperCase();
}

/** Most recent first; devices that never queried come last. */
export function sortByRecent(clients) {
  return [...clients].sort((a, b) => (b.lastSeen ? Date.parse(b.lastSeen) : -Infinity) - (a.lastSeen ? Date.parse(a.lastSeen) : -Infinity) || String(a.name).localeCompare(String(b.name)));
}

export function Avatar({ client }) {
  return <span className="user-avatar" aria-hidden="true">{client.name && client.name !== client.id ? initials(client) : <Monitor size={15}/>}</span>;
}

export function Presence({ client, reference }) {
  const state = presence(client.lastSeen, reference);
  return <span className={`presence ${state.active ? 'presence-active' : ''}`}>{state.active ? <i aria-hidden="true"/> : null}{state.label}</span>;
}

/**
 * Searchable user picker (WAI-ARIA combobox with listbox popup).
 * The button opens the list; the search field inside is the combobox. `reference` = last collection time (ms).
 */
export default function DevicePicker({ clients, value, onChange, reference, loading = false, onRename }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const root = useRef(null), button = useRef(null), input = useRef(null), list = useRef(null);
  const selected = clients.find((client) => client.id === value);
  const options = useMemo(() => {
    const needle = plain(query.trim());
    return sortByRecent(clients).filter((client) => !needle || plain(client.name).includes(needle) || plain(client.originalName).includes(needle) || plain(client.id).includes(needle));
  }, [clients, query]);

  function close(restoreFocus = true) { setOpen(false); setQuery(''); if (restoreFocus) button.current?.focus(); }
  function openList() { setActive(Math.max(0, options.findIndex((client) => client.id === value))); setOpen(true); }
  function choose(client) { onChange(client.id); close(); }

  useEffect(() => { if (open) input.current?.focus(); }, [open]);
  useEffect(() => { setActive(0); }, [query]);
  useEffect(() => { list.current?.children[active]?.scrollIntoView?.({ block: 'nearest' }); }, [active, open]);
  useEffect(() => {
    if (!open) return undefined;
    const outside = (event) => { if (!root.current?.contains(event.target)) close(false); };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [open]);

  function onInputKey(event) {
    const last = options.length - 1;
    if (event.key === 'ArrowDown') { event.preventDefault(); setActive((index) => Math.min(last, index + 1)); }
    else if (event.key === 'ArrowUp') { event.preventDefault(); setActive((index) => Math.max(0, index - 1)); }
    else if (event.key === 'Home') { event.preventDefault(); setActive(0); }
    else if (event.key === 'End') { event.preventDefault(); setActive(Math.max(0, last)); }
    else if (event.key === 'Enter') { event.preventDefault(); if (options[active]) choose(options[active]); }
    else if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); close(); }
    else if (event.key === 'Tab') close(false);
  }
  function onButtonKey(event) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); openList(); }
  }

  const optionId = (client) => `${id}-option-${client.id.replace(/[^A-Za-z0-9_-]/g, '_')}`;
  return <div className="device-picker" ref={root}>
    <div className="device-picker-row">
      <button type="button" ref={button} className="device-trigger" aria-haspopup="listbox" aria-expanded={open} aria-controls={open ? `${id}-popup` : undefined}
        aria-label={selected ? `Usuário: ${selected.name}${selected.name !== selected.id ? `, ${selected.id}` : ''}. Trocar` : 'Usuário: escolha um usuário'}
        onClick={() => (open ? close() : openList())} onKeyDown={onButtonKey}>
        {selected ? <>
          <Avatar client={selected}/>
          <span className="device-main"><strong>{selected.name}</strong>{selected.name !== selected.id ? <span className="device-ip">{selected.id}</span> : null}</span>
          <Presence client={selected} reference={reference}/>
        </> : <span className="device-main"><strong className="device-placeholder">{loading && !clients.length ? 'Carregando usuários…' : 'Escolha um usuário'}</strong></span>}
        <ChevronDown size={16} className="device-chevron" aria-hidden="true"/>
      </button>
      {selected && onRename ? <button type="button" className="icon-button" aria-label={`Dar nome a ${selected.name}`} title="Dar nome" onClick={onRename}><Pencil size={16}/></button> : null}
      {selected ? <button type="button" className="icon-button" aria-label="Limpar usuário" title="Limpar usuário" onClick={() => { onChange(''); button.current?.focus(); }}><X size={16}/></button> : null}
    </div>
    {open ? <div className="device-popup" id={`${id}-popup`}>
      <div className="device-search"><Search size={16} aria-hidden="true"/>
        <input ref={input} type="text" role="combobox" aria-label="Usuário" aria-expanded="true" aria-controls={`${id}-list`} aria-autocomplete="list"
          aria-activedescendant={options[active] ? optionId(options[active]) : undefined} placeholder="Buscar por nome ou IP" autoComplete="off" autoCapitalize="none" spellCheck="false"
          value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={onInputKey}/>
      </div>
      <ul className="device-list" id={`${id}-list`} role="listbox" aria-label="Usuários" ref={list}>
        {options.map((client, index) => <li key={client.id} id={optionId(client)} role="option" aria-selected={client.id === value} className={`device-option ${index === active ? 'is-active' : ''}`}
          onMouseDown={(event) => event.preventDefault()} onMouseMove={() => setActive(index)} onClick={() => choose(client)}>
          <Avatar client={client}/>
          <span className="device-main"><strong>{client.name}</strong>{client.name !== client.id ? <span className="device-ip">{client.id}</span> : null}</span>
          <Presence client={client} reference={reference}/>
        </li>)}
      </ul>
      {!options.length ? <p className="device-empty" role="status">Nenhum usuário encontrado.</p> : null}
    </div> : null}
  </div>;
}
