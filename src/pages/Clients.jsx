import { Monitor } from 'lucide-react';
import { Empty, Filters, Loading } from '../components';
import Overview from './Overview';

export default function Clients(props) {
  const { filters, onFilters, clients, clientsLoading } = props;
  const selected = clients.find(client => client.id === filters.client);
  return <>
    <p className="client-intro">Consulte a atividade de cada pessoa pelo nome ou IP do dispositivo na rede.</p>
    <Filters filters={filters} onChange={onFilters} clients={clients} individual/>
    <p className="client-data-note">Os registros mostram domínios consultados pelo dispositivo, incluindo aplicativos em segundo plano. Não mostram páginas específicas nem seu conteúdo.</p>
    {filters.client ? <>
      <div className="client-selection"><Monitor size={18}/><strong>{selected?.name || filters.client}</strong>{selected?.name !== filters.client ? <span>{filters.client}</span> : null}</div>
      <Overview {...props} showFilters={false}/>
    </> : <section className="panel">{clientsLoading && !clients.length ? <Loading label="Carregando dispositivos…"/> : <Empty icon={Monitor} title={clients.length ? 'Selecione um dispositivo' : 'Nenhum dispositivo encontrado'}>{clients.length ? 'Escolha um nome ou IP no filtro para ver os domínios consultados e os bloqueios no período.' : 'Os dispositivos aparecerão aqui quando forem identificados pelo AdGuard.'}</Empty>}</section>}
  </>;
}
