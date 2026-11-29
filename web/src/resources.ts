export interface Field { name: string; label: string; placeholder?: string; type?: 'text' | 'select' | 'bool'; options?: string[]; }

/** Agrupación con secciones y grupos expandibles/contraíbles. */
export interface Grouping {
  section?: (r: any) => string; sectionOrder?: string[];
  group: (r: any) => string; groupOrder?: string[];
  collapsed?: boolean;
}

export interface ResourceDef {
  key: string; title: string; columns: string[]; labels?: Record<string, string>;
  fields?: Field[]; readOnly?: boolean; canRemove?: boolean; toggle?: boolean; group?: string; refresh?: number;
  grouping?: Grouping;
  /** ip: campo con la IP (añade _srcinfo: geolocalización o equipo local). mac: campo con la MAC (añade _host y _vendor). */
  enrich?: { ip?: string; mac?: string };
  /** Vista de firewall: solo lectura, contadores en vivo y captura de paquetes por regla. */
  firewall?: boolean;
}

const fwCols = ['chain', 'action', 'protocol', 'src-address', 'src-address-list', 'dst-address', 'dst-address-list', 'dst-port', 'in-interface', 'out-interface', 'connection-state', 'comment'];

export const RESOURCES: ResourceDef[] = [
  { key: 'fw-filter', group: 'Firewall', title: 'FW rules', firewall: true, readOnly: true, columns: fwCols },
  { key: 'fw-nat', group: 'Firewall', title: 'NAT', firewall: true, readOnly: true, columns: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'dst-port', 'in-interface', 'out-interface', 'to-addresses', 'to-ports', 'comment'] },
  { key: 'fw-mangle', group: 'Firewall', title: 'Mangle', firewall: true, readOnly: true, columns: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'dst-port', 'in-interface', 'out-interface', 'new-connection-mark', 'new-packet-mark', 'new-routing-mark', 'comment'] },
  { key: 'fw-raw', group: 'Firewall', title: 'Raw', firewall: true, readOnly: true, columns: ['chain', 'action', 'protocol', 'src-address', 'src-address-list', 'dst-address', 'dst-address-list', 'dst-port', 'in-interface', 'comment'] },
  {
    key: 'address-list', group: 'Firewall', title: 'Address lists', columns: ['address', 'timeout', 'creation-time', 'comment'], toggle: true,
    grouping: { section: (r) => (/abuse/i.test(r.list ?? '') ? 'Abuse' : 'Otras listas'), sectionOrder: ['Abuse', 'Otras listas'], group: (r) => r.list ?? '(sin lista)', collapsed: true },
    fields: [{ name: 'list', label: 'Lista' }, { name: 'address', label: 'Dirección / rango / dominio' }, { name: 'timeout', label: 'Timeout', placeholder: '1d, 12h, 00:30:00' }, { name: 'comment', label: 'Comentario' }],
  },
  {
    key: 'connections', group: 'Firewall', title: 'Conexiones', readOnly: true, canRemove: true, refresh: 5000,
    columns: ['_dir', 'protocol', 'src-address', '_srcinfo', 'dst-address', 'reply-src-address', 'tcp-state', 'timeout'],
    labels: { _srcinfo: 'Info del origen', _dir: 'Sentido' }, enrich: { ip: 'src-address' },
  },

  {
    key: 'dhcp-lease', group: 'DHCP', title: 'Leases', refresh: 10000, toggle: true,
    columns: ['address', 'mac-address', '_vendor', 'host-name', 'status', 'expires-after', 'server', 'comment', '_ports'],
    labels: { _vendor: 'Fabricante', _ports: 'Puertos abiertos (servicio)' }, enrich: { mac: 'mac-address' },
    grouping: { group: (r) => (r.dynamic === 'true' ? 'Dinámicas' : 'Fijas'), groupOrder: ['Fijas', 'Dinámicas'] },
    fields: [{ name: 'address', label: 'IP' }, { name: 'mac-address', label: 'MAC' }, { name: 'server', label: 'Servidor' }, { name: 'comment', label: 'Comentario' }],
  },

  {
    key: 'wifi-clients', group: 'WiFi', title: 'Clientes WiFi', readOnly: true, refresh: 5000,
    columns: ['mac-address', '_host', '_vendor', 'interface', 'ssid', 'auth-type', 'band', 'signal'],
    labels: { _host: 'Equipo', _vendor: 'Fabricante' }, enrich: { mac: 'mac-address' },
    grouping: { group: (r) => r._iface || r.interface || '(sin interfaz)' },
  },

  { key: 'log', group: 'Sistema', title: 'Logs', columns: ['time', 'topics', 'message'], readOnly: true, refresh: 5000 },
];
