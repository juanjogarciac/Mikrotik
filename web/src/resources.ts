export interface Field { name: string; label: string; placeholder?: string; type?: 'text' | 'select' | 'bool'; options?: string[]; }
export interface ResourceDef { key: string; title: string; columns: string[]; fields?: Field[]; readOnly?: boolean; canRemove?: boolean; order?: boolean; toggle?: boolean; group?: string; refresh?: number; }

const chain = ['input', 'forward', 'output'];
const action = ['accept', 'drop', 'reject', 'log', 'passthrough', 'jump', 'return', 'tarpit'];
const fwFields: Field[] = [
  { name: 'chain', label: 'Chain', type: 'select', options: chain },
  { name: 'action', label: 'Acción', type: 'select', options: action },
  { name: 'protocol', label: 'Protocolo', placeholder: 'tcp, udp, icmp' },
  { name: 'src-address', label: 'Origen' }, { name: 'dst-address', label: 'Destino' },
  { name: 'src-address-list', label: 'Lista origen' }, { name: 'dst-address-list', label: 'Lista destino' },
  { name: 'src-port', label: 'Puerto origen' }, { name: 'dst-port', label: 'Puerto destino' },
  { name: 'in-interface', label: 'Interfaz entrada' }, { name: 'out-interface', label: 'Interfaz salida' },
  { name: 'connection-state', label: 'Estado conexión', placeholder: 'established,related' },
  { name: 'log', label: 'Log', type: 'bool' }, { name: 'log-prefix', label: 'Prefijo log' },
  { name: 'comment', label: 'Comentario' },
];

export const RESOURCES: ResourceDef[] = [
  { key: 'fw-filter', group: 'Firewall', title: 'Filter', columns: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'dst-port', 'in-interface', 'bytes', 'comment'], fields: fwFields, order: true, toggle: true },
  { key: 'fw-nat', group: 'Firewall', title: 'NAT', columns: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'dst-port', 'to-addresses', 'to-ports', 'out-interface', 'comment'],
    fields: [...fwFields.filter((f) => !['chain', 'action'].includes(f.name)),
      { name: 'chain', label: 'Chain', type: 'select', options: ['srcnat', 'dstnat'] },
      { name: 'action', label: 'Acción', type: 'select', options: ['masquerade', 'dst-nat', 'src-nat', 'redirect', 'accept', 'netmap'] },
      { name: 'to-addresses', label: 'To addresses' }, { name: 'to-ports', label: 'To ports' }], order: true, toggle: true },
  { key: 'fw-mangle', group: 'Firewall', title: 'Mangle', columns: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'new-routing-mark', 'new-connection-mark', 'comment'], fields: fwFields, order: true, toggle: true },
  { key: 'fw-raw', group: 'Firewall', title: 'Raw', columns: ['chain', 'action', 'protocol', 'src-address', 'dst-address', 'comment'], fields: [...fwFields.filter((f) => f.name !== 'chain'), { name: 'chain', label: 'Chain', type: 'select', options: ['prerouting', 'output'] }], order: true, toggle: true },
  { key: 'address-list', group: 'Firewall', title: 'Address lists', columns: ['list', 'address', 'timeout', 'creation-time', 'comment'], toggle: true,
    fields: [{ name: 'list', label: 'Lista' }, { name: 'address', label: 'Dirección / rango / dominio' }, { name: 'timeout', label: 'Timeout', placeholder: '1d, 12h, 00:30:00' }, { name: 'comment', label: 'Comentario' }] },
  { key: 'connections', group: 'Firewall', title: 'Conexiones', columns: ['protocol', 'src-address', 'dst-address', 'reply-src-address', 'tcp-state', 'timeout', 'orig-bytes', 'repl-bytes'], readOnly: true, canRemove: true, refresh: 5000 },

  { key: 'dhcp-lease', group: 'DHCP', title: 'Leases', columns: ['address', 'mac-address', 'host-name', 'server', 'status', 'dynamic', 'expires-after', 'comment'], toggle: true, refresh: 10000,
    fields: [{ name: 'address', label: 'IP' }, { name: 'mac-address', label: 'MAC' }, { name: 'server', label: 'Servidor' }, { name: 'comment', label: 'Comentario' }] },
  { key: 'dhcp-server', group: 'DHCP', title: 'Servidores', columns: ['name', 'interface', 'address-pool', 'lease-time', 'disabled'], toggle: true,
    fields: [{ name: 'name', label: 'Nombre' }, { name: 'interface', label: 'Interfaz' }, { name: 'address-pool', label: 'Pool' }, { name: 'lease-time', label: 'Lease time', placeholder: '10m' }] },
  { key: 'dhcp-network', group: 'DHCP', title: 'Redes', columns: ['address', 'gateway', 'dns-server', 'domain'],
    fields: [{ name: 'address', label: 'Red', placeholder: '192.168.0.0/24' }, { name: 'gateway', label: 'Gateway' }, { name: 'dns-server', label: 'DNS' }, { name: 'domain', label: 'Dominio' }] },
  { key: 'dhcp-pool', group: 'DHCP', title: 'Pools', columns: ['name', 'ranges', 'next-pool'],
    fields: [{ name: 'name', label: 'Nombre' }, { name: 'ranges', label: 'Rangos', placeholder: '192.168.0.100-192.168.0.200' }] },

  { key: 'interfaces', group: 'Red', title: 'Interfaces', columns: ['name', 'type', 'running', 'disabled', 'mac-address', 'mtu', 'rx-byte', 'tx-byte', 'comment'], readOnly: true, toggle: true, refresh: 5000 },
  { key: 'ip-address', group: 'Red', title: 'Direcciones IP', columns: ['address', 'network', 'interface', 'disabled', 'comment'], toggle: true,
    fields: [{ name: 'address', label: 'Dirección', placeholder: '192.168.1.1/24' }, { name: 'interface', label: 'Interfaz' }, { name: 'comment', label: 'Comentario' }] },
  { key: 'routes', group: 'Red', title: 'Rutas', columns: ['dst-address', 'gateway', 'distance', 'routing-table', 'active', 'dynamic', 'comment'], toggle: true,
    fields: [{ name: 'dst-address', label: 'Destino' }, { name: 'gateway', label: 'Gateway' }, { name: 'distance', label: 'Distancia' }, { name: 'comment', label: 'Comentario' }] },
  { key: 'vlan', group: 'Red', title: 'VLAN', columns: ['name', 'vlan-id', 'interface', 'disabled', 'comment'], toggle: true,
    fields: [{ name: 'name', label: 'Nombre' }, { name: 'vlan-id', label: 'VLAN ID' }, { name: 'interface', label: 'Interfaz' }, { name: 'comment', label: 'Comentario' }] },
  { key: 'bridge', group: 'Red', title: 'Bridges', columns: ['name', 'vlan-filtering', 'protocol-mode', 'disabled'], toggle: true,
    fields: [{ name: 'name', label: 'Nombre' }, { name: 'vlan-filtering', label: 'VLAN filtering', type: 'bool' }] },
  { key: 'bridge-port', group: 'Red', title: 'Bridge ports', columns: ['interface', 'bridge', 'pvid', 'frame-types', 'disabled'], toggle: true,
    fields: [{ name: 'interface', label: 'Interfaz' }, { name: 'bridge', label: 'Bridge' }, { name: 'pvid', label: 'PVID' }] },
  { key: 'bridge-vlan', group: 'Red', title: 'Bridge VLANs', columns: ['bridge', 'vlan-ids', 'tagged', 'untagged'], toggle: true,
    fields: [{ name: 'bridge', label: 'Bridge' }, { name: 'vlan-ids', label: 'VLAN IDs' }, { name: 'tagged', label: 'Tagged' }, { name: 'untagged', label: 'Untagged' }] },
  { key: 'dns-static', group: 'Red', title: 'DNS estático', columns: ['name', 'address', 'type', 'ttl', 'comment'], toggle: true,
    fields: [{ name: 'name', label: 'Nombre' }, { name: 'address', label: 'Dirección' }, { name: 'ttl', label: 'TTL' }, { name: 'comment', label: 'Comentario' }] },

  { key: 'wifi', group: 'WiFi', title: 'Interfaces WiFi', columns: ['name', 'configuration.ssid', 'configuration.mode', 'channel', 'running', 'disabled'], toggle: true,
    fields: [{ name: 'name', label: 'Nombre' }, { name: 'configuration.ssid', label: 'SSID' }, { name: 'disabled', label: 'Deshabilitada', type: 'bool' }] },
  { key: 'wifi-clients', group: 'WiFi', title: 'Clientes WiFi', columns: ['interface', 'mac-address', 'ssid', 'signal', 'tx-rate', 'rx-rate', 'uptime'], readOnly: true, refresh: 5000 },

  { key: 'ppp-secret', group: 'PPP', title: 'Secrets', columns: ['name', 'service', 'profile', 'local-address', 'remote-address', 'disabled', 'comment'], toggle: true,
    fields: [{ name: 'name', label: 'Usuario' }, { name: 'password', label: 'Contraseña' }, { name: 'service', label: 'Servicio', type: 'select', options: ['any', 'pppoe', 'l2tp', 'pptp', 'sstp', 'ovpn'] }, { name: 'profile', label: 'Perfil' }, { name: 'remote-address', label: 'IP remota' }, { name: 'comment', label: 'Comentario' }] },
  { key: 'ppp-active', group: 'PPP', title: 'Activas', columns: ['name', 'service', 'caller-id', 'address', 'uptime'], readOnly: true, canRemove: true, refresh: 5000 },
  { key: 'ppp-profile', group: 'PPP', title: 'Perfiles', columns: ['name', 'local-address', 'remote-address', 'rate-limit', 'dns-server'],
    fields: [{ name: 'name', label: 'Nombre' }, { name: 'local-address', label: 'IP local' }, { name: 'remote-address', label: 'Pool remoto' }, { name: 'rate-limit', label: 'Rate limit', placeholder: '10M/10M' }, { name: 'dns-server', label: 'DNS' }] },

  { key: 'log', group: 'Sistema', title: 'Logs', columns: ['time', 'topics', 'message'], readOnly: true, refresh: 5000 },
];
