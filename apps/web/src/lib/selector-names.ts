import { api } from './api';

/** Names of the things a rule's source or destination can point at, by id. */
export type SelectorNames = {
  tags: Map<string, string>;
  vlans: Map<string, string>;
  hosts: Map<string, string>;
  assets: Map<string, string>;
};

export const EMPTY_SELECTOR_NAMES: SelectorNames = { tags: new Map(), vlans: new Map(), hosts: new Map(), assets: new Map() };

/** Loads the names once; a list the user may not read is simply left empty. */
export async function loadSelectorNames(): Promise<SelectorNames> {
  const [tagsRes, vlansRes, hostsRes, assetsRes] = await Promise.all([
    api.tags().catch(() => ({ tags: [] as any[] })),
    api.vlans().catch(() => ({ vlans: [] as any[] })),
    api.allHosts().catch(() => ({ hosts: [] as any[] })),
    api.iot.assets().catch(() => ({ assets: [] as any[] }))
  ]);
  return {
    tags: new Map((tagsRes.tags || []).map((t: any) => [t.id, t.name])),
    vlans: new Map((vlansRes.vlans || []).map((v: any) => [v.id, `${v.vlan_tag} ${v.name}`])),
    hosts: new Map((hostsRes.hosts || []).map((h: any) => [h.id, h.hostname])),
    assets: new Map(((assetsRes as any).assets || []).map((a: any) => [a.id, a.name]))
  };
}

/** "TAG = web" instead of "TAG = <id>"; an id whose name is unknown is shown as it is. */
export function selectorText(type: string | null | undefined, value: string | null | undefined, names: SelectorNames, sep = ' = '): string {
  if (!type) return '-';
  const v = value ?? '';
  const map = type === 'TAG' ? names.tags : type === 'VLAN' ? names.vlans : type === 'HOST' ? names.hosts : type === 'IOT_ASSET' ? names.assets : null;
  return `${type}${sep}${map?.get(v.toLowerCase()) ?? map?.get(v) ?? v}`;
}
