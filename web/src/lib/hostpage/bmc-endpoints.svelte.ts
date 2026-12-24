// The BMC endpoints of a host page and their cached Redfish status.
import type { Api } from '../api';
import { isPanelKind } from '../remote/remote';
import { getEndpointStatus, type EndpointStatus } from '../redfish/api';
import { getHost, type Endpoint } from '../workspace/api';

export interface Bmc {
  endpoint: Endpoint;
  /** Null when the cache has nothing of it. */
  status: EndpointStatus | null;
  error: string;
}

/** The host's panels, and for a BMC what the cache holds. It never polls one. */
export async function readBmcs(api: Api, workspace: string, hostId: string): Promise<{ list: Bmc[]; error: string }> {
  const host = await getHost(api, workspace, hostId);
  if (!host.ok) return { list: [], error: 'The host could not be read.' };
  const list = await Promise.all(
    host.data.endpoints
      .filter((e) => isPanelKind(e.kind))
      .map(async (endpoint): Promise<Bmc> => {
        if (endpoint.kind !== 'bmc') return { endpoint, status: null, error: '' };
        const res = await getEndpointStatus(api, workspace, hostId, endpoint.id);
        if (res.ok) return { endpoint, status: res.data, error: '' };
        return { endpoint, status: null, error: res.status === 404 ? '' : 'The hardware state could not be read.' };
      }),
  );
  return { list, error: '' };
}
