import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {reviewHosts} from './recovery_adapter.mjs';
const hosts=reviewHosts(WorkerEntrypoint,DurableObject,'enrollment','provider');
export const ProviderStore=hosts.Store;
export default hosts.Service;
