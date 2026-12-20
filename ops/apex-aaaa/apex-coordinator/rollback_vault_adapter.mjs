import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {reviewHosts} from './recovery_adapter.mjs';
const hosts=reviewHosts(WorkerEntrypoint,DurableObject,'rollback','vault');
export const StandbyRegistration=hosts.Store;
export default hosts.Service;
