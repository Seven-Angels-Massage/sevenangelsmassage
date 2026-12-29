// Inactive draft entrypoint. Private service bindings only.
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {managedProviderHosts} from './provider_store.mjs';
const hosts=managedProviderHosts(WorkerEntrypoint,DurableObject);
export const ProviderStore=hosts.ProviderStore;
export default hosts.Service;
