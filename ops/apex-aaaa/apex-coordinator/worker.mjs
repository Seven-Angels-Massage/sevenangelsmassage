// Candidate private Cloudflare Durable Object RPC adapter. No public mutation
// route or bindings to DNS providers. Do not deploy until transport identity,
// provider settlement, real adapters and quota have been qualified.
import { DurableObject } from "cloudflare:workers";
import { initialState, transition } from "./state.mjs";
export class ApexCoordinator extends DurableObject {
  apply(actor, command) {
    // SQLite synchronous transaction; no remote I/O or await within it.
    const storage = this.ctx.storage;
    return storage.transactionSync(() => {
      const current = storage.kv.get("apex-v1") ?? initialState();
      const {state,result} = transition(current, actor, command);
      if (state !== current) storage.kv.put("apex-v1",state);
      return result;
    });
  }
}
export default {
  fetch() { return new Response("Not found", {status:404}); }
};
