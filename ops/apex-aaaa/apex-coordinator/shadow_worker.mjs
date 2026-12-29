// Isolated deployment entrypoint, never the production controller.
import { ApexCoordinator as CoreCoordinator } from "./worker.mjs";
export class ApexCoordinator extends CoreCoordinator {
  #instance = crypto.randomUUID();
  fixtureInstance(){return this.#instance;}
  restartFixture(){this.ctx.abort("isolated synthetic restart test");}
}
export { default } from "./shadow_gateway.mjs";
