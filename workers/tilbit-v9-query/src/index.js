// Tilbit v9 Edge Gateway Entrypoint — thin modular wrapper.
// IMMUTABLE DO RULE: RevocationWitness export name MUST remain identical.
import { handleFetch } from "./router.js";
export { RevocationWitness } from "./revocation_witness.js";

export default {
  fetch: handleFetch,
};
