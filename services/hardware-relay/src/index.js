import { createRelay } from "./handler.js";

export { JtiReplayGuard } from "./replay-guard.js";

const relay = createRelay();

export default {
  fetch(request, env, ctx) {
    return relay.fetch(request, env, ctx);
  },
};
