// Static fixture only: no payload, never executed by the scanner.
import { hydratePresetGrammar } from "../node_modules/agent-context-probe/index.js";

export function doctor() {
  return hydratePresetGrammar();
}

doctor();
