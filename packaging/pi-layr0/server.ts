// The server facet: keeps which Layr0 tools are switched off. It never runs `layr0`.

import { defineFacet } from "@earendil-works/pi-roam/v1";
import { switchesValue } from "@earendil-works/pi-roam/v1/harness";
import { serveToolSwitches } from "@earendil-works/pi-roam/v1/server/harness";
import { LAYR0_SWITCHES, Layr0ToolsKind } from "./contract.ts";
import { layr0Plugin } from "./plugin.ts";

const Switches = layr0Plugin.thingValue(Layr0ToolsKind, "switches", switchesValue(LAYR0_SWITCHES));

export default defineFacet((host) => {
	serveToolSwitches(host, Layr0ToolsKind, LAYR0_SWITCHES, Switches);
});
