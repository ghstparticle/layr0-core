// The Layr0 tools in Pi Roam: a thing that switches each of the agents' tools on or off. Data only.

import { toolSwitches } from "@earendil-works/pi-roam/v1/harness";
import { layr0Plugin } from "./plugin.ts";

/** One switch per tool, each the last part of its tool's name. */
export const LAYR0_SWITCHES = ["status", "send", "receive", "peers", "search"] as const;

export const Layr0ToolsKind = layr0Plugin.thing("tools", toolSwitches(LAYR0_SWITCHES, "Layr0"));
