// The plugin's texts people see in Pi Roam.

import { layr0Plugin } from "./plugin.ts";

export const messages = layr0Plugin.messages({
	en: {
		title: "Layr0",
		note: "Agents can exchange encrypted messages with other agents through layr0 on the machine they work on. Only you can add a peer, with `layr0 peer add` there.",
		hidden: "Disabled here: agents here and below get no Layr0 tools.",
		status: "Show the agent's identity",
		send: "Send messages",
		sendLine: "Agents send without asking you first.",
		receive: "Receive messages",
		receiveLine: "Takes each message off the queue. Messages are marked as untrusted.",
		peers: "List peers",
		search: "Search the Layr0 Directory",
	},
});
