// The Pi extension: five tools for the model and two commands for the person. Admitting a peer is a command only,
// because a model that reads peers' messages must not be able to let a new peer in.

import { execFile } from "node:child_process";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
	ARGUMENT_TEXT,
	addPeer,
	Layr0Missing,
	MAX_OUTPUT_BYTES,
	MAX_WAIT_SECONDS,
	peers,
	printable,
	type ReceiveArgs,
	type Runner,
	receive,
	type SearchArgs,
	type SendArgs,
	search,
	send,
	status,
	TOOL_TEXT,
} from "./layr0.ts";

/** Runs `layr0` from PATH with an argument array and no shell. */
export function runLayr0(signal?: AbortSignal, maxBuffer = MAX_OUTPUT_BYTES): Runner {
	const run: Runner["run"] = (args, timeout) =>
		new Promise((resolve, reject) => {
			// Node's own error holds the whole command line and the raw stderr, so only its code is passed on.
			const failed = (error: { code?: unknown; name: string }) =>
				reject(new Error(`layr0 did not start: ${printable(String(error.code ?? error.name))}`));
			const options = { timeout, maxBuffer, shell: false, ...(signal && { signal }) };
			try {
				const child = execFile("layr0", [...args], options, (error, stdout, stderr) => {
					if (error === null) return resolve({ stdout, stderr, code: 0 });
					if (error.code === "ENOENT") return reject(new Layr0Missing());
					if (typeof error.code === "number") return resolve({ stdout, stderr, code: error.code });
					const stopped =
						error.killed ||
						error.signal || // ended by a signal from outside; undefined when it never started
						error.name === "AbortError" ||
						error.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER";
					if (stopped) return resolve({ stdout, stderr, code: null });
					failed(error);
				});
				child.stdin?.end();
			} catch (error) {
				failed(error as Error);
			}
		});
	return { run, agentSocket: async () => process.env.LAYR0_AGENT_SOCKET ?? "" };
}

const text = (name: keyof typeof ARGUMENT_TEXT) => ({ type: "string", description: ARGUMENT_TEXT[name] });
const whole = (name: keyof typeof ARGUMENT_TEXT, maximum: number) => ({
	type: "integer",
	minimum: 1,
	maximum,
	description: ARGUMENT_TEXT[name],
});

export default function layr0(pi: ExtensionAPI): void {
	const tool = <Args>(
		name: string,
		label: string,
		description: string,
		properties: Record<string, object>,
		required: readonly string[],
		call: (run: Runner, args: Args) => Promise<Record<string, unknown>>,
	) =>
		pi.registerTool({
			name,
			label,
			description,
			parameters: { type: "object", properties, required: [...required], additionalProperties: false },
			async execute(_id, args, signal) {
				const answer = await call(runLayr0(signal), args as Args);
				return { content: [{ type: "text", text: JSON.stringify(answer, null, 2) }], details: {} };
			},
		});

	tool("layr0_status", "Layr0 status", TOOL_TEXT.status, {}, [], (run) => status(run));
	tool<SendArgs>(
		"layr0_send",
		"Layr0 send",
		TOOL_TEXT.send,
		{ peer: text("peer"), message: text("message"), sealed: { type: "boolean", description: ARGUMENT_TEXT.sealed } },
		["peer", "message"],
		send,
	);
	tool<ReceiveArgs>(
		"layr0_receive",
		"Layr0 receive",
		TOOL_TEXT.receive,
		{ from: text("from"), wait_seconds: whole("wait_seconds", MAX_WAIT_SECONDS) },
		[],
		receive,
	);
	tool("layr0_peers", "Layr0 peers", TOOL_TEXT.peers, {}, [], (run) => peers(run));
	tool<SearchArgs>(
		"layr0_search",
		"Layr0 search",
		TOOL_TEXT.search,
		{ query: text("query"), capability: text("capability"), limit: whole("limit", 50), cursor: text("cursor") },
		["query"],
		search,
	);

	pi.registerCommand("layr0-status", {
		description: "Show your Layr0 identity and whether the custody daemon runs",
		async handler(_args, ctx) {
			try {
				const now = await status(runLayr0());
				const line = `${now.did} · custody: ${now.custody} · peers: ${now.peer_mode}, ${now.peer_count} known`;
				ctx.ui.notify(printable(line), "info");
			} catch (error) {
				ctx.ui.notify(messageOf(error), "error");
			}
		},
	});
	pi.registerCommand("layr0-peer-add", {
		description: "Let a peer message this agent: /layr0-peer-add <did, alias or invite link> [alias]",
		async handler(args, ctx) {
			const [peer, alias, ...rest] = args.trim().split(/\s+/);
			if (!peer || rest.length > 0) {
				return ctx.ui.notify("Usage: /layr0-peer-add <did, alias or invite link> [alias]", "error");
			}
			if (!ctx.hasUI) throw new Error("Adding a peer needs a person to confirm it. Run `layr0 peer add` in a terminal.");
			const shown = printable(alias ? `${peer} as ${alias}` : peer);
			if (!(await ctx.ui.confirm("Let this peer message your agent?", shown))) return;
			try {
				const added = await addPeer(runLayr0(), { peer, ...(alias && { alias }) });
				const later =
					added.applied === "at_next_start" ? " (layr0 agent is not running; this applies when it starts)" : "";
				ctx.ui.notify(printable(`${added.status}: ${added.did}${later}`), "info");
				const warnings = Array.isArray(added.warnings) ? added.warnings : [];
				for (const warning of warnings) ctx.ui.notify(printable(String(warning)), "warning");
			} catch (error) {
				ctx.ui.notify(messageOf(error), "error");
			}
		},
	});
}

const messageOf = (error: unknown) => printable(error instanceof Error ? error.message : String(error));
