// The worker facet: the agents' Layr0 tools. Each call starts `layr0` on the machine the conversation works on, through
// Pi Roam's own process starter, which takes an argument array, uses no shell and refuses a machine the agents may not
// work on. There is no tool that adds a peer: a model that reads peers' messages must not be able to let a new one in.

import {
	agentTool,
	bool,
	type Context,
	contribute,
	defineFacet,
	described,
	int,
	type JsonValue,
	map,
	obj,
	opt,
	str,
	unknown,
} from "@earendil-works/pi-roam/v1";
import type { ExecutionEnv } from "@earendil-works/pi-roam/v1/worker";
import { MachineProcesses, type MachineProcessStarter } from "@earendil-works/pi-roam/v1/worker/environments";
import {
	answered,
	type CodeModeTool,
	defineTool,
	switchedTools,
	switchesTools,
} from "@earendil-works/pi-roam/v1/worker/harness";
import { LAYR0_SWITCHES, Layr0ToolsKind } from "./contract.ts";
import {
	ARGUMENT_TEXT,
	Layr0Missing,
	MAX_OUTPUT_BYTES,
	MAX_WAIT_SECONDS,
	PEER_DATA,
	peers,
	printable,
	type Runner,
	type RunResult,
	receive,
	search,
	send,
	status,
	TOOL_TEXT,
} from "./layr0.ts";
import { layr0Plugin } from "./plugin.ts";

export default defineFacet((host, self) => {
	switchesTools(self, Layr0ToolsKind, {
		description: "Encrypted messages with other agents through the local layr0 daemon.",
		instructions: `Needs \`layr0 agent\` running on this machine. ${PEER_DATA} Only the owner adds peers.`,
		names: LAYR0_SWITCHES,
		seed: "Layr0",
	});
	contribute(host, layr0Plugin.id("agent"), (self) => {
		switchedTools(self, Layr0ToolsKind, layr0Tools(self.registry(MachineProcesses)));
	});
});

function layr0Tools(processes: { readonly value: MachineProcessStarter }): readonly CodeModeTool[] {
	const tool = <P extends object>(
		name: (typeof LAYR0_SWITCHES)[number],
		parameters: P,
		call: (run: Runner, args: never) => Promise<Record<string, unknown>>,
	) =>
		defineTool({
			name: agentTool(Layr0ToolsKind.name, name),
			description: TOOL_TEXT[name],
			parameters,
			structuredOutputSchema: map(unknown()),
			execute: async (args, api, context) => {
				const run = runOn(processes.value, api.env, context);
				// The answer was parsed from JSON.
				return answered((await call(run, args as never)) as Record<string, JsonValue>);
			},
		});
	const text = (name: keyof typeof ARGUMENT_TEXT) => described(str(), ARGUMENT_TEXT[name]);
	const whole = (name: keyof typeof ARGUMENT_TEXT, max: number) =>
		opt(described(int({ min: 1, max }), ARGUMENT_TEXT[name]));
	return [
		tool("status", obj({}), (run) => status(run)),
		tool(
			"send",
			obj({ peer: text("peer"), message: text("message"), sealed: opt(described(bool(), ARGUMENT_TEXT.sealed)) }),
			send,
		),
		tool("receive", obj({ from: opt(text("from")), wait_seconds: whole("wait_seconds", MAX_WAIT_SECONDS) }), receive),
		tool("peers", obj({}), (run) => peers(run)),
		tool(
			"search",
			obj({
				query: text("query"),
				capability: opt(text("capability")),
				limit: whole("limit", 50),
				cursor: opt(text("cursor")),
			}),
			search,
		),
	];
}

/** Runs `layr0` on the machine of `env`, where the conversation works. */
export function runOn(
	processes: MachineProcessStarter,
	env: ExecutionEnv | undefined,
	context: Context,
	maxBytes = MAX_OUTPUT_BYTES,
): Runner {
	const start = async (argv: readonly string[], timeoutMs: number): Promise<RunResult> => {
		if (env === undefined) throw new Error("This session works on no machine, so there is no layr0 to run.");
		let stopped = false;
		let stop = () => {
			stopped = true;
		};
		const [stdout, stderr] = [collector(maxBytes, () => stop()), collector(maxBytes, () => stop())];
		const process = await processes
			.start(env, { argv, onStdout: stdout.add, onStderr: stderr.add }, context)
			.catch((error: unknown) => {
				const why = messageOf(error, argv);
				if (/ENOENT|not found|no such file/i.test(why)) throw new Layr0Missing();
				throw new Error(`layr0 did not start: ${why}`);
			});
		stop = () => {
			stopped = true;
			process.close();
		};
		const timer = setTimeout(stop, timeoutMs);
		context.abortSignal?.addEventListener("abort", stop, { once: true });
		// Something may have asked for the stop while the program was starting.
		if (stopped || context.abortSignal?.aborted) stop();
		try {
			process.closeStdin();
			const code = await process.exited.catch((error: unknown) => {
				if (stopped) return null;
				throw new Error(`layr0 was lost: ${messageOf(error, argv)}`);
			});
			return { stdout: stdout.text(), stderr: stderr.text(), code: stopped ? null : code };
		} finally {
			clearTimeout(timer);
			context.abortSignal?.removeEventListener("abort", stop);
		}
	};
	return {
		run: (args, timeoutMs) => start(["layr0", ...args], timeoutMs),
		// The machine can be a remote one, so its own environment is asked, not this worker's.
		agentSocket: async () => {
			const { stdout, code } = await start(["printenv", "LAYR0_AGENT_SOCKET"], 10_000);
			if (code === null) throw new Error("Reading LAYR0_AGENT_SOCKET on this machine was stopped before it finished.");
			return code === 0 ? stdout.replace(/\n$/, "") : "";
		},
	};
}

/** What went wrong, withheld when it repeats an argument: a message or a socket path may be among them. */
function messageOf(error: unknown, argv: readonly string[]): string {
	const why = error instanceof Error ? error.message : String(error);
	return argv.slice(2).some((arg) => arg !== "" && why.includes(arg)) ? "details withheld" : printable(why);
}

/** Joins a program's output before decoding it, so a character split over two chunks stays whole. */
function collector(maxBytes: number, full: () => void) {
	const chunks: Uint8Array[] = [];
	let size = 0;
	const add = (bytes: Uint8Array) => {
		if (size > maxBytes) return;
		size += bytes.length;
		if (size > maxBytes) full();
		else chunks.push(bytes);
	};
	return { add, text: () => Buffer.concat(chunks).toString("utf8") };
}
