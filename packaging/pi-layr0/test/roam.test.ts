// The Pi Roam plugin on a real test server, with a scripted model and a stand-in `layr0`. It needs the dev
// dependencies: `npm run test:roam`.

import assert from "node:assert/strict";
import { cpSync, globSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context, until } from "@earendil-works/pi-roam/v1";
import { ThisDevice } from "@earendil-works/pi-roam/v1/environments";
import { OneThing } from "@earendil-works/pi-roam/v1/server";
import {
	builtInPlugin,
	ids,
	owner,
	TEST_MODEL_PROVIDER,
	type TestHarness,
	type TestServer,
	testHarness,
	testServer,
	thingsStore,
	within,
} from "@earendil-works/pi-roam/v1/testing";
import { fauxAssistantMessage, fauxText, fauxToolCall } from "@earendil-works/pi-roam/v1/worker";
import { Layr0ToolsKind } from "../contract.ts";
import { runOn } from "../worker.ts";
import { fakeLayr0 } from "./fake-layr0.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const TOOLS = "tools.ghstparticle__layr0__tools__";

/** A copy of what npm publishes. Pi Roam refuses a plugin folder that has Pi Roam itself in its node_modules. */
let plugin: string;
before(() => {
	plugin = join(realpathSync(mkdtempSync(join(tmpdir(), "pi-layr0-plugin-"))), "pi-layr0");
	const { files } = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
	for (const file of ["package.json", ...globSync(files, { cwd: ROOT })]) {
		cpSync(join(ROOT, file), join(plugin, file), { recursive: true });
	}
});
after(() => rmSync(join(plugin, ".."), { recursive: true, force: true }));

let layr0: ReturnType<typeof fakeLayr0>;
let server: TestServer;
let harness: TestHarness;
beforeEach(async () => {
	layr0 = fakeLayr0();
	server = await testServer({ plugins: [plugin, TEST_MODEL_PROVIDER] }, context);
	const device = await server.host.get(OneThing, { kind: ThisDevice.name }, context);
	const found = await until(device.thing, (id) => id !== "", within("This device", context));
	const location = { machine: ids.thing(found, ThisDevice), folder: ids.folder(server.home) };
	const plugins = [plugin, builtInPlugin("environments")];
	harness = await testHarness(server, { plugins, location }, context);
	// The switches in effect for this session, all on.
	const things = await thingsStore(server.host, context);
	const { person } = await owner(server, context);
	const tools = await things.make(
		{
			kind: Layr0ToolsKind.name,
			name: "Layr0",
			workspace: harness.workspace,
			input: { disabled: [] },
			by: { kind: "person", person },
		},
		context,
	);
	await harness.held(tools, (held) => held.granted.has("use"), context);
});
afterEach(async () => {
	try {
		await harness?.close(context);
	} finally {
		await server?.close(context);
		layr0.restore();
	}
});

/** What the model gets back from a script. */
async function script(code: string): Promise<string> {
	harness.respond([
		fauxAssistantMessage([fauxToolCall("codemode", { code })], { stopReason: "toolUse" }),
		fauxAssistantMessage([fauxText("Done.")]),
	]);
	assert.equal((await harness.ask("Go.", context)).status, "done");
	return harness.results().at(-1)!.text;
}

test("sends through argv and receives inside the envelope", async () => {
	const message = { provenance: "untrusted_peer_data", data: { text: "hello" } };
	layr0.answers({
		send: { stdout: '{"status":"sent"}' },
		wait: { stdout: JSON.stringify({ from: "did:webvh:peer", message }) },
	});
	const said = "$(touch /tmp/x); `id` 'quoted'";
	const answer = await script(
		`await ${TOOLS}send({ peer: "bob", message: ${JSON.stringify(said)} }); return await ${TOOLS}receive({});`,
	);
	assert.deepEqual(layr0.calls(), [
		["send", "--json", "--", "bob", said],
		["wait", "--json", "--timeout=5"],
	]);
	assert.deepEqual(JSON.parse(answer.slice(answer.indexOf("{"))), { received: true, from: "did:webvh:peer", message });
});

test("fails when the daemon is down, and offers no way to add a peer", async () => {
	layr0.answers({ status: { stdout: '{"running":false}' } });
	const failing = `try { return await ${TOOLS}status({}); } catch (error) { return String(error); }`;
	assert.match(await script(failing), /daemon is not running/);
	const names = await script("return Object.keys(tools).filter((name) => /layr0/.test(name));");
	assert.match(names, /layr0__tools__send/);
	assert.doesNotMatch(names, /add/);
});

test("status asks the agent that sends", async () => {
	layr0.answers({ status: { stdout: '{"running":true}' } });
	process.env.LAYR0_AGENT_SOCKET = "/run/bot/agent.sock";
	await script(`return await ${TOOLS}status({});`);
	assert.deepEqual(layr0.calls(), [["status", "--json", "--socket=/run/bot/agent.sock"]]);
});

test("fails when the machine has no layr0, and when the session has no machine", async () => {
	const missing = { start: () => Promise.reject(new Error("spawn layr0 ENOENT")) };
	await assert.rejects(runOn(missing, {} as never, context).run(["status"], 1000), /not found on PATH/);
	await assert.rejects(runOn(missing, undefined, context).run(["status"], 1000), /works on no machine/);
});

test("an error that repeats an argument is withheld", async () => {
	const failing = { start: () => Promise.reject(new Error("refused: layr0 send SECRET \u001b[31m")) };
	const run = runOn(failing, {} as never, context).run(["send", "SECRET"], 1000);
	await assert.rejects(run, { message: "layr0 did not start: details withheld" });
});

/** A program that never ends by itself and writes `output` as it starts. */
function hanging(output = "") {
	let end = (_error: Error) => {};
	const exited = new Promise<number>((_resolve, reject) => {
		end = reject;
	});
	const state = { closed: 0 };
	const close = () => {
		state.closed += 1;
		end(new Error("closed"));
	};
	const start = async (_env: unknown, options: { onStdout: (bytes: Uint8Array) => void }) => {
		options.onStdout(Buffer.from(output));
		return { write() {}, closeStdin() {}, close, exited };
	};
	return { state, start };
}

test("stops layr0 when it takes too long", async () => {
	const { state, start } = hanging();
	const answer = await runOn({ start }, {} as never, context).run(["wait"], 20);
	assert.deepEqual(answer, { stdout: "", stderr: "", code: null });
	assert.equal(state.closed, 1);
});

test("stops layr0 when it writes too much, and keeps none of the excess", async () => {
	const { state, start } = hanging("x".repeat(11));
	const answer = await runOn({ start }, {} as never, context, 10).run(["wait"], 60_000);
	assert.deepEqual(answer, { stdout: "", stderr: "", code: null });
	assert.equal(state.closed, 1);
});
