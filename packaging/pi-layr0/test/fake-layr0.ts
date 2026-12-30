// A stand-in `layr0` on PATH. It records the arguments it was started with and gives the answers a test set.

import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export type Answer = { stdout?: string; stderr?: string; code?: number; hang?: boolean; kill?: boolean };

const PROGRAM = `#!${process.execPath}
const { appendFileSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const args = process.argv.slice(2);
appendFileSync(join(__dirname, "calls"), JSON.stringify(args) + "\\n");
const answer = JSON.parse(readFileSync(join(__dirname, "answers"), "utf8"))[args[0]] ?? {};
process.stdout.write(answer.stdout ?? "");
process.stderr.write(answer.stderr ?? "", () => answer.kill && process.kill(process.pid, "SIGKILL"));
if (answer.hang || answer.kill) setTimeout(() => {}, 60000);
else process.exitCode = answer.code ?? 0;
`;

export function fakeLayr0() {
	const dir = mkdtempSync(join(tmpdir(), "pi-layr0-"));
	const { PATH, HOME, SHELL, LAYR0_AGENT_SOCKET } = process.env;
	// Pi Roam adds the login shell's PATH. An empty home and a plain shell keep a real layr0 and its daemon out of it.
	Object.assign(process.env, { PATH: `${dir}:${PATH}`, HOME: dir, SHELL: "/bin/sh" });
	delete process.env.LAYR0_AGENT_SOCKET;
	const program = join(dir, "layr0");
	writeFileSync(program, PROGRAM);
	chmodSync(program, 0o755);
	const calls = join(dir, "calls");
	return {
		dir,
		answers: (answers: Record<string, Answer>) => writeFileSync(join(dir, "answers"), JSON.stringify(answers)),
		calls: (): string[][] =>
			existsSync(calls)
				? readFileSync(calls, "utf8")
						.trim()
						.split("\n")
						.map((line) => JSON.parse(line))
				: [],
		/** Leaves no `layr0` anywhere on PATH. */
		uninstall: () => {
			rmSync(program);
			process.env.PATH = dir;
		},
		restore: () => {
			for (const [name, value] of Object.entries({ PATH, HOME, SHELL, LAYR0_AGENT_SOCKET })) {
				if (value === undefined) delete process.env[name];
				else process.env[name] = value;
			}
			rmSync(dir, { recursive: true, force: true });
		},
	};
}
