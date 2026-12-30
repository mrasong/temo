import { bindings, defineConfig, triggers } from "cf/config";

type ReadFileSync = (path: string, encoding: string) => string;

async function parsePKsFromServerConfig(filePath: string): Promise<string> {
	// Dynamic specifier avoids pulling @types/node into Worker src/ typechecking.
	const fsSpec = "node:fs";
	const { readFileSync } = (await import(fsSpec)) as { readFileSync: ReadFileSync };
	const raw = readFileSync(filePath, "utf8");
	const trimmed = raw.trim();
	if (trimmed.startsWith("{")) {
		const parsed = JSON.parse(trimmed) as { pks?: Record<string, string> };
		if (!parsed.pks || Object.keys(parsed.pks).length === 0) {
			throw new Error(`no pks found in ${filePath}`);
		}
		return JSON.stringify(parsed.pks);
	}

	const pks: Record<string, string> = {};
	const isToml = filePath.toLowerCase().endsWith(".toml");
	const isIni = filePath.toLowerCase().endsWith(".ini");
	let inPKs = false;

	for (const rawLine of raw.split(/\r?\n/)) {
		const noComment = rawLine.replace(/\s*[#;].*$/, "").trim();
		if (!noComment) continue;

		if (isToml || isIni) {
			if (noComment.startsWith("[") && noComment.endsWith("]")) {
				inPKs = noComment.slice(1, -1).trim().toLowerCase() === "pks";
				continue;
			}
			if (!inPKs) continue;
			const eq = noComment.indexOf("=");
			if (eq <= 0) continue;
			const key = stripQuotes(noComment.slice(0, eq).trim());
			const val = stripQuotes(noComment.slice(eq + 1).trim());
			if (key && val) pks[key] = val;
		} else {
			// Minimal YAML `pks:` block parser (avoids adding runtime yaml dependencies).
			const indent = rawLine.search(/\S/);
			if (indent === 0) {
				inPKs = /^pks\s*:/.test(noComment);
				continue;
			}
			if (!inPKs) continue;
			const colon = noComment.indexOf(":");
			if (colon <= 0) continue;
			const key = stripQuotes(noComment.slice(0, colon).trim());
			const val = stripQuotes(noComment.slice(colon + 1).trim());
			if (key && val) pks[key] = val;
		}
	}

	if (Object.keys(pks).length === 0) {
		throw new Error(`no pks entries found in ${filePath}`);
	}
	return JSON.stringify(pks);
}

function stripQuotes(s: string): string {
	if (s.length >= 2 && ((s[0] === '"' && s[s.length - 1] === '"') || (s[0] === "'" && s[s.length - 1] === "'"))) {
		return s.slice(1, -1);
	}
	return s;
}

const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
const d1DatabaseId = env?.TEMO_D1_DATABASE_ID ?? "YOUR_D1_DATABASE_ID";
const customDomain = env?.TEMO_DOMAIN?.trim();
const serverConfigPath = env?.TEMO_SERVER_CONFIG?.trim();
const publicKeys =
	env?.TEMO_PUBLIC_KEYS?.trim() ||
	(serverConfigPath ? await parsePKsFromServerConfig(serverConfigPath) : "");
const defaultTTL = env?.TEMO_DEFAULT_TTL?.trim() || "3d";
const maxTTL = env?.TEMO_MAX_TTL?.trim() || "30d";

export default defineConfig({
	worker: {
		name: "temo",
		compatibilityDate: "2026-12-29",
		entrypoint: "src/index.ts",
		...(customDomain ? { domains: [customDomain] } : {}),
		observability: {
			enabled: true,
			traces: {
				enabled: true,
			},
		},
		triggers: [
			triggers.scheduled({
				schedule: "0 */6 * * *",
			}),
		],
		env: {
			DEFAULT_TTL: bindings.text(defaultTTL),
			MAX_TTL: bindings.text(maxTTL),
			...(publicKeys ? { TEMO_PUBLIC_KEYS: bindings.text(publicKeys) } : {}),
			DB: bindings.d1({
				name: "temo-db",
				id: d1DatabaseId,
			}),
		},
	},
});
