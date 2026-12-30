import { bindings, defineConfig, triggers } from "cf/config";

type ReadFileSync = (path: string, encoding: string) => string;

async function parseServerConfig(filePath: string): Promise<{ pks: string; admins: string }> {
	// Dynamic specifier avoids pulling @types/node into Worker src/ typechecking.
	const fsSpec = "node:fs";
	const { readFileSync } = (await import(fsSpec)) as { readFileSync: ReadFileSync };
	const raw = readFileSync(filePath, "utf8");
	const trimmed = raw.trim();
	if (trimmed.startsWith("{")) {
		const parsed = JSON.parse(trimmed) as { pks?: Record<string, string>; admins?: string[] | string };
		if (!parsed.pks || Object.keys(parsed.pks).length === 0) {
			throw new Error(`no pks found in ${filePath}`);
		}
		const rawAdmins = Array.isArray(parsed.admins)
			? parsed.admins
			: typeof parsed.admins === "string"
				? [parsed.admins]
				: [];
		const admins = [
			...new Set(
				rawAdmins
					.flatMap((a) => String(a).split(","))
					.map((a) => a.trim().toLowerCase())
					.filter(Boolean)
			),
		].join(",");
		return { pks: JSON.stringify(parsed.pks), admins };
	}

	const pks: Record<string, string> = {};
	const adminsList: string[] = [];
	const lowerPath = filePath.toLowerCase();
	const isToml = lowerPath.endsWith(".toml");
	const isIni = lowerPath.endsWith(".ini");
	let currentSection = "";
	let inPKs = false;
	let inAdmins = false;

	for (const rawLine of raw.split(/\r?\n/)) {
		const noComment = rawLine.replace(/\s*[#;].*$/, "").trim();
		if (!noComment) continue;

		if (isToml || isIni) {
			if (noComment.startsWith("[") && noComment.endsWith("]")) {
				currentSection = noComment.slice(1, -1).trim().toLowerCase();
				continue;
			}
			const eq = noComment.indexOf("=");
			if (eq <= 0) continue;
			const key = stripQuotes(noComment.slice(0, eq).trim());
			const val = noComment.slice(eq + 1).trim();
			if (currentSection === "pks") {
				const cleanVal = stripQuotes(val);
				if (key && cleanVal) pks[key] = cleanVal;
			} else if (currentSection === "" && key.toLowerCase() === "admins") {
				for (const item of parseInlineList(val)) {
					adminsList.push(item.toLowerCase());
				}
			}
		} else {
			// Minimal YAML `pks:` and `admins:` parser (avoids adding runtime yaml dependencies).
			const indent = rawLine.search(/\S/);
			if (indent === 0) {
				inPKs = /^pks\s*:/.test(noComment);
				const adminsMatch = /^admins\s*:\s*(.*)$/.exec(noComment);
				inAdmins = Boolean(adminsMatch);
				if (adminsMatch && adminsMatch[1].trim()) {
					for (const item of parseInlineList(adminsMatch[1].trim())) {
						adminsList.push(item.toLowerCase());
					}
					inAdmins = false;
				}
				continue;
			}
			if (inPKs) {
				const colon = noComment.indexOf(":");
				if (colon <= 0) continue;
				const key = stripQuotes(noComment.slice(0, colon).trim());
				const val = stripQuotes(noComment.slice(colon + 1).trim());
				if (key && val) pks[key] = val;
			} else if (inAdmins && noComment.startsWith("-")) {
				const item = stripQuotes(noComment.slice(1).trim()).toLowerCase();
				if (item) adminsList.push(item);
			}
		}
	}

	if (Object.keys(pks).length === 0) {
		throw new Error(`no pks entries found in ${filePath}`);
	}
	return { pks: JSON.stringify(pks), admins: [...new Set(adminsList)].join(",") };
}

function parseInlineList(raw: string): string[] {
	const s = raw.trim();
	const inner = s.startsWith("[") && s.endsWith("]") ? s.slice(1, -1) : s;
	return inner
		.split(",")
		.map((part) => stripQuotes(part.trim()))
		.filter(Boolean);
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
const parsedConfig = serverConfigPath ? await parseServerConfig(serverConfigPath) : null;
const publicKeys = env?.TEMO_PUBLIC_KEYS?.trim() || parsedConfig?.pks || "";
const admins = env?.TEMO_ADMINS?.trim() || parsedConfig?.admins || "";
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
			...(admins ? { TEMO_ADMINS: bindings.text(admins) } : {}),
			DB: bindings.d1({
				name: "temo-db",
				id: d1DatabaseId,
			}),
		},
	},
});
