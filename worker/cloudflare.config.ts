import { bindings, defineConfig, triggers } from "cf/config";

const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
const d1DatabaseId = env?.TEMO_D1_DATABASE_ID ?? "YOUR_D1_DATABASE_ID";
const customDomain = env?.TEMO_DOMAIN?.trim();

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
			DEFAULT_TTL: bindings.text("7d"),
			MAX_TTL: bindings.text("30d"),
			DB: bindings.d1({
				name: "temo-db",
				id: d1DatabaseId,
			}),
		},
	},
});
