import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
	worker: {
		name: "one",
		compatibilityDate: "2026-12-29",
		entrypoint: "src/index.ts",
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
				name: "one-db",
				id: "YOUR_D1_DATABASE_ID",
			}),
		},
	},
});
