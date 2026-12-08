const esbuild = require("esbuild");

const production = process.argv.includes('--production');
const watch = process.argv.includes('--watch');

/**
 * @type {import('esbuild').Plugin}
 */
const esbuildProblemMatcherPlugin = {
	name: 'esbuild-problem-matcher',

	setup(build) {
		build.onStart(() => {
			console.log('[watch] build started');
		});
		build.onEnd((result) => {
			result.errors.forEach(({ text, location }) => {
				console.error(`✘ [ERROR] ${text}`);
				console.error(`    ${location.file}:${location.line}:${location.column}:`);
			});
			console.log('[watch] build finished');
		});
	},
};

async function main() {
	require('./scripts/sync_kaggle_resources.cjs');
	require('./scripts/sync_codeql_resources.cjs');
	const shared = {
		bundle: true,
		minify: production,
		sourcemap: !production,
		sourcesContent: false,
		logLevel: 'silent',
		plugins: [
			/* add to the end of plugins array */
			esbuildProblemMatcherPlugin,
		],
	};

	const hostCtx = await esbuild.context({
		...shared,
		entryPoints: [
			'src/extension.ts'
		],
		format: 'cjs',
		platform: 'node',
		outfile: 'dist/extension.js',
		external: ['vscode'],
	});

	const clientCtx = await esbuild.context({
		...shared,
		entryPoints: [
			'src/report/client/main.ts'
		],
		format: 'iife',
		platform: 'browser',
		outfile: 'dist/reportClient.js',
	});

	// The report panel's stylesheet ships from dist/, not src/: .vscodeignore
	// strips src/** from the packaged VSIX, so a webview URI into src/ resolves
	// to nothing once installed.
	const styleCtx = await esbuild.context({
		...shared,
		entryPoints: [
			'src/report/client/styles.css'
		],
		outfile: 'dist/reportClient.css',
	});
	const coverageCtx = await esbuild.context({
		...shared,
		entryPoints: ['src/report/client/coverageClient.ts'],
		format: 'iife',
		platform: 'browser',
		outfile: 'dist/coverageClient.js',
	});

	const cliCtx = await esbuild.context({
		...shared,
		entryPoints: ['src/cli/vulsdetectorCi.ts'],
		format: 'cjs',
		platform: 'node',
		outfile: 'dist/vulsdetector-ci.js',
	});
	const mcpCtx = await esbuild.context({
		...shared,
		entryPoints: ['src/mcp/server.ts'],
		format: 'cjs',
		platform: 'node',
		outfile: 'dist/mcpServer.js',
	});
	const contexts = [hostCtx, clientCtx, styleCtx, coverageCtx, cliCtx, mcpCtx];
	if (watch) {
		await Promise.all(contexts.map(context => context.watch()));
	} else {
		try {
			await Promise.all(contexts.map(context => context.rebuild()));
		} finally {
			await Promise.all(contexts.map(context => context.dispose()));
		}
	}
}

main().catch(e => {
	console.error(e);
	process.exit(1);
});
