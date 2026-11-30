// Bundle the extension's TypeScript (message layer, Coordinator, UR codec) with esbuild into an ESM module Node can
// load, so the tests exercise the extension's real code rather than a hand-copied stand-in. `@/` points at the
// extension's src.
import { build } from 'esbuild'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const SRC = process.env.NOIR_EXT_SRC ?? '/Users/maoli/noir-wallet/packages/extension/src'

export async function bundleExtension(entry, outfile) {
  await build({
    entryPoints: [path.resolve(HERE, entry)],
    outfile: path.resolve(HERE, outfile),
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node22',
    alias: { '@': SRC },
    nodePaths: [path.join(HERE, 'node_modules')],
    banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
    logLevel: 'error',
    // Build-time constants the extension references; the interop test does not need them.
    define: { __FROST_MULTISIG_UI__: 'true' },
  })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await bundleExtension(process.argv[2], process.argv[3])
}
