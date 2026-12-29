import { build } from "esbuild";

await build({
  entryPoints: ["entry.js"],
  outfile: "../vendor/timp-libs.js",
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  minify: true,
  legalComments: "inline",
  inject: ["buffer-shim.js"],
  define: { global: "globalThis" },
});
