// Builds the Chrome extension for YOUR site (extension/config.json from `npm run extension:setup`):
//   extension/src/*.ts + static/ + manifest.template.json  ->  extension/app/        (Load unpacked this folder)
//                                                           ->  public/extension.zip (the app's Security page offers it)
// Optional: EXTENSION_LOCAL_DIR=/path/to/the/folder/your/browser/loaded  also writes the new build there, and the running
// extension reloads itself within a minute (it checks files.json; a half-copied folder never loads).
import { build } from "esbuild";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { zipSync } from "fflate";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EXT = path.join(ROOT, "extension");
const OUT = path.join(EXT, "app");
const cfgFile = path.join(EXT, "config.json");
if (!fs.existsSync(cfgFile)) {
  console.error("Run `npm run extension:setup -- --site https://your-app.vercel.app` first.");
  process.exit(1);
}
const cfg = JSON.parse(fs.readFileSync(cfgFile, "utf8"));

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });
const common = { bundle: true, minify: false, sourcemap: false, target: "chrome116", legalComments: "none", logLevel: "warning", define: { __SITE__: JSON.stringify(cfg.site) } };
await build({ ...common, entryPoints: [path.join(EXT, "src/background.ts")], outfile: path.join(OUT, "background.js"), format: "esm" });
for (const name of ["content", "menu", "save", "popup"]) {
  await build({ ...common, entryPoints: [path.join(EXT, `src/${name}.ts`)], outfile: path.join(OUT, `${name}.js`), format: "iife" });
}
fs.cpSync(path.join(EXT, "static"), OUT, { recursive: true });
const manifest = JSON.parse(fs.readFileSync(path.join(EXT, "manifest.template.json"), "utf8"));
manifest.key = cfg.key;
manifest.externally_connectable = { matches: [`${cfg.site}/*`] };
fs.writeFileSync(path.join(OUT, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");

// files.json: the version + every file's sha256 (the self-update checks a new build arrived whole)
const hashes = {};
const walk = (dir, rel = "") => {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) walk(p, r);
    else if (r !== "files.json") hashes[r] = crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
  }
};
walk(OUT);
fs.writeFileSync(path.join(OUT, "files.json"), JSON.stringify({ version: manifest.version, files: hashes }, null, 1));

const files = {};
const zipWalk = (dir, rel = "") => {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) zipWalk(p, r);
    else files[`Passwords extension/${r}`] = [fs.readFileSync(p), { mtime: new Date("2026-01-01T00:00:00Z") }];
  }
};
zipWalk(OUT);
fs.mkdirSync(path.join(ROOT, "public"), { recursive: true });
fs.writeFileSync(path.join(ROOT, "public/extension.zip"), zipSync(files, { level: 9 }));
console.log(`Built extension ${manifest.version} for ${cfg.site} (id ${cfg.id}) -> extension/app + public/extension.zip`);

const local = process.env.EXTENSION_LOCAL_DIR;
if (local) {
  const mf = JSON.parse(fs.readFileSync(path.join(local, "manifest.json"), "utf8"));
  if (mf.key !== cfg.key) throw new Error(`${local} is not this extension (another key): not touched.`);
  for (const r of Object.keys(hashes)) {
    fs.mkdirSync(path.dirname(path.join(local, r)), { recursive: true });
    fs.copyFileSync(path.join(OUT, r), path.join(local, r));
  }
  fs.copyFileSync(path.join(OUT, "files.json"), path.join(local, "files.json")); // last: the running extension waits for it
  console.log(`Also updated ${local}: the running extension reloads itself within a minute.`);
}
