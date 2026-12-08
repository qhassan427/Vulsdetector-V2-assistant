'use strict';

/*
 * Generates non-intrusive build configuration (`compile_commands.json` +
 * `.vulsdetector-generated/`) for repositories whose sources need verified
 * preprocessor/include context to parse cleanly.
 *
 * Pinned checkouts stay clean under git: untracked `compile_commands.json` and
 * `.vulsdetector-generated` headers are ignored by source discovery and
 * explicitly validated + SHA-256 hashed by the campaign runner.
 *
 * Usage:
 *   node scripts/prepare_repo_build_config.cjs <repositoryOrRoot> [--clean]
 *   node scripts/prepare_repo_build_config.cjs --target=<repoDir> [--clean]
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const GENERATED_DIR = '.vulsdetector-generated';
const SOURCE_EXTENSIONS = new Set(['.c', '.cpp', '.cc', '.cxx', '.h', '.hpp', '.hh', '.hxx']);

function parseCliArgs(argv) {
  let clean = false;
  let targetDir = null;
  let positionalRoot = null;
  for (const arg of argv) {
    if (arg === '--clean') clean = true;
    else if (arg.startsWith('--target=')) targetDir = path.resolve(arg.slice('--target='.length));
    else if (!arg.startsWith('--') && !positionalRoot) positionalRoot = path.resolve(arg);
    else throw new Error(`Unknown or unexpected argument: ${arg}`);
  }
  const root = targetDir || positionalRoot;
  if (!root || !fs.existsSync(root)) {
    throw new Error(`Target repository or root directory does not exist: ${root || '(missing)'}`);
  }
  return { root, clean, singleRepo: Boolean(targetDir) || fs.existsSync(path.join(root, '.git')) };
}

function sourceFiles(directory) {
  const found = [];
  const skip = new Set(['.git', GENERATED_DIR, 'node_modules', 'build', 'out', 'contrib', 'projects']);
  const visit = current => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (entry.name.startsWith('.') && entry.name !== '.') continue;
      const absolute = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skip.has(entry.name)) visit(absolute);
      } else if (SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        found.push(absolute);
      }
    }
  };
  visit(directory);
  return found.sort();
}

function pruneNonHeaderGeneratedFiles(genhdrDir) {
  if (!fs.existsSync(genhdrDir)) return;
  for (const entry of fs.readdirSync(genhdrDir, { withFileTypes: true })) {
    const full = path.join(genhdrDir, entry.name);
    if (entry.isDirectory()) {
      fs.rmSync(full, { recursive: true, force: true });
    } else if (!entry.name.endsWith('.h')) {
      fs.rmSync(full, { force: true });
    }
  }
}

const recipes = {
  libpng(repo, generated) {
    // pnglibconf.h does not exist in the source tree; the build generates it.
    // The shipped .prebuilt template is exactly what the project itself falls
    // back to outside configure/cmake.
    const template = path.join(repo, 'pnglibconf.h.prebuilt');
    if (!fs.existsSync(template)) return undefined;
    fs.writeFileSync(path.join(generated, 'pnglibconf.h'), fs.readFileSync(template));
    return {
      includes: [generated, repo],
      argsFor(file) {
        const rel = path.relative(repo, file).replace(/\\/g, '/');
        const extra = rel === 'arm/filter_neon_intrinsics.c'
          ? ['-include', path.join(repo, 'pngpriv.h')]
          : [];
        return ['gcc', '-c', '-I', generated, '-I', repo, ...extra, file];
      }
    };
  },

  jansson(repo, generated) {
    const template = path.join(repo, 'src', 'jansson_config.h.in');
    if (!fs.existsSync(template)) return undefined;
    const header = fs.readFileSync(template, 'utf8')
      .replace(/@json_inline@/g, 'inline')
      .replace(/@json_have_long_long@/g, '1')
      .replace(/@json_have_atomic_builtins@/g, '1')
      .replace(/@json_have_sync_builtins@/g, '1');
    // `@` in comments comes from author emails; only flag `@word@` placeholders.
    const missed = header.match(/@[a-z_]+@/g);
    if (missed) {
      console.warn(`  jansson: unsubstituted ${[...new Set(missed)].join(', ')} in jansson_config.h`);
    }
    fs.writeFileSync(path.join(generated, 'jansson_config.h'), header);
    const includes = [generated, path.join(repo, 'src')];
    return {
      includes,
      argsFor: file => ['gcc', '-c', ...includes.flatMap(dir => ['-I', dir]), file]
    };
  },

  toybox(repo) {
    const prereqDir = path.join(repo, 'scripts', 'prereq');
    const prereqGenerated = path.join(prereqDir, 'generated');
    if (!fs.existsSync(path.join(prereqGenerated, 'config.h'))) {
      return undefined;
    }
    const includes = [repo, prereqDir];
    return {
      includes,
      argsFor: file => ['gcc', '-c', ...includes.flatMap(dir => ['-I', dir]), file]
    };
  },

  micropython(repo, generated) {
    const unixPortDir = path.join(repo, 'ports', 'unix');
    if (!fs.existsSync(path.join(unixPortDir, 'Makefile'))) {
      return undefined;
    }
    const genhdrDir = path.join(generated, 'genhdr');
    const genhdrTargets = [
      path.join(genhdrDir, 'mpversion.h'),
      path.join(genhdrDir, 'qstrdefs.generated.h'),
      path.join(genhdrDir, 'moduledefs.h'),
      path.join(genhdrDir, 'root_pointers.h'),
      path.join(genhdrDir, 'compressed.data.h')
    ];
    const makeRes = spawnSync(
      'make',
      [
        '-j4',
        '-C', unixPortDir,
        'VARIANT=standard',
        'MICROPY_PY_BTREE=0',
        'MICROPY_PY_SSL=0',
        'MICROPY_SSL_MBEDTLS=0',
        'MICROPY_PY_LWIP=0',
        'MICROPY_BLUETOOTH_NIMBLE=0',
        'MICROPY_BLUETOOTH_BTSTACK=0',
        `BUILD=${generated}`,
        ...genhdrTargets
      ],
      { cwd: repo, encoding: 'utf8', timeout: 120000 }
    );
    if (makeRes.status !== 0 || genhdrTargets.some(target => !fs.existsSync(target))) {
      console.warn(`  micropython: failed to generate unix VARIANT=standard headers (status=${makeRes.status})`);
      return undefined;
    }
    pruneNonHeaderGeneratedFiles(genhdrDir);
    const sharedIncludes = [
      generated,
      repo,
      unixPortDir,
      path.join(unixPortDir, 'variants', 'standard')
    ];
    const cc3100Flags = [
      '-DUSE_FREERTOS',
      '-DCC3200',
      '-I', path.join(repo, 'ports', 'cc3200', 'boards', 'LAUNCHXL'),
      '-I', path.join(repo, 'ports', 'cc3200'),
      '-I', path.join(repo, 'ports', 'cc3200', 'hal'),
      '-I', path.join(repo, 'ports', 'cc3200', 'simplelink'),
      '-I', path.join(repo, 'ports', 'cc3200', 'simplelink', 'oslib'),
      '-I', path.join(repo, 'drivers', 'cc3100', 'inc')
    ];
    const minimalPortDir = path.join(repo, 'ports', 'minimal');
    const qemuPortDir = path.join(repo, 'ports', 'qemu');
    const cmsisIncDir = path.join(repo, 'lib', 'cmsis', 'inc');

    return {
      includes: sharedIncludes,
      argsFor(file) {
        const rel = path.relative(repo, file).replace(/\\/g, '/');
        if (rel.startsWith('drivers/cc3100/src/')) {
          return ['gcc', '-c', ...cc3100Flags, file];
        }
        if (rel.startsWith('ports/minimal/')) {
          return ['gcc', '-c', '-I', minimalPortDir, '-I', generated, '-I', repo, file];
        }
        if (rel.startsWith('ports/qemu/')) {
          return ['gcc', '-c', '-I', qemuPortDir, '-I', generated, '-I', repo, file];
        }
        if (rel.startsWith('lib/cmsis/inc/')) {
          return ['gcc', '-c', '-I', cmsisIncDir, '-I', generated, '-I', repo, file];
        }
        return [
          'gcc', '-c',
          '-DFFCONF_H="lib/oofatfs/ffconf.h"',
          '-DMICROPY_PY_BTREE=0',
          '-DMICROPY_PY_SSL=0',
          '-DMICROPY_SSL_MBEDTLS=0',
          '-DMICROPY_PY_LWIP=0',
          '-DMICROPY_BLUETOOTH_NIMBLE=0',
          '-DMICROPY_BLUETOOTH_BTSTACK=0',
          ...sharedIncludes.flatMap(dir => ['-I', dir]),
          file
        ];
      }
    };
  }
};

function resolveTargetRepos({ root, singleRepo }) {
  if (singleRepo) {
    return [{ name: path.basename(root), dir: root }];
  }
  const out = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const repo = path.join(root, entry.name);
    if (fs.statSync(repo).isDirectory()) {
      out.push({ name: entry.name, dir: repo });
    }
  }
  return out;
}

const cli = parseCliArgs(process.argv.slice(2));
const targets = resolveTargetRepos(cli);
let prepared = 0;

for (const { name, dir: repo } of targets) {
  const database = path.join(repo, 'compile_commands.json');
  const generated = path.join(repo, GENERATED_DIR);

  if (cli.clean) {
    fs.rmSync(database, { force: true });
    fs.rmSync(generated, { recursive: true, force: true });
    console.log(`${name}: cleaned`);
    continue;
  }

  const recipe = recipes[name];
  if (!recipe) {
    console.log(`${name}: no recipe, skipped (preprocessing will not run here)`);
    continue;
  }

  fs.mkdirSync(generated, { recursive: true });
  const plan = recipe(repo, generated);
  if (!plan) {
    fs.rmSync(generated, { recursive: true, force: true });
    console.log(`${name}: recipe declined, skipped`);
    continue;
  }
  // Remove empty `.vulsdetector-generated/` if the recipe relies solely on checked-in headers (e.g. toybox scripts/prereq/generated)
  if (fs.existsSync(generated) && fs.readdirSync(generated).length === 0) {
    fs.rmSync(generated, { recursive: true, force: true });
  }

  const files = sourceFiles(repo);
  const entries = files.map(file => ({
    directory: repo,
    file,
    arguments: plan.argsFor(file)
  }));
  fs.writeFileSync(database, JSON.stringify(entries, null, 2));
  console.log(`${name}: ${entries.length} entries, includes ${plan.includes.map(d => path.relative(repo, d) || '.').join(', ')}`);
  prepared++;
}

if (!cli.clean) {
  console.log(`\nPrepared ${prepared} repository build configuration(s).`);
  console.log('The pinned checkouts are unmodified: generated headers live in');
  console.log(`${GENERATED_DIR}/ (or checked-in prereq dirs) and are referenced with -I.`);
}
