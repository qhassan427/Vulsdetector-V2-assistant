# Build configuration contract fixtures

Build the product TypeScript first with `rtk npm run compile-tests`.

- `profile.c` and `forced.h` are used by `scripts/build_configuration_smoke.cjs`. The smoke copies them to a temporary workspace and exercises installed Clang, clang++, GCC, g++, clang-cl, and MSVC drivers. Missing tools are skipped explicitly. It checks selected macros, forced includes, response files, line markers, Clang AST/layouts, and absence of generated object/dependency files.
- `setup_profiles.cjs` exports every frozen build issue code and presentation-only unavailable profiles for Gemini G4. Import shared types from `src/buildConfiguration.ts`; do not redefine them. Fixture profiles never authorize compiler execution.
- `scripts/build_configuration_test.cjs` generates controlled databases in a temporary root. It covers metadata resolution and legacy adapters. This Windows integration suite expects Clang, GCC, and clang-cl on PATH; real compiler probes run only on test-owned source.

These fixtures validate implementation behavior. They do not measure real-project bug recall or certify source mapping. Declared dependencies remain partial/unknown until the transitive compiler include closure is captured.
