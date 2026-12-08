// @ts-check
//
// Type-aware linting. The previous config enabled five rules and no shared preset,
// so `npm run lint` passed while 88 real problems went unreported -- among them a
// literal 0x08 byte inside a regex that had silently disabled the AI-triage
// grounding guard, and a `| string` union that turned off type checking on a tier.
//
// `projectService: true` is the current typescript-eslint idiom for supplying type
// information (it replaces the older explicit `project` path).
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
    {
        // Generated output and vendored code are not ours to lint.
        ignores: ['out/**', 'dist/**', 'node_modules/**', '.vscode-test/**'],
    },
    {
        files: ['**/*.ts'],
        extends: [js.configs.recommended, ...tseslint.configs.recommendedTypeChecked],
        languageOptions: {
            parserOptions: {
                projectService: true,
                tsconfigRootDir: import.meta.dirname,
            },
        },
        rules: {
            // --- house style, carried over from the previous config ---
            '@typescript-eslint/naming-convention': ['warn', { selector: 'import', format: ['camelCase', 'PascalCase'] }],
            curly: 'warn',
            eqeqeq: 'warn',
            'no-throw-literal': 'warn',
            semi: 'warn',

            // A leading underscore marks a parameter kept only to satisfy an interface
            // (vscode's provideCodeActions token, the proof functions' shared shape).
            '@typescript-eslint/no-unused-vars': ['error', {
                argsIgnorePattern: '^_',
                varsIgnorePattern: '^_',
                caughtErrorsIgnorePattern: '^_',
            }],

            // This codebase is deliberately loose where it meets untyped surfaces:
            // the z3 solver bindings, LLM JSON responses and SARIF documents are all
            // `any` by nature. Turning these on would report hundreds of sites that
            // are correct as written, drowning the rules above.
            '@typescript-eslint/no-explicit-any': 'off',
            '@typescript-eslint/no-unsafe-assignment': 'off',
            '@typescript-eslint/no-unsafe-member-access': 'off',
            '@typescript-eslint/no-unsafe-call': 'off',
            '@typescript-eslint/no-unsafe-argument': 'off',
            '@typescript-eslint/no-unsafe-return': 'off',
            '@typescript-eslint/restrict-template-expressions': 'off',
        },
    },
);
