// Workspace lint (AGENTS.md: TypeScript + ESLint). Deliberately light: the
// protocol package's correctness bar is its test vectors, not rule count.
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['**/dist/**', '**/node_modules/**', 'packages/protocol/scripts/**'] },
  ...tseslint.configs.recommended,
  {
    rules: {
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrors: 'none' },
      ],
    },
  },
  {
    // tests and CLI harnesses legitimately juggle untyped JSON
    files: ['**/test/**', '**/src/cli.ts'],
    rules: {
      '@typescript-eslint/no-explicit-any': 'off',
    },
  }
);
