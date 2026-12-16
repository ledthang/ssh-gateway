// Focus on runtime hazards; Prettier owns formatting.
const rules = {
  'constructor-super': 'error',
  'getter-return': 'error',
  'no-async-promise-executor': 'error',
  'no-class-assign': 'error',
  'no-const-assign': 'error',
  'no-dupe-args': 'error',
  'no-dupe-class-members': 'error',
  'no-dupe-keys': 'error',
  'no-duplicate-case': 'error',
  'no-eval': 'error',
  'no-ex-assign': 'error',
  'no-func-assign': 'error',
  'no-implied-eval': 'error',
  'no-invalid-regexp': 'error',
  'no-new-func': 'error',
  'no-setter-return': 'error',
  'no-unreachable': 'error',
  'no-unsafe-finally': 'error',
  'no-unsafe-optional-chaining': 'error',
  'use-isnan': 'error',
  'valid-typeof': 'error'
};

export default [
  {
    files: ['*.js', 'src/**/*.js', 'scripts/*.js', 'bin/*.js', 'test/*.js', 'e2e/*.cjs'],
    languageOptions: { ecmaVersion: 2024, sourceType: 'commonjs' },
    rules
  },
  {
    files: ['src/**/*.js', 'server.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'commonjs',
      globals: Object.fromEntries(
        '__dirname __filename Buffer process console setTimeout clearTimeout setInterval clearInterval setImmediate clearImmediate URL URLSearchParams AbortSignal AbortController fetch Response Request Headers TextDecoder TextEncoder ReadableStream structuredClone queueMicrotask global globalThis'
          .split(' ')
          .map(n => [n, 'readonly'])
      )
    },
    rules: { ...rules, 'no-undef': 'error' }
  },
  {
    files: ['public/**/*.mjs'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: Object.fromEntries(
        'alert CustomEvent document window location history navigator console setTimeout clearTimeout setInterval clearInterval requestAnimationFrame cancelAnimationFrame WebSocket Terminal FitAddon URL URLSearchParams FormData Option Event ResizeObserver Blob btoa atob fetch TextDecoder TextEncoder AbortController AbortSignal FileReader'
          .split(' ')
          .map(n => [n, 'readonly'])
      )
    },
    rules: { ...rules, 'no-undef': 'error' }
  }
];
