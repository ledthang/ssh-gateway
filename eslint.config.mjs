// Focus on runtime hazards; leave formatting to the existing style.
const rules = {
  "constructor-super": "error",
  "getter-return": "error",
  "no-async-promise-executor": "error",
  "no-class-assign": "error",
  "no-const-assign": "error",
  "no-dupe-args": "error",
  "no-dupe-class-members": "error",
  "no-dupe-keys": "error",
  "no-duplicate-case": "error",
  "no-eval": "error",
  "no-ex-assign": "error",
  "no-func-assign": "error",
  "no-implied-eval": "error",
  "no-invalid-regexp": "error",
  "no-new-func": "error",
  "no-setter-return": "error",
  "no-unreachable": "error",
  "no-unsafe-finally": "error",
  "no-unsafe-optional-chaining": "error",
  "use-isnan": "error",
  "valid-typeof": "error"
};

export default [
  {
    files: ["*.js", "src/**/*.js", "scripts/*.js", "bin/*.js", "test/*.js", "e2e/*.cjs"],
    languageOptions: { ecmaVersion: 2024, sourceType: "commonjs" },
    rules
  },
  {
    files: ["public/**/*.mjs"],
    languageOptions: { ecmaVersion: 2024, sourceType: "module" },
    rules
  }
];
