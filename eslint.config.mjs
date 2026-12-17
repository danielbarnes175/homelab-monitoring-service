export default [
  {
    files: ['app/**/*.mjs', 'test/*.mjs'],
    languageOptions: {
      globals: Object.fromEntries(
        [
          'URL',
          'URLSearchParams',
          'process',
          'console',
          'fetch',
          'AbortSignal',
          'Buffer',
          'document',
          'window',
          'history',
          'location',
          'DOMParser',
          'CSS',
          'FormData',
          'setTimeout',
          'clearTimeout',
          'AbortController',
          'HTMLElement',
        ].map((name) => [name, 'readonly']),
      ),
    },
    rules: {
      'no-shadow': 'error',
      'no-undef': 'error',
      'no-unused-vars': 'error',
      'no-empty': 'error',
      'no-dupe-keys': 'error',
      'no-unreachable': 'error',
      'no-const-assign': 'error',
    },
  },
];
