import { defineConfig, configDefaults } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// base must match the GitHub Pages project subpath:
// https://systemslibrarian.github.io/crypto-lab-masked-core/
export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'masked-core-python-kit.zip', prefix: 'masked-core-python-kit' }),
  ],
  base: '/crypto-lab-masked-core/',
  // The shared Challenge component is ES2022 code.
  build: { target: 'es2022' },
  test: {
    // Colocated unit tests only; the Playwright specs in e2e/ are not Vitest specs
    // and get collected as empty suites if they are not excluded here.
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
    // Several tests stream many thousands of traces. On a busy machine that takes longer than the
    // default 5 seconds, and a time limit says nothing about whether the result is right.
    testTimeout: 60_000,
  },
});
