import js from '@eslint/js'
import globals from 'globals'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import tseslint from 'typescript-eslint'
import { defineConfig, globalIgnores } from 'eslint/config'

export default defineConfig([
  globalIgnores(['dist']),
  {
    files: ['**/*.{ts,tsx}'],
    extends: [
      js.configs.recommended,
      tseslint.configs.recommended,
      reactHooks.configs.flat.recommended,
      reactRefresh.configs.vite,
    ],
    languageOptions: {
      ecmaVersion: 2020,
      globals: globals.browser,
    },
    rules: {
      // API responses are typed loosely (`any`) across the UI (hundreds of uses); typing them is ongoing work.
      // Kept visible as a warning so `npm run lint` can gate CI on errors without hiding new uses.
      '@typescript-eslint/no-explicit-any': 'warn',
      // The pages load their data in mount effects (`useEffect(() => { load() }, [])`, the loader sets loading /
      // error state). The React Compiler rule flags that pattern; moving every page to a data-fetching library is
      // out of scope, so it stays a warning.
      'react-hooks/set-state-in-effect': 'warn',
    },
  },
])
