import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  envDir: false,
  plugins: [react()],
  server: {fs: {strict:true,deny:['**/.env*','**/.git/**','**/.local-access*','**/data/**','**/backups/**','**/*.sqlite*','**/*.db','**/*.pem','**/*.key','**/*.md','**/server/**','**/scripts/**','**/deploy/**','**/docs/**','**/tests/**']}},
  build: { sourcemap: false },
});
