import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The port is fixed because it is part of the redirect URI registered in PingOne.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
});
