// src/App.tsx

import { AuthProvider } from "./auth/authProvider";
import { AppShell } from "./components/layout/AppShell";
import "./index.css";

export function App() {
  return (
    <AuthProvider>
      <AppShell />
    </AuthProvider>
  );
}
