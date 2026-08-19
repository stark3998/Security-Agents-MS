// src/App.tsx

import { LazyMotion, MotionConfig, domAnimation } from "motion/react";
import { AuthProvider } from "./auth/authProvider";
import { AppShell } from "./components/layout/AppShell";
import { ErrorProvider } from "./context/ErrorContext";
import { ProjectProvider } from "./context/ProjectProvider";
import { ThemeProvider } from "./theme/ThemeProvider";
import "./index.css";

export function App() {
  return (
    <ThemeProvider>
      {/*
        LazyMotion + domAnimation loads only the DOM animation feature set and lets
        us use lightweight `m.*` components. `strict` forbids the heavier `motion.*`.
        MotionConfig reducedMotion="user" honors prefers-reduced-motion globally.
      */}
      <LazyMotion features={domAnimation} strict>
        <MotionConfig reducedMotion="user">
          <AuthProvider>
            <ProjectProvider>
              <ErrorProvider>
                <AppShell />
              </ErrorProvider>
            </ProjectProvider>
          </AuthProvider>
        </MotionConfig>
      </LazyMotion>
    </ThemeProvider>
  );
}
