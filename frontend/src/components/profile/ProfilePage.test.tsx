// src/components/profile/ProfilePage.test.tsx

import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";

// Force the LOCAL_MODE branch. isLocal has no MSAL import, so mocking it here
// is enough to verify the placeholder renders without ever touching
// @azure/msal-react (which would throw if called outside an MsalProvider).
vi.mock("../../auth/isLocal", () => ({ isLocal: true }));

describe("ProfilePage (LOCAL_MODE)", () => {
  it("renders the local-mode placeholder without throwing", async () => {
    const { ProfilePage } = await import("./ProfilePage");
    expect(() => render(<ProfilePage />)).not.toThrow();
    expect(screen.getByRole("heading", { name: /local dev mode/i })).toBeInTheDocument();
    expect(screen.getByText(/nothing to decode/i)).toBeInTheDocument();
  });

  it("does not render MSAL-dependent content", async () => {
    const { ProfilePage } = await import("./ProfilePage");
    render(<ProfilePage />);
    expect(screen.queryByText(/refresh tokens/i)).not.toBeInTheDocument();
  });
});
