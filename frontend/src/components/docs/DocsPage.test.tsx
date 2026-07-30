import { describe, it, expect } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { LazyMotion, domAnimation } from "motion/react";
import { DocsPage } from "./DocsPage";

function renderDocs() {
  return render(
    <LazyMotion features={domAnimation}>
      <DocsPage />
    </LazyMotion>,
  );
}

describe("DocsPage", () => {
  it("renders the page header and a table of contents", () => {
    renderDocs();
    expect(
      screen.getByRole("heading", { name: /how it works/i }),
    ).toBeInTheDocument();

    const nav = screen.getByRole("navigation");
    expect(within(nav).getByRole("button", { name: /overview/i })).toBeInTheDocument();
    expect(within(nav).getByRole("button", { name: /architecture/i })).toBeInTheDocument();
  });

  it("filters the table of contents as the user searches", async () => {
    renderDocs();
    const nav = screen.getByRole("navigation");
    const search = screen.getByPlaceholderText(/search the docs/i);

    await userEvent.type(search, "architecture");
    expect(within(nav).getByRole("button", { name: /architecture/i })).toBeInTheDocument();
    expect(within(nav).queryByRole("button", { name: /^overview$/i })).not.toBeInTheDocument();

    await userEvent.clear(search);
    await userEvent.type(search, "zzznomatch");
    expect(within(nav).getByText(/no sections match/i)).toBeInTheDocument();
  });
});
