// src/components/chat/Markdown.tsx

import { memo } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";

/**
 * Module-level components map — stable identity across renders so react-markdown
 * doesn't rebuild its renderer on every streamed token. All colors are token-based
 * so tables/code/links look correct in both light and dark themes.
 */
const markdownComponents: Components = {
  h1: ({ ...props }) => (
    <h1 className="mb-2 mt-1 text-lg font-semibold text-fg" {...props} />
  ),
  h2: ({ ...props }) => (
    <h2 className="mb-2 mt-3 text-base font-semibold text-fg" {...props} />
  ),
  h3: ({ ...props }) => (
    <h3 className="mb-1.5 mt-3 text-sm font-semibold text-fg" {...props} />
  ),
  p: ({ ...props }) => <p className="my-2 leading-relaxed first:mt-0 last:mb-0" {...props} />,
  ul: ({ ...props }) => (
    <ul className="my-2 list-disc space-y-1 pl-5 marker:text-muted" {...props} />
  ),
  ol: ({ ...props }) => (
    <ol className="my-2 list-decimal space-y-1 pl-5 marker:text-muted" {...props} />
  ),
  li: ({ ...props }) => <li className="leading-relaxed" {...props} />,
  a: ({ ...props }) => (
    <a
      className="font-medium text-primary underline decoration-primary/40 underline-offset-2 hover:decoration-primary"
      target="_blank"
      rel="noreferrer noopener"
      {...props}
    />
  ),
  strong: ({ ...props }) => <strong className="font-semibold text-fg" {...props} />,
  blockquote: ({ ...props }) => (
    <blockquote
      className="my-2 border-l-2 border-primary/50 pl-3 italic text-muted"
      {...props}
    />
  ),
  hr: ({ ...props }) => <hr className="my-3 border-border" {...props} />,
  table: ({ ...props }) => (
    <div className="my-3 overflow-x-auto rounded-lg border border-border">
      <table className="w-full border-collapse text-xs" {...props} />
    </div>
  ),
  thead: ({ ...props }) => <thead className="bg-surface-2" {...props} />,
  th: ({ ...props }) => (
    <th
      className="border-b border-border px-2.5 py-1.5 text-left font-semibold text-fg"
      {...props}
    />
  ),
  td: ({ ...props }) => (
    <td className="border-b border-border/60 px-2.5 py-1.5 align-top text-fg/90" {...props} />
  ),
  tr: ({ ...props }) => <tr className="last:[&>td]:border-b-0" {...props} />,
  code: ({ className, children, ...props }) => {
    const isBlock = typeof className === "string" && className.includes("language-");
    if (isBlock) {
      return (
        <code
          className="block whitespace-pre font-mono text-xs leading-relaxed text-fg"
          {...props}
        >
          {children}
        </code>
      );
    }
    return (
      <code
        className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[0.85em] text-primary"
        {...props}
      >
        {children}
      </code>
    );
  },
  pre: ({ ...props }) => (
    <pre
      className="my-2 overflow-x-auto rounded-lg border border-border bg-surface-2 p-3"
      {...props}
    />
  ),
};

const remarkPlugins = [remarkGfm];

interface Props {
  content: string;
}

/**
 * Memoized markdown renderer. Re-renders only when `content` changes, and reuses
 * the stable component map above — keeps streamed re-parsing as cheap as possible.
 */
export const Markdown = memo(function Markdown({ content }: Props) {
  return (
    <ReactMarkdown remarkPlugins={remarkPlugins} components={markdownComponents}>
      {content}
    </ReactMarkdown>
  );
});
