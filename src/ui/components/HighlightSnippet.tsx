interface HighlightSnippetProps {
  text: string;
  highlight?: string;
}

/**
 * Safely highlights matched suspicious tokens using React text nodes + <mark>
 * without any innerHTML or HTML string interpolation.
 */
export function HighlightSnippet({ text, highlight }: HighlightSnippetProps) {
  const needle = highlight?.trim();
  if (!needle || needle.length < 2) {
    return <>{text}</>;
  }

  const lowerText = text.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  const idx = lowerText.indexOf(lowerNeedle);
  if (idx === -1) {
    return <>{text}</>;
  }

  const before = text.slice(0, idx);
  const match = text.slice(idx, idx + needle.length);
  const after = text.slice(idx + needle.length);

  return (
    <>
      {before}
      <mark className="payload-mark">{match}</mark>
      {after}
    </>
  );
}
