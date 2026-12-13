"use client";

export default function ErrorBoundary({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <div className="callout danger" role="alert">
      <h4>This view failed to render</h4>
      <p>{error.message || "Unexpected error."}{error.digest ? <span className="mono faint"> · {error.digest}</span> : null}</p>
      <div>
        <button type="button" className="btn sm" onClick={reset}>Retry</button>
      </div>
    </div>
  );
}
