export default function Loading() {
  return (
    <div className="stack" aria-busy="true" aria-label="Loading">
      <div className="skeleton" style={{ width: 180, height: 22 }} />
      <div className="skeleton" style={{ width: 420 }} />
      <div className="skeleton" style={{ height: 72, marginTop: 20 }} />
      <div className="skeleton" style={{ height: 220 }} />
    </div>
  );
}
