import Link from "next/link";

export default function NotFound() {
  return (
    <div className="empty">
      <h3>Not found</h3>
      <p>This resource does not exist in your organization, or it was removed.</p>
      <Link className="btn sm" href="/">Back to overview</Link>
    </div>
  );
}
