import Link from "next/link";
import type { AppContext } from "@/lib/app-context";
import { Empty, Failure } from "./ui";

export function NeedApp({ ctx }: { ctx: AppContext }) {
  if (ctx.failure) return <Failure failure={ctx.failure} what="applications" />;
  return (
    <Empty title="No application yet" action={<Link className="btn sm primary" href="/applications">Add an application</Link>}>
      Register an application to get an install command for the runtime agent. Nothing is shown here until an application exists.
    </Empty>
  );
}
