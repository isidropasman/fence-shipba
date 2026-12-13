import { withAuth } from "../../../../lib/guards";

export const GET = withAuth(async (request) => {
  return new Response(request.nextUrl.searchParams.get("download"));
});
