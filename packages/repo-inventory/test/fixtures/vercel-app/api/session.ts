import { getServerSession } from "../lib/session";

export async function GET(request: Request) {
  const session = await getServerSession(request);
  return Response.json({ user: session?.user ?? null });
}

export async function POST(request: Request) {
  const { email } = await request.json();
  return Response.json({ email });
}
