import { store } from "../../../lib/storage";

export async function PUT(request: Request) {
  await store(request);
  return new Response(null, { status: 201 });
}

export async function POST(request: Request) {
  const raw = await request.text();
  return Response.json({ bytes: raw.length });
}
