import { getServerSession } from "next-auth";
import { NextResponse } from "next/server";
import { UpdateUser } from "../../../../lib/schemas";

export async function GET(request: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession();
  if (!session) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  const { searchParams } = new URL(request.url);
  return NextResponse.json({ id: params.id, expand: searchParams.get("expand") });
}

export async function PATCH(request: Request) {
  const session = await getServerSession();
  if (!session) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  const input = UpdateUser.parse(await request.json());
  return NextResponse.json(input);
}

export const DELETE = async () => {
  return new Response(null, { status: 204 });
};
