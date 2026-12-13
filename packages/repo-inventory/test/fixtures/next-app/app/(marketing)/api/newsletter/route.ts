export async function POST(request: Request) {
  const form = await request.formData();
  return Response.json({ email: form.get("email"), source: form.get("source") });
}
