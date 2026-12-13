// `params` is an object in Next 14 and a promise in Next 15: awaiting covers both.
export async function GET(_request, context) {
  const { slug } = await context.params;
  return Response.json({ handler: "account", slug });
}
