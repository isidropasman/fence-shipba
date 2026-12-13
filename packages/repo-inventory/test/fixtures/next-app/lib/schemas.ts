import { z } from "zod";

export const UpdateUser = z.object({ name: z.string(), locale: z.string().optional() }).strict();
