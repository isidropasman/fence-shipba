import { cookies } from "next/headers";
import { type ApiFailure, cpList } from "./cp";
import { getEnv } from "./env";
import type { Application } from "./types";

export const APP_COOKIE = "immune_app";

export interface AppContext {
  applications: Application[];
  current: Application | null;
  failure: ApiFailure | null;
}

export async function getAppContext(): Promise<AppContext> {
  const res = await cpList<Application>("/v1/applications");
  if (!res.ok) return { applications: [], current: null, failure: res.error };
  const selected = (await cookies()).get(APP_COOKIE)?.value ?? getEnv().defaultApplicationId;
  const current = res.value.find((a) => a.id === selected) ?? res.value[0] ?? null;
  return { applications: res.value, current, failure: null };
}
