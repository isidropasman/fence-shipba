import { DemoConsole } from "@/components/demo-console";
import { PageHeader } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { getEnv } from "@/lib/env";

export const metadata = { title: "Demo" };

export default async function DemoPage() {
  const ctx = await getAppContext();
  const env = getEnv();
  return (
    <>
      <PageHeader
        title="Same application, same attack, with and without Immune"
        sub="Two instances of one synthetic invoicing app run locally from the same code. Every button sends the identical scenario to both. All data is synthetic and every test targets only these two local instances."
      />
      <DemoConsole
        applicationId={ctx.current?.id ?? env.defaultApplicationId}
        controlPlaneError={ctx.failure ? ctx.failure.message : null}
        unprotected={{ appUrl: env.demoUnprotectedUrl, controlUrl: env.demoUnprotectedControlUrl }}
        protectedApp={{ appUrl: env.demoProtectedUrl, controlUrl: env.demoProtectedControlUrl }}
      />
    </>
  );
}
