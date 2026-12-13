import path from "node:path";
import type { NextConfig } from "next";

const config: NextConfig = {
  transpilePackages: ["@fence/shared-types", "@fence/policy-schema"],
  turbopack: { root: path.join(import.meta.dirname, "..", "..") },
  devIndicators: false,
};

export default config;
