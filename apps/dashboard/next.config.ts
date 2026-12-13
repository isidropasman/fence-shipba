import path from "node:path";
import type { NextConfig } from "next";

const config: NextConfig = {
  transpilePackages: ["@immune/shared-types", "@immune/policy-schema"],
  turbopack: { root: path.join(import.meta.dirname, "..", "..") },
  devIndicators: false,
};

export default config;
