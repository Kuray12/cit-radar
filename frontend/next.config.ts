import type { NextConfig } from "next";

const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  devIndicators: false,
  // In production Nginx routes /api. This rewrite is only used by `next dev`.
  async rewrites() {
    const api = process.env.CITRADAR_DEV_API;
    return api ? [{ source: "/api/:path*", destination: `${api}/api/:path*` }] : [];
  },
};

export default config;
