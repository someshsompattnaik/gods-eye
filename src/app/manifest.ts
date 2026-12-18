import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "GOD'S Eye — Threat Intelligence & CVE Monitor",
    short_name: "GOD'S Eye",
    description:
      "Monitor daily critical CVEs, CISA KEV advisories, threat feeds, and IP triage on mobile and desktop.",
    start_url: "/console",
    display: "standalone",
    background_color: "#050912",
    theme_color: "#050912",
    icons: [
      {
        src: "/icon.svg",
        sizes: "any",
        type: "image/svg+xml",
      },
    ],
  };
}
