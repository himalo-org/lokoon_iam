import type { Metadata } from "next";
import "./globals.css";
import { PortalShell } from "@/components/portal-shell";
import { Providers } from "@/components/providers";

export const metadata: Metadata = {
  title: "Lokoon Account Portal",
  description: "Self-service identity, security, MFA, sessions, and privacy portal for Lokoon.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Providers>
          <PortalShell>{children}</PortalShell>
        </Providers>
      </body>
    </html>
  );
}
