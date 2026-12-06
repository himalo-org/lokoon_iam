import type { Metadata } from "next";
import "./globals.css";
import { AdminShell } from "@/components/admin-shell";
import { Providers } from "@/components/providers";

export const metadata: Metadata = {
  title: "Lokoon IAM Admin Console",
  description: "Enterprise identity, RBAC/ABAC, organization, client, and audit administration.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Providers>
          <AdminShell>{children}</AdminShell>
        </Providers>
      </body>
    </html>
  );
}
