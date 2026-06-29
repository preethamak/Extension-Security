import type { Metadata } from "next";
import type { ReactNode } from "react";
import Link from "next/link";
import { Providers } from "./providers";
import "./globals.css";

export const metadata: Metadata = {
  title: "IDE Extension Security",
  description: "Evidence-first scanner for VS Code-compatible and JetBrains extensions."
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <Providers>
          <div className="appShell">
            <aside className="sideNav">
              <Link href="/" className="brand">IDE Shield</Link>
              <nav>
                <Link href="/">Dashboard</Link>
                <Link href="/scan">Scan</Link>
                <Link href="/extensions">Extensions</Link>
                <Link href="/metrics">Metrics</Link>
              </nav>
            </aside>
            <div className="appMain">{children}</div>
          </div>
        </Providers>
      </body>
    </html>
  );
}
