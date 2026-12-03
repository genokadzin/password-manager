import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Passwords",
  description: "Your own password manager and 2FA codes.",
  robots: { index: false, follow: false },
};
export const viewport: Viewport = { width: "device-width", initialScale: 1, themeColor: "#181818" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: `try{if(localStorage.getItem("pm-theme")==="light")document.documentElement.setAttribute("data-theme","light")}catch(e){}` }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
