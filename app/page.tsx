"use client";

import { useEffect, useState } from "react";
import AuthGate from "@/components/auth/AuthGate";
import Shell, { parseHash, type Route } from "@/components/shell/Shell";
import Passwords from "@/components/passwords/Passwords";
import TwoFA from "@/components/twofa/TwoFA";

export default function Home() {
  const [route, setRoute] = useState<Route>({ tool: "passwords", section: "vault" });
  useEffect(() => {
    const read = () => setRoute(parseHash(location.hash));
    read();
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);
  return (
    <AuthGate>
      <Shell route={route}>{route.tool === "twofa" ? <TwoFA /> : <Passwords section={route.section} item={route.item} />}</Shell>
    </AuthGate>
  );
}
