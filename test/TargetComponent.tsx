/**
 * test/TargetComponent.tsx
 *
 * Deliberately leaky React component used as the agent's audit target.
 *
 * The bug: a window resize listener is registered inside useEffect but
 * the effect returns nothing, so the listener is never removed when the
 * component unmounts. In a long-running SPA this handler accumulates with
 * every mount, causing the closure and all referenced variables to be
 * retained in memory indefinitely.
 *
 * Do NOT fix this file. Its broken state is intentional so the Vibe-Audit
 * agent can demonstrate detection and remediation.
 */

import { useEffect, useState } from "react";

interface DashboardProps {
  title: string;
}

export function Dashboard({ title }: DashboardProps) {
  const [windowWidth, setWindowWidth] = useState<number>(window.innerWidth);

  useEffect(() => {
    // MEMORY LEAK: addEventListener with no cleanup.
    // The handler is never removed when this component unmounts,
    // so each mount adds another listener to window.
    window.addEventListener("resize", () => {
      setWindowWidth(window.innerWidth);
    });

    // BUG: no return statement here.
    // A correct implementation would return:
    //   return () => { window.removeEventListener("resize", handler); };
  }, []);

  return (
    <div className="dashboard">
      <h1>{title}</h1>
      <p>Current window width: {windowWidth}px</p>
    </div>
  );
}
