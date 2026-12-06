// The page's only state and effects: load the session, keep it fresh while the person is away
// signing in, and ask for the sign-in link. What to show is decided in view.ts.

import { useCallback, useEffect, useRef, useState } from "react";
import { failureOf, getSession, requestLink } from "./api";
import { Page } from "./components";
import { IDLE, nextLoad, viewModel, type LinkStatus, type Load } from "./view";

const POLL_MS = 15_000;

export function App() {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [link, setLink] = useState<LinkStatus>(IDLE);
  const fetching = useRef(false);

  const refresh = useCallback(async () => {
    if (fetching.current) return;
    fetching.current = true;
    try {
      const session = await getSession();
      setLoad((prev) => nextLoad(prev, { session }));
    } catch (e) {
      const failure = failureOf(e);
      setLoad((prev) => nextLoad(prev, { failure }));
    } finally {
      fetching.current = false;
    }
  }, []);

  // First load, and again whenever the person comes back to the tab (from the sign-in tab, or
  // with the back button: a page restored from the back/forward cache fires pageshow).
  useEffect(() => {
    const back = () => {
      if (document.visibilityState !== "visible") return;
      setLink((l) => (l.kind === "redirecting" ? IDLE : l));
      void refresh();
    };
    void refresh();
    window.addEventListener("focus", back);
    window.addEventListener("pageshow", back);
    document.addEventListener("visibilitychange", back);
    return () => {
      window.removeEventListener("focus", back);
      window.removeEventListener("pageshow", back);
      document.removeEventListener("visibilitychange", back);
    };
  }, [refresh]);

  // While the account is not linked yet and the tab is showing, ask again every 15 seconds.
  const invited = load.kind === "ready" && load.session.state === "invited";
  useEffect(() => {
    if (!invited) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, POLL_MS);
    return () => window.clearInterval(timer);
  }, [invited, refresh]);

  const onLink = useCallback(async () => {
    setLink({ kind: "pending" });
    try {
      const { url } = await requestLink();
      setLink({ kind: "redirecting" });
      window.location.assign(url);
    } catch (e) {
      setLink({ kind: "failed", failure: failureOf(e) });
    }
  }, []);

  const onRetry = useCallback(() => {
    setLoad({ kind: "loading" });
    void refresh();
  }, [refresh]);

  return <Page view={viewModel(load, link)} onLink={() => void onLink()} onRetry={onRetry} />;
}
