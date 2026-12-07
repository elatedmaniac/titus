// Renders a View (src/view.ts). No state, no effects, no fetch: everything shown comes from
// the view model, and every sentence from src/copy.ts.

import type { ReactNode } from "react";
import { copy } from "./copy";
import type { SetupView, View } from "./view";

/** Text with `backtick` spans as <code>. */
function Rich({ text }: { text: string }) {
  return <>{text.split("`").map((part, i) => (i % 2 === 1 ? <code key={i}>{part}</code> : part))}</>;
}

function Step({ title, done, muted, children }: { title: string; done?: boolean; muted?: boolean; children: ReactNode }) {
  return (
    <li className={"step" + (done ? " done" : "") + (muted ? " waiting" : "")}>
      <h2>{title}</h2>
      {children}
    </li>
  );
}

function Setup({ view, onLink }: { view: SetupView; onLink: () => void }) {
  const { connect, data, discord } = view;
  return (
    <>
      <p className={view.complete ? "lead complete" : "lead"}>{view.lead}</p>

      <section className="card who" aria-labelledby="who-h">
        <h2 id="who-h">{copy.who.heading}</h2>
        <dl>
          {view.who.map((row) => (
            <div key={row.label}>
              <dt>{row.label}</dt>
              <dd>{row.value}</dd>
            </div>
          ))}
        </dl>
      </section>

      <ol className="steps">
        <Step title={connect.title} done={connect.done}>
          {connect.doneText !== null && <p className="ok state">{connect.doneText}</p>}
          {connect.account !== null && <p><Rich text={connect.account} /></p>}
          {connect.button !== null && (
            <button type="button" className="action primary" disabled={connect.button.disabled} onClick={onLink}>
              {connect.button.label}
            </button>
          )}
          {/* Always in the page, so a screen reader announces a message when one arrives. */}
          <p className={connect.statusIsError ? "status bad" : "status muted"} role="status" aria-live="polite">{connect.status}</p>
          {connect.notes.length > 0 && (
            <>
              <p className="label">{copy.connect.notesHeading}</p>
              <ul className="notes">
                {connect.notes.map((note) => <li key={note}>{note}</li>)}
              </ul>
            </>
          )}
          {connect.shares !== null && <p className="muted">{connect.shares}</p>}
          {connect.unlink !== null && (
            <>
              <a className="action secondary" href={connect.unlink.href} rel="noreferrer">{connect.unlink.label}</a>
              <p className="muted hint">{connect.unlink.note}</p>
            </>
          )}
        </Step>

        {data !== null && (
          <Step title={data.title} muted={!data.enabled}>
            <p>{data.note}</p>
            {data.enabled
              ? <a className="action secondary" href={data.href} rel="noreferrer">{data.label}</a>
              : <button type="button" className="action secondary" disabled>{data.label}</button>}
            {data.hint !== null && <p className="muted hint">{data.hint}</p>}
          </Step>
        )}

        <Step title={discord.title} muted={!view.complete}>
          <p>{discord.text}</p>
          {discord.tickets !== null && (
            <>
              <p>{discord.tickets.note}</p>
              <a className="action secondary" href={discord.tickets.href} rel="noreferrer">{discord.tickets.label}</a>
            </>
          )}
        </Step>
      </ol>

      <p className="muted expiry">{view.expiry}</p>
    </>
  );
}

export function Page({ view, onLink, onRetry }: { view: View; onLink: () => void; onRetry: () => void }) {
  return (
    <main>
      <header>
        <h1>{copy.title}</h1>
      </header>

      {view.kind === "loading" && <p className="muted" role="status">{copy.loading}</p>}

      {view.kind === "ended" && (
        <section className="card" aria-labelledby="ended-h">
          <h2 id="ended-h">{copy.ended.title}</h2>
          <p>{copy.ended.why}</p>
          <p><Rich text={copy.ended.next} /></p>
        </section>
      )}

      {view.kind === "unreachable" && (
        <section className="card">
          <p className="status bad" role="status" aria-live="polite">{view.message}</p>
          <button type="button" className="action primary" onClick={onRetry}>{copy.retry}</button>
        </section>
      )}

      {view.kind === "setup" && <Setup view={view} onLink={onLink} />}
    </main>
  );
}
