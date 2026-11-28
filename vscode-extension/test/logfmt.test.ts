import { describe, expect, it } from "vitest";
import { isWhen, logfmt } from "../src/logfmt";

describe("logfmt", () => {
  it("reads kind, fields and rid from a tool_done line", () => {
    const p = logfmt("tool_done rid=732aa0b32da8 email=o@x name=goal_milestone outcome=ok ms=812");
    expect(p.kind).toBe("tool_done");
    expect(p.fields).toMatchObject({ rid: "732aa0b32da8", name: "goal_milestone", outcome: "ok", ms: "812" });
    expect(p.rid).toBe("732aa0b32da8");
  });
  it("keeps spaces in an unquoted title up to the next key", () => {
    const p = logfmt("approval granted rid=ab12cd34ef56 email=o@x title=Run Python in the sandbox subject=run_python sha=0123456789ab record=APR-1 source=api");
    expect(p.kind).toBe("approval granted");
    expect(p.fields["title"]).toBe("Run Python in the sandbox");
    expect(p.fields["record"]).toBe("APR-1");
  });
  it("unquotes repr-quoted values", () => {
    const p = logfmt("verdict rid=732aa0b32da8 claim=c0 verdict=proved predicate=cvss rule='something on file supports the claim' derived_by=- sources=S3 threat_lookup(…)");
    expect(p.fields["rule"]).toBe("something on file supports the claim");
    expect(p.fields["sources"]).toBe("S3 threat_lookup(…)");
  });
  it("finds a rid in the line when it is not a field", () => {
    expect(logfmt("the turn (rid=abcdef123456) ended").rid).toBe("abcdef123456");
    expect(logfmt("nothing here").rid).toBeNull();
    expect(logfmt("rid=ZZ").rid).toBeNull();
  });
  it("accepts relative and ISO windows", () => {
    expect(isWhen("15m")).toBe(true);
    expect(isWhen("3d")).toBe(true);
    expect(isWhen("2026-11-02T00:00:00Z")).toBe(true);
    expect(isWhen("yesterday")).toBe(false);
  });
});
