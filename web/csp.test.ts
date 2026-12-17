import { describe, expect, it } from "vitest";
import { connectSrc } from "./csp";

describe("connectSrc", () => {
  it("is the page origin alone for the server and Windows builds", () => {
    expect(connectSrc({})).toEqual(["self"]);
    expect(connectSrc({ LUMARACK_DESKTOP_WS: "" })).toEqual(["self"]);
    expect(connectSrc({ LUMARACK_DESKTOP_WS: "0" })).toEqual(["self"]);
    expect(connectSrc({ LUMARACK_DESKTOP_WS: "true" })).toEqual(["self"]);
  });

  it("adds only the loopback WebSocket for the macOS and Linux desktop builds", () => {
    expect(connectSrc({ LUMARACK_DESKTOP_WS: "1" })).toEqual([
      "self",
      "ws://127.0.0.1:*",
    ]);
  });
});
