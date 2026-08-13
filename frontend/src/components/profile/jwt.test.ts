// src/components/profile/jwt.test.ts

import { describe, it, expect } from "vitest";
import { decodeJwt, formatTimestamp } from "./jwt";

function encodeJwt(header: object, payload: object): string {
  const part = (obj: object) =>
    btoa(JSON.stringify(obj)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${part(header)}.${part(payload)}.signature`;
}

describe("decodeJwt", () => {
  it("decodes a well-formed token into header and payload", () => {
    const token = encodeJwt({ alg: "RS256", typ: "JWT" }, { oid: "abc-123", exp: 1700000000 });
    expect(decodeJwt(token)).toEqual({
      header: { alg: "RS256", typ: "JWT" },
      payload: { oid: "abc-123", exp: 1700000000 },
    });
  });

  it("returns null for a token that isn't three dot-separated parts", () => {
    expect(decodeJwt("not-a-jwt")).toBeNull();
    expect(decodeJwt("only.two")).toBeNull();
  });

  it("returns null when a segment isn't valid base64url JSON", () => {
    expect(decodeJwt("not-base64!.also-not-base64!.sig")).toBeNull();
  });

  it("returns null for an empty string", () => {
    expect(decodeJwt("")).toBeNull();
  });
});

describe("formatTimestamp", () => {
  it("formats a numeric epoch-seconds claim as a locale date string", () => {
    const result = formatTimestamp(1700000000);
    expect(result).not.toBe("N/A");
    expect(typeof result).toBe("string");
  });

  it("returns N/A for non-numeric input", () => {
    expect(formatTimestamp(undefined)).toBe("N/A");
    expect(formatTimestamp("nope")).toBe("N/A");
    expect(formatTimestamp(null)).toBe("N/A");
  });
});
