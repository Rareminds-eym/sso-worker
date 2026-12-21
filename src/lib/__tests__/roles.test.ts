import { describe, it, expect } from "vitest";
import { resolveEffectivePermissions, resolveEffectiveRoles } from "../roles";

describe("resolveEffectiveRoles (fail-closed)", () => {
  it("returns authoritative claims roles if present", () => {
    expect(resolveEffectiveRoles({ claims: { roles: ["admin", "editor"] } })).toEqual(["admin", "editor"]);
  });

  it("returns [] when claims are missing or null — no metadata/default fallback", () => {
    expect(resolveEffectiveRoles({ claims: null })).toEqual([]);
    expect(resolveEffectiveRoles({ claims: undefined })).toEqual([]);
    expect(resolveEffectiveRoles({})).toEqual([]);
  });

  it("returns [] when claims roles are empty", () => {
    expect(resolveEffectiveRoles({ claims: { roles: [] } })).toEqual([]);
  });

  it("drops non-string entries", () => {
    expect(resolveEffectiveRoles({ claims: { roles: ["admin", 7 as never] } })).toEqual(["admin"]);
  });
});

describe("resolveEffectivePermissions (fail-closed)", () => {
  it("returns authoritative claims permissions if present", () => {
    expect(
      resolveEffectivePermissions({ claims: { permissions: ["member.invite"] } }),
    ).toEqual(["member.invite"]);
  });

  it("returns [] before the permissions claim exists (old tokens / unapplied migration)", () => {
    expect(resolveEffectivePermissions({ claims: {} })).toEqual([]);
    expect(resolveEffectivePermissions({ claims: null })).toEqual([]);
    expect(resolveEffectivePermissions({})).toEqual([]);
  });
});
