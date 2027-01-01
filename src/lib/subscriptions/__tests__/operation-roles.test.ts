import { describe, expect, it } from "vitest";
import { buildOperationRoles } from "../operation-roles";

describe("buildOperationRoles", () => {
  it("groups subscription rows by operation, dedupes roles, strips the prefix", () => {
    expect(buildOperationRoles([
      { permission_key: "subscription.read", role_id: { name: "owner" } },
      { permission_key: "subscription.read", role_id: { name: "owner" } },
      { permission_key: "subscription.read", role_id: { name: "college_admin" } },
      { permission_key: "subscription.renew", role_id: { name: "owner" } },
    ])).toEqual({ read: ["owner", "college_admin"], renew: ["owner"] });
  });

  it("ignores non-subscription keys and malformed rows (fail-closed)", () => {
    expect(buildOperationRoles([
      { permission_key: "member.invite", role_id: { name: "owner" } },
      { permission_key: "subscription.read", role_id: null },
      { permission_key: "subscription.read", role_id: { name: "" } },
      { permission_key: 42 as never, role_id: { name: "owner" } },
      null as never,
    ])).toEqual({});
  });

  it("accepts a bare role name string and tolerates nullish input", () => {
    expect(buildOperationRoles([{ permission_key: "subscription.cancel", role_id: "owner" }]))
      .toEqual({ cancel: ["owner"] });
    expect(buildOperationRoles(null)).toEqual({});
    expect(buildOperationRoles(undefined)).toEqual({});
  });
});
