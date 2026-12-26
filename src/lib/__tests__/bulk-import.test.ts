import { describe, it, expect } from "vitest";
import { existingUserError } from "../bulk-import";

// RQD-737: schools, colleges and universities share this import, so the message must not name one of them.
describe("existingUserError", () => {
  it("uses a neutral word for an existing member of the organization", () => {
    expect(existingUserError(true)).toBe("Already a member of this organization");
  });

  it("says the user already exists when they belong to another organization", () => {
    expect(existingUserError(false)).toBe("User already exists");
  });
});
