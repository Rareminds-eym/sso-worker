/**
 * SSO createInvite authorization: member.invite for every invite, the educator-role gate
 * (user-decisions 3, design AC24), and the admin/platform-role escalation gates.
 * The caller's roles and permissions are read from get_jwt_claims, never from the token.
 */
import { describe, expect, it, vi } from "vitest";
import { PLATFORM_ORG_ID } from "../lib/constants";
import type { CorrelationId } from "../rpc/contracts";
import { createPreservedWorkflowAuthority } from "../rpc/preserved-workflows";
import type { AccessTokenPayload } from "../types";
import {
    FakeInviteDb, makeCtx, makeDependencies, makeEnv, ORG_ID, seedInvite,
} from "./mocks/invite-fake-db";

vi.mock("../lib/audit", () => ({ audit: vi.fn() }));

const correlationId = "corr_create_invite" as CorrelationId;
const INVITE = ["member.invite"];

function setup(tokenRoles: string[] = ["member"], organizationId = ORG_ID) {
    const db = new FakeInviteDb();
    const { env, sendEmail } = makeEnv();
    const { ctx, flush } = makeCtx();
    const caller: AccessTokenPayload = {
        sub: "caller-1", email: "caller@example.com", org_id: organizationId, roles: tokenRoles, products: [],
        membership_status: "active", is_email_verified: true, user_metadata: {},
    } as AccessTokenPayload;
    const authority = createPreservedWorkflowAuthority(env, ctx, db, makeDependencies({
        verifyAccessToken: async () => caller,
    }));
    const create = async (roles: string[], email = "new.person@example.com") => {
        const outcome = await authority.createInvite({
            correlationId, accessToken: "token", email, organizationId, roles,
        });
        await flush();
        return outcome;
    };
    return { db, sendEmail, create };
}

function dbClaims(
    db: FakeInviteDb, roles: string[], membership_status: "active" | "suspended" = "active",
    permissions: string[] = INVITE,
) {
    db.claims = { roles, products: [], permissions, membership_status } as never;
}

const denied = { kind: "rejected", correlationId, code: "authorization_denied" };

describe("createInvite educator gate: allowed inviter roles", () => {
    const INVITER = ["owner", "admin", "super_admin", "college_admin", "school_admin"];
    for (const inviter of INVITER) {
        for (const educator of ["college_educator", "school_educator"]) {
            it(`${inviter} may invite ${educator}`, async () => {
                const { db, sendEmail, create } = setup();
                dbClaims(db, [inviter]);
                const outcome = await create([educator]);

                expect(outcome.kind).toBe("succeeded");
                expect(db.invites).toHaveLength(1);
                expect(db.invites[0].role).toEqual([educator]);
                expect(sendEmail).toHaveBeenCalledTimes(1);
            });
        }
    }
});

describe("createInvite educator gate: denied callers", () => {
    const deniedCases: Array<[string, string[]]> = [
        ["member", ["member"]],
        ["learner", ["learner"]],
        ["college_educator", ["college_educator"]],
        ["school_educator", ["school_educator"]],
        ["no roles", []],
        ["university_admin (excluded on purpose)", ["university_admin"]],
    ];
    for (const [label, roles] of deniedCases) {
        it(`${label} is denied with not_authorized, no invite row, no email`, async () => {
            const { db, sendEmail, create } = setup();
            dbClaims(db, roles);
            const outcome = await create(["college_educator"]);

            expect(outcome).toEqual({ kind: "rejected", correlationId, code: "authorization_denied" });
            expect(db.invites).toHaveLength(0);
            expect(sendEmail).not.toHaveBeenCalled();
        });
    }

    it("null claims deny (fail closed)", async () => {
        const { db, sendEmail, create } = setup();
        db.claims = null;
        expect((await create(["school_educator"])).kind).toBe("rejected");
        expect(db.invites).toHaveLength(0);
        expect(sendEmail).not.toHaveBeenCalled();
    });

    it("an admin role with a suspended membership is denied", async () => {
        const { db, create } = setup();
        dbClaims(db, ["admin"], "suspended");
        expect((await create(["college_educator"])).kind).toBe("rejected");
        expect(db.invites).toHaveLength(0);
    });

    it("database roles win over token roles", async () => {
        const { db, create } = setup(["admin"]);
        dbClaims(db, ["member"]);
        expect((await create(["college_educator"])).kind).toBe("rejected");
        expect(db.invites).toHaveLength(0);
        expect(db.rpcCalls[0]).toEqual({ fn: "get_jwt_claims", args: { p_user_id: "caller-1", p_org_id: ORG_ID } });
    });

    it("a get_jwt_claims transport error yields the existing unavailable outcome, no invite", async () => {
        const { db, create } = setup();
        db.claimsError = new Error("DB rpc failed [500]");
        const outcome = await create(["college_educator"]);
        expect(outcome).toEqual({ kind: "unavailable", correlationId });
        expect(db.invites).toHaveLength(0);
    });

    it("the gate runs before the duplicate lookup (not_authorized, never conflict)", async () => {
        const { db, create } = setup();
        dbClaims(db, ["member"]);
        seedInvite(db, { email: "new.person@example.com", role: ["college_educator"] });
        const outcome = await create(["college_educator"]);
        expect(outcome).toEqual({ kind: "rejected", correlationId, code: "authorization_denied" });
    });
});

describe("createInvite: member.invite is required for every invite", () => {
    for (const roles of [["learner"], ["member"], ["admin"], ["school_admin"], ["owner"]]) {
        it(`a member without member.invite inviting ${JSON.stringify(roles)} is denied, no invite, no email`, async () => {
            const { db, sendEmail, create } = setup();
            dbClaims(db, ["member"], "active", []);
            expect(await create(roles)).toEqual(denied);
            expect(db.invites).toHaveLength(0);
            expect(sendEmail).not.toHaveBeenCalled();
        });
    }
    it("a school_educator with no permissions cannot invite a school_admin (QA escalation regression)", async () => {
        const { db, create } = setup(["school_educator"]);
        dbClaims(db, ["school_educator"], "active", []);
        expect(await create(["school_admin"])).toEqual(denied);
        expect(db.invites).toHaveLength(0);
    });
    it("token roles do not grant member.invite: permissions come from the database", async () => {
        const { db, create } = setup(["owner"]);
        dbClaims(db, ["owner"], "active", []);
        expect(await create(["learner"])).toEqual(denied);
        expect(db.rpcCalls[0]).toEqual({ fn: "get_jwt_claims", args: { p_user_id: "caller-1", p_org_id: ORG_ID } });
    });
    it("a member granted member.invite may invite a learner", async () => {
        const { db, create } = setup();
        dbClaims(db, ["school_educator"]);
        expect((await create(["learner"])).kind).toBe("succeeded");
        expect(db.invites[0].role).toEqual(["learner"]);
    });
    it("a suspended membership with member.invite is denied", async () => {
        const { db, create } = setup();
        dbClaims(db, ["owner"], "suspended");
        expect(await create(["learner"])).toEqual(denied);
    });
    it("null claims deny every invite (fail closed)", async () => {
        const { db, create } = setup();
        db.claims = null;
        expect(await create(["learner"])).toEqual(denied);
        expect(db.invites).toHaveLength(0);
    });
});

describe("createInvite: administrator roles require an owner", () => {
    for (const roles of [["admin"], ["owner"], ["school_admin"], ["college_admin"], ["company_admin"], ["learner", "school_admin"]]) {
        it(`a non-owner admin holding member.invite cannot invite ${JSON.stringify(roles)}`, async () => {
            const { db, sendEmail, create } = setup();
            dbClaims(db, ["school_admin"]);
            expect(await create(roles)).toEqual(denied);
            expect(db.invites).toHaveLength(0);
            expect(sendEmail).not.toHaveBeenCalled();
        });
        it(`an owner may invite ${JSON.stringify(roles)}`, async () => {
            const { db, create } = setup();
            dbClaims(db, ["owner", "school_admin"]);
            expect((await create(roles)).kind).toBe("succeeded");
            expect(db.invites[0].role).toEqual(roles);
        });
    }
});

describe("createInvite: platform staff roles", () => {
    for (const role of ["super_admin", "rm_admin", "rm_manager"]) {
        it(`an owner of a customer organization cannot invite ${role}`, async () => {
            const { db, create } = setup();
            dbClaims(db, ["owner"]);
            expect(await create([role])).toEqual(denied);
            expect(db.invites).toHaveLength(0);
        });
        it(`a platform super_admin may invite ${role} into the platform organization`, async () => {
            const { db, create } = setup(["super_admin"], PLATFORM_ORG_ID);
            dbClaims(db, ["super_admin"]);
            expect((await create([role])).kind).toBe("succeeded");
        });
    }
    it("a platform member who is not super_admin cannot invite platform staff", async () => {
        const { db, create } = setup(["rm_manager"], PLATFORM_ORG_ID);
        dbClaims(db, ["rm_manager"]);
        expect(await create(["rm_admin"])).toEqual(denied);
    });
    it("a platform super_admin may invite an administrator role into the platform organization", async () => {
        const { db, create } = setup(["super_admin"], PLATFORM_ORG_ID);
        dbClaims(db, ["super_admin"]);
        expect((await create(["admin"])).kind).toBe("succeeded");
    });
});

describe("createInvite: shared invariants", () => {
    it("the organization check still applies to every invite", async () => {
        const { env } = makeEnv();
        const { ctx } = makeCtx();
        const authority = createPreservedWorkflowAuthority(env, ctx, new FakeInviteDb(), makeDependencies({
            verifyAccessToken: async () => ({ sub: "c", email: "c@example.com", org_id: "other-org", roles: ["admin"] }) as never,
        }));
        const outcome = await authority.createInvite({
            correlationId, accessToken: "t", email: "x@example.com", organizationId: ORG_ID, roles: ["learner"],
        });
        expect(outcome).toEqual({ kind: "rejected", correlationId, code: "authorization_denied" });
    });

    it("a duplicate pending non-educator invite still reports conflict", async () => {
        const { db, create } = setup();
        dbClaims(db, ["owner"]);
        seedInvite(db, { email: "new.person@example.com", role: ["learner"] });
        expect(await create(["learner"])).toEqual({ kind: "rejected", correlationId, code: "conflict" });
    });
});

describe("resendInvite: re-sending reissues the invite under the same rules", () => {
    const INVITE_ID = "00000000-0000-4000-8000-0000000000c1";
    function resendSetup(invitedRoles: string[]) {
        const { db, sendEmail } = setup();
        const { env } = makeEnv();
        const { ctx, flush } = makeCtx();
        seedInvite(db, { id: INVITE_ID, role: invitedRoles });
        const authority = createPreservedWorkflowAuthority(env, ctx, db, makeDependencies({
            verifyAccessToken: async () => ({ sub: "caller-1", email: "c@example.com", org_id: ORG_ID, roles: ["member"] }) as never,
        }));
        const resend = async () => { const outcome = await authority.resendInvite({ correlationId, accessToken: "t", inviteId: INVITE_ID }); await flush(); return outcome; };
        return { db, sendEmail, resend };
    }
    it("a non-owner admin cannot re-send an administrator invite (token is not rotated)", async () => {
        const { db, resend } = resendSetup(["school_admin"]);
        dbClaims(db, ["school_admin"]);
        expect(await resend()).toEqual(denied);
        expect(db.invites[0].token_hash).toBe("hash:invite-token");
    });
    it("an owner may re-send an administrator invite", async () => {
        const { db, resend } = resendSetup(["school_admin"]);
        dbClaims(db, ["owner", "school_admin"]);
        expect((await resend()).kind).toBe("succeeded");
    });
    it("an admin may still re-send an educator invite", async () => {
        const { db, resend } = resendSetup(["school_educator"]);
        dbClaims(db, ["school_admin"]);
        expect((await resend()).kind).toBe("succeeded");
    });
    it("an admin role without member.invite cannot re-send", async () => {
        const { db, resend } = resendSetup(["school_educator"]);
        dbClaims(db, ["school_admin"], "active", []);
        expect(await resend()).toEqual(denied);
    });
});
