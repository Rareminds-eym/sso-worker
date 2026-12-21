import {describe,it,expect} from 'vitest';
import {normalizeMetadata,toWireIdentity} from '../public-identity-metadata';
describe('browser identity metadata',()=>{
    it.each([true,false])('derives setup policy from stored boolean %s without modifying it',required=>{
        const source={must_change_password:required,first_login_setup_required:!required,portal_mode:'assigned_trainer',nested:[{refresh_token:'secret-value',department:'MBA'}]};
        expect(normalizeMetadata(source)).toEqual({first_login_setup_required:required,portal_mode:'assigned_trainer',nested:[{department:'MBA'}]});
        expect(source.must_change_password).toBe(required);expect(source.nested[0].refresh_token).toBe('secret-value');
    });
    it('ignores a supplied setup alias without an authoritative flag',()=>{expect(normalizeMetadata({first_login_setup_required:true})).toEqual({});});
    it('keeps absent metadata absent',()=>{expect(normalizeMetadata(undefined)).toBeUndefined();});
    it('omits permissions from the wire identity without mutating the source',()=>{
        const identity={subject:'u1',email:'a@example.com',organizationId:'o1',roles:['learner'],products:[],permissions:['member.invite'],membershipStatus:'active' as const,emailVerified:true,userMetadata:{firstName:'QA'}};
        const wire=toWireIdentity(identity);
        expect(wire).not.toHaveProperty('permissions');
        expect(wire).toEqual({subject:'u1',email:'a@example.com',organizationId:'o1',roles:['learner'],products:[],membershipStatus:'active',emailVerified:true,userMetadata:{firstName:'QA'}});
        expect(identity.permissions).toEqual(['member.invite']);
    });
});
