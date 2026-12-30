import { randomUUID } from 'node:crypto';
import { createAuditor } from '../shared/audit.js';
import { createError } from '../shared/errors.js';
import { assertRecordStore, hashKey, iterateRecords, updateRecord } from '../shared/record-store.js';
import { ONE_TIME_TOKEN_PURPOSE } from './one-time-token.js';
import { createRoleRegistry, hasPermission } from './rbac.js';

/** Permissions the service itself checks; grant them to roles in `roles`. */
export const ORGANIZATION_PERMISSION = Object.freeze({
  MANAGE: 'organization:manage',
  MANAGE_MEMBERS: 'organization:members'
});

/**
 * @typedef {{subject: string, role: string, joinedAt: string}} OrganizationMember
 * @typedef {{id: string, name: string, createdAt: string, members: OrganizationMember[]}} Organization
 */

/**
 * Organisations (tenants) with one role per member and emailed invitations.
 *
 * `roles` is a role registry definition for use inside organisations and is
 * separate from global roles. Members other than owners can only hand out,
 * change or remove their own role and roles it inherits, and the last owner
 * cannot leave.
 * Members live in one versioned record, so these rules hold under concurrency.
 *
 * Methods taking `actor` authorise that member. Your code still has to use
 * `principalFor()` to authorise access to its own per-organisation data.
 *
 * @param {{store: import('../shared/record-store.js').RecordStore, roles: Record<string, any>, tokens: import('./one-time-token.js').OneTimeTokenService, ownerRole?: string, maxMembers?: number, audit?: import('../shared/audit.js').AuditSinkLike, now?: () => number}} options
 *   Give `ownerRole` (default `owner`) the `*` permission.
 */
export function createOrganizationService({ store, roles, tokens, ownerRole = 'owner', maxMembers = 1_000, audit, now = () => Date.now() }) {
  assertRecordStore(store);
  const registry = createRoleRegistry(roles);
  const auditor = createAuditor(audit);
  if (!registry.roles().includes(ownerRole)) {
    throw createError('ORGANIZATION_INVALID_CONFIG', `roles must define the owner role "${ownerRole}"`, { status: 500 });
  }
  const keyFor = (organizationId) => `organization:${hashKey(organizationId)}`;
  const membershipGroup = (subject) => `membership:${hashKey(subject)}`;
  const membershipKey = (organizationId, subject) => `membership:${hashKey(organizationId, subject)}`;
  const invitationSubject = (organizationId, email) => `${organizationId}:${email}`;

  const forbidden = () => createError('AUTH_FORBIDDEN', 'You are not allowed to do this in the organisation', { status: 403 });
  const notFound = () => createError('ORGANIZATION_NOT_FOUND', 'Organisation was not found', { status: 404 });
  const memberOf = (organization, subject) => organization?.members.find((member) => member.subject === subject);
  const permissionsOf = (role) => registry.permissionsFor([role]);

  function assertRole(role) {
    if (!registry.roles().includes(role)) {
      throw createError('ORGANIZATION_INVALID_ROLE', 'Unknown organisation role', { status: 400 });
    }
  }

  /** The actor needs `permission` and, unless an owner, each given role itself or by inheritance. */
  function assertMay(organization, actor, permission, affectedRoles = []) {
    const member = memberOf(organization, actor);
    if (!member) {
      // Outsiders cannot tell an organisation they do not belong to from none.
      throw notFound();
    }
    const heldRoles = registry.rolesFor?.([member.role]) ?? [member.role];
    if (member.role !== ownerRole && !affectedRoles.every((role) => heldRoles.includes(role))) {
      throw forbidden();
    }
    const holder = { permissions: permissionsOf(member.role) };
    if (![permission, ...affectedRoles.flatMap(permissionsOf)].every((required) => hasPermission(holder, required))) {
      throw forbidden();
    }
  }

  function assertOwnerRemains(members) {
    if (!members.some((member) => member.role === ownerRole)) {
      throw createError('ORGANIZATION_LAST_OWNER', 'An organisation needs at least one owner', { status: 409 });
    }
  }

  /** @returns {Promise<Organization>} */
  async function change(organizationId, transform) {
    return /** @type {Promise<any>} */ (updateRecord(store, keyFor(organizationId), (record) => {
      if (!record) {
        throw notFound();
      }
      return { value: transform(record.value), order: record.order };
    }));
  }

  async function load(organizationId) {
    const organization = /** @type {Organization|undefined} */ ((await store.get(keyFor(organizationId)))?.value);
    if (!organization) {
      throw notFound();
    }
    return organization;
  }

  // Written before the member is added: a leftover entry is ignored when
  // listing, while a missing one would hide the organisation.
  async function indexMembership(organizationId, subject) {
    await updateRecord(store, membershipKey(organizationId, subject), () => ({
      value: { organizationId },
      group: membershipGroup(subject),
      order: now()
    }));
  }

  return {
    /** @param {{name: string, owner: string}} input @returns {Promise<Organization>} */
    async create({ name, owner }) {
      if (typeof name !== 'string' || name.trim().length === 0 || name.length > 200) {
        throw createError('ORGANIZATION_INVALID_NAME', 'Organisation names must have 1 to 200 characters', { status: 400 });
      }
      const at = new Date(now()).toISOString();
      const organization = { id: randomUUID(), name: name.trim(), createdAt: at, members: [{ subject: owner, role: ownerRole, joinedAt: at }] };
      await indexMembership(organization.id, owner);
      await store.insert(keyFor(organization.id), organization);
      auditor.record({ action: 'organization.create', actor: owner, target: organization.id });
      return organization;
    },

    /** @param {{organizationId: string, actor: string}} input Any member may read. @returns {Promise<Organization>} */
    async get({ organizationId, actor }) {
      const organization = await load(organizationId);
      if (!memberOf(organization, actor)) {
        throw notFound();
      }
      return organization;
    },

    /** @param {string} subject @returns {Promise<Array<{id: string, name: string, role: string}>>} */
    async listFor(subject) {
      const organizations = [];
      for await (const { value } of iterateRecords(store, { group: membershipGroup(subject) })) {
        const organization = (await store.get(keyFor(value.organizationId)))?.value;
        const member = memberOf(organization, subject);
        if (member) {
          organizations.push({ id: organization.id, name: organization.name, role: member.role });
        }
      }
      return organizations;
    },

    /**
     * Creates an invitation. Email the token yourself; inviting the same
     * address again invalidates the previous token.
     * @param {{organizationId: string, actor: string, email: string, role: string}} input
     * @returns {Promise<{token: string, expiresAt: string}>}
     */
    async invite({ organizationId, actor, email, role }) {
      return auditor.run({ action: 'organization.invite', actor, target: organizationId, details: { role } }, async () => {
        assertRole(role);
        assertMay(await load(organizationId), actor, ORGANIZATION_PERMISSION.MANAGE_MEMBERS, [role]);
        const address = normalizeEmail(email);
        return tokens.issue({ purpose: ONE_TIME_TOKEN_PURPOSE.INVITATION, subject: invitationSubject(organizationId, address), data: { organizationId, email: address, role, invitedBy: actor } });
      });
    },

    /** @param {{organizationId: string, actor: string, email: string}} input @returns {Promise<boolean>} */
    async revokeInvitation({ organizationId, actor, email }) {
      assertMay(await load(organizationId), actor, ORGANIZATION_PERMISSION.MANAGE_MEMBERS);
      const revoked = await tokens.revoke({ purpose: ONE_TIME_TOKEN_PURPOSE.INVITATION, subject: invitationSubject(organizationId, normalizeEmail(email)) });
      auditor.record({ action: 'organization.invitation.revoke', actor, target: organizationId });
      return revoked > 0;
    },

    /**
     * Joins the organisation. `verifiedEmail` must be an address you verified
     * for this user, so a forwarded link is useless to anyone else. The
     * inviter's rights are checked again.
     * @param {{token: any, subject: string, verifiedEmail: string}} input
     * @returns {Promise<Organization>}
     */
    async acceptInvitation({ token, subject, verifiedEmail }) {
      return auditor.run({ action: 'organization.join', actor: subject }, async () => {
        const purpose = ONE_TIME_TOKEN_PURPOSE.INVITATION;
        // Checked before the token is used up, so a mistake does not cost it.
        const { data } = await tokens.inspect({ purpose, token });
        if (normalizeEmail(verifiedEmail) !== data.email) {
          throw createError('ORGANIZATION_INVITATION_MISMATCH', 'This invitation was sent to another address', { status: 403 });
        }
        const admit = (organization) => {
          assertMay(organization, data.invitedBy, ORGANIZATION_PERMISSION.MANAGE_MEMBERS, [data.role]);
          if (memberOf(organization, subject)) {
            throw createError('ORGANIZATION_ALREADY_MEMBER', 'You already belong to this organisation', { status: 409 });
          }
          if (organization.members.length >= maxMembers) {
            throw createError('ORGANIZATION_FULL', 'The organisation has reached its member limit', { status: 409 });
          }
          return { ...organization, members: [...organization.members, { subject, role: data.role, joinedAt: new Date(now()).toISOString() }] };
        };
        admit(await load(data.organizationId));
        // A join rejected after this point gives the invitation back.
        return tokens.redeem({ purpose, token }, async () => {
          await indexMembership(data.organizationId, subject);
          return change(data.organizationId, admit);
        }, { restoreOnError: (error) => ['RECORD_STORE_CONTENTION', 'ORGANIZATION_FULL', 'ORGANIZATION_ALREADY_MEMBER', 'ORGANIZATION_NOT_FOUND', 'AUTH_FORBIDDEN'].includes(error?.code) });
      }, { describe: ({ id }) => ({ target: id }) });
    },

    /** @param {{organizationId: string, actor: string, subject: string, role: string}} input @returns {Promise<Organization>} */
    async setRole({ organizationId, actor, subject, role }) {
      return auditor.run({ action: 'organization.member.set-role', actor, target: subject, details: { organizationId, role } }, async () => {
        assertRole(role);
        return change(organizationId, (organization) => {
          const member = memberOf(organization, subject);
          assertMay(organization, actor, ORGANIZATION_PERMISSION.MANAGE_MEMBERS, [role, ...(member ? [member.role] : [])]);
          if (!member) {
            throw createError('ORGANIZATION_MEMBER_NOT_FOUND', 'Member was not found', { status: 404 });
          }
          const members = organization.members.map((item) => (item.subject === subject ? { ...item, role } : item));
          assertOwnerRemains(members);
          return { ...organization, members };
        });
      });
    },

    /** Removes a member; members may always remove themselves. @param {{organizationId: string, actor: string, subject: string}} input @returns {Promise<Organization>} */
    async removeMember({ organizationId, actor, subject }) {
      return auditor.run({ action: 'organization.member.remove', actor, target: subject, details: { organizationId } }, async () => {
        const indexKey = membershipKey(organizationId, subject);
        const membershipIndex = await store.get(indexKey);
        const organization = await change(organizationId, (current) => {
          const member = memberOf(current, subject);
          if (actor !== subject) {
            assertMay(current, actor, ORGANIZATION_PERMISSION.MANAGE_MEMBERS, member ? [member.role] : []);
          }
          if (!member) {
            throw actor === subject ? notFound() : createError('ORGANIZATION_MEMBER_NOT_FOUND', 'Member was not found', { status: 404 });
          }
          const members = current.members.filter((item) => item !== member);
          assertOwnerRemains(members);
          return { ...current, members };
        });
        if (membershipIndex) {
          await store.delete(indexKey, { version: membershipIndex.version });
        }
        return organization;
      });
    },

    /** Deletes the organisation. Your own data for it is yours to delete. @param {{organizationId: string, actor: string}} input @returns {Promise<void>} */
    async delete({ organizationId, actor }) {
      await auditor.run({ action: 'organization.delete', actor, target: organizationId }, async () => {
        const key = keyFor(organizationId);
        for (let attempt = 0; attempt < 20; attempt += 1) {
          const record = await store.get(key);
          if (!record) {
            throw notFound();
          }
          assertMay(record.value, actor, ORGANIZATION_PERMISSION.MANAGE);
          if (await store.delete(key, { version: record.version })) {
            await Promise.all(record.value.members.map(({ subject }) => store.delete(membershipKey(organizationId, subject))));
            return;
          }
        }
        throw createError('RECORD_STORE_CONTENTION', 'The record is being changed by too many writers; try again', { status: 503 });
      });
    },

    /**
     * Narrows a signed-in principal to one organisation: its roles and
     * permissions there replace the global ones, and `claims` stay available
     * for step-up checks. Use it with `authorize()` or an access policy for
     * things the organisation owns. Roles are named `org:<role>`, so a global
     * role with the same name can never apply.
     * @param {{organizationId: string, principal: import('./rbac.js').Principal}} input
     * @returns {Promise<import('./rbac.js').Principal & {organizationId: string}>}
     */
    async principalFor({ organizationId, principal }) {
      const member = memberOf(await load(organizationId), principal?.id);
      if (!member) {
        throw notFound();
      }
      const scopedRoles = (registry.rolesFor?.([member.role]) ?? [member.role]).map((role) => `org:${role}`);
      return { ...principal, organizationId, roles: scopedRoles, effectiveRoles: scopedRoles, permissions: permissionsOf(member.role) };
    }
  };
}

function normalizeEmail(email) {
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+$/.test(email.trim()) || email.length > 320) {
    throw createError('ORGANIZATION_INVALID_EMAIL', 'A valid email address is required', { status: 400 });
  }
  return email.trim().toLowerCase();
}
