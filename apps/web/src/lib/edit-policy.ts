import { api } from './api';

/**
 * "Edit rules" for a policy set. An approved or deployed version is frozen, so editing means working in a draft. This
 * finds the version the user should edit and creates it when there is none, so nobody has to clone by hand:
 *  - a draft (or a rejected version) exists      -> open the newest one;
 *  - a version is waiting for approval            -> open it (a second draft next to it would only cause confusion);
 *  - otherwise, with an approved/deployed version -> copy the newest one into a new draft and open that;
 *  - no usable version at all                     -> a new empty draft.
 */
export type EditTarget =
  | { kind: 'open'; version: any }
  | { kind: 'pending'; version: any }
  | { kind: 'copy'; from: any }
  | { kind: 'empty' };

export function pickEditTarget(versions: any[]): EditTarget {
  const newest = (statuses: string[]) => versions
    .filter((v) => statuses.includes(v.status))
    .sort((a, b) => Number(b.version_number) - Number(a.version_number))[0];
  const editable = newest(['DRAFT', 'REJECTED']);
  if (editable) return { kind: 'open', version: editable };
  const pending = newest(['PENDING_APPROVAL']);
  if (pending) return { kind: 'pending', version: pending };
  const live = newest(['APPROVED', 'DEPLOYED']);
  if (live) return { kind: 'copy', from: live };
  return { kind: 'empty' };
}

/** What the "Edit rules" button will do, as a tooltip. */
export function editTargetHint(t: EditTarget): string {
  if (t.kind === 'open') return `Opens v${t.version.version_number}, the ${t.version.status === 'REJECTED' ? 'rejected version' : 'draft'} being worked on`;
  if (t.kind === 'pending') return `v${t.version.version_number} is waiting for approval; it cannot be changed until it is approved or rejected`;
  if (t.kind === 'copy') return `Makes a new draft with the rules of v${t.from.version_number} and opens it. v${t.from.version_number} stays as it is until the new version is approved and deployed`;
  return 'Makes the first draft of this policy and opens it';
}

/** Returns the id of the version to open, creating the draft when needed. */
export async function editableVersionId(policySetId: string, versions?: any[]): Promise<{ versionId: string; target: EditTarget }> {
  const list = versions ?? (await api.versions(policySetId)).versions;
  const target = pickEditTarget(list);
  if (target.kind === 'open' || target.kind === 'pending') return { versionId: target.version.id, target };
  if (target.kind === 'copy') return { versionId: (await api.cloneVersion(target.from.id)).version.id, target };
  return { versionId: (await api.createVersion(policySetId, { interfaceScopeType: 'ALL_INTERFACES' })).version.id, target };
}

/** One sentence on where a policy stands, from its versions (newest first or in any order). */
export function policyStatusLine(versions: any[]): string {
  if (versions.length === 0) return 'No rules yet. Click "Edit rules" to write the first version.';
  const newest = (statuses: string[]) => versions
    .filter((v) => statuses.includes(v.status))
    .sort((a, b) => Number(b.version_number) - Number(a.version_number))[0];
  const deployed = newest(['DEPLOYED']);
  const approved = newest(['APPROVED']);
  const pending = newest(['PENDING_APPROVAL']);
  const draft = newest(['DRAFT', 'REJECTED']);
  const parts: string[] = [];
  if (deployed) parts.push(`On the servers: v${deployed.version_number}.`);
  if (approved && (!deployed || Number(approved.version_number) > Number(deployed.version_number))) parts.push(`Approved, not deployed yet: v${approved.version_number}.`);
  if (!deployed && !approved) parts.push('Nothing approved yet.');
  if (pending) parts.push(`Waiting for approval: v${pending.version_number}.`);
  if (draft) parts.push(`Being edited: v${draft.version_number}${draft.status === 'REJECTED' ? ' (rejected, fix and resubmit)' : ' (draft)'}.`);
  return parts.join(' ');
}
