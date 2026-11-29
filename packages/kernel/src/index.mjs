// SPDX-License-Identifier: AGPL-3.0-only

export {
  PLATFORM_SLOTS,
  StartupRejectedError,
  createAegisKernel,
} from './boot.mjs';
export {
  matchPermissionNode,
  matchesCondition,
  evaluatePermissionTree,
  compileUnitGrant,
} from './policy-tree.mjs';
export {
  unwrapCordisOriginal,
  createGuardedUnitState,
  KernelGuard,
} from './guard.mjs';
export {
  executionBoundaryRule,
  closedSlotRule,
  slotDeclarationRule,
  trustedApprovalRule,
  BUILTIN_GUARD_RULES,
  createGuardPipeline,
  evaluateGuard,
} from './rules.mjs';
export {
  DEFAULT_ROOT_PLUGIN_SPECS,
  buildWorkspaceRpm,
  verifyWorkspaceRpm,
  loadWorkspaceRootRefs,
} from './rpm-builder.mjs';
