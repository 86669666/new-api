import { afterEach, expect, test, vi } from 'vitest'

import { api } from '@/lib/api'

import {
  previewPlatformState,
  readPlatformState,
} from '../platform-organization-state-api'

const identity = { userId: 1, sid: 'test-session' }
const signal = new AbortController().signal
const state = {
  organization_id: '9007199254740993',
  name: 'Example studio',
  revision: '17',
  platform_disabled: false,
  self_disabled: false,
  dissolved: false,
}
afterEach(() => vi.restoreAllMocks())

test('lookup refuses a state belonging to another organization, even one with the same name', async () => {
  vi.spyOn(api, 'get').mockResolvedValue({
    data: {
      success: true,
      data: { ...state, organization_id: '9007199254740992' },
    },
  })
  await expect(
    readPlatformState(state.organization_id, identity, signal)
  ).rejects.toThrow()
})

test.each([
  ['organization_id', '9007199254740992'],
  ['revision', '18'],
  ['disabled', false],
  ['reason', 'different'],
] as const)(
  'preview must match the selected %s before confirming',
  async (field, value) => {
    const command = {
      organization_id: state.organization_id,
      revision: state.revision,
      disabled: true,
      reason: 'reviewed',
    }
    vi.spyOn(api, 'post').mockResolvedValue({
      data: {
        success: true,
        data: {
          display: { organization_name: state.name, disabled: true },
          operation: {
            scope: 'platform.organization.disable',
            context: {
              schema_version: 1,
              command: { ...command, [field]: value },
              snapshot: {},
            },
          },
        },
      },
    })
    await expect(
      previewPlatformState(state, 'reviewed', identity, signal)
    ).rejects.toThrow()
  }
)
