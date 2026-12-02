import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createInstance } from 'i18next'
import { I18nextProvider } from 'react-i18next'
import { afterEach, expect, test, vi } from 'vitest'

import {
  getMyOrganizations,
  getOrganizationTaskArtifacts,
  getOrganizationTaskFile,
  getOrganizationTaskLogs,
  submitOrganizationTask,
} from '@/features/organizations/api'
import { useAuthStore } from '@/stores/auth-store'

import { OrganizationTaskScope } from '../components/organization-task-scope'
import * as fileExport from '../lib/export'

vi.mock('@/features/organizations/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/organizations/api')>()),
  getMyOrganizations: vi.fn(),
  getOrganizationTaskArtifacts: vi.fn(),
  getOrganizationTaskFile: vi.fn(),
  getOrganizationTaskLogs: vi.fn(),
  submitOrganizationTask: vi.fn(),
}))

afterEach(() => {
  cleanup()
  useAuthStore.getState().auth.reset()
  vi.resetAllMocks()
})

async function renderScope() {
  const language = createInstance()
  await language.init({ lng: 'en', resources: { en: { translation: {} } } })
  useAuthStore.getState().auth.setBundle({
    user: { id: 12, username: 'tester', role: 1 },
    access_token: 'fixture',
    token_type: 'Bearer',
    access_expires_at: 1900000000,
    session: {
      sid: 'fixture-session',
      current: true,
      login_method: 'password',
      ip: '',
      user_agent: '',
      created_at: 1,
      last_active_at: 1,
      expires_at: 1900000000,
    },
  })
  vi.mocked(getMyOrganizations).mockResolvedValue({
    items: [{ org_id: '16', name: 'Example studio', my_role: 'owner' }],
    limit: 20,
    next_after_id: null,
  })
  const queryClient = new QueryClient()
  render(
    <I18nextProvider i18n={language}>
      <QueryClientProvider client={queryClient}>
        <OrganizationTaskScope>
          <span>personal-task</span>
        </OrganizationTaskScope>
      </QueryClientProvider>
    </I18nextProvider>
  )
  return queryClient
}

test('switching personal and organization task scope displays only the selected data', async () => {
  vi.mocked(getOrganizationTaskLogs).mockResolvedValue({
    total: 1,
    items: [
      {
        task_row_id: '24',
        task_id: 'studio-task',
        status: 'SUCCESS',
        submit_time: 1,
      },
    ],
  })
  const queryClient = await renderScope()
  const selector = await screen.findByRole('combobox', { name: 'View scope' })
  expect(screen.getByText('personal-task')).toBeVisible()
  await userEvent.click(selector)
  await userEvent.click(
    await screen.findByRole('option', { name: 'Example studio' })
  )
  expect(await screen.findByText('studio-task')).toBeVisible()
  expect(screen.queryByText('personal-task')).not.toBeInTheDocument()
  expect(
    screen.queryByRole('button', { name: 'Submit organization task' })
  ).not.toBeInTheDocument()
  expect(getOrganizationTaskLogs).toHaveBeenCalledWith(
    12,
    'fixture-session',
    '16',
    1,
    expect.any(AbortSignal)
  )
  await userEvent.click(selector)
  await userEvent.click(await screen.findByRole('option', { name: 'Personal' }))
  expect(await screen.findByText('personal-task')).toBeVisible()
  expect(screen.queryByText('studio-task')).not.toBeInTheDocument()
  queryClient.clear()
})

test('an uncertain submission keeps the original request when the task list goes offline and recovers', async () => {
  const user = userEvent.setup()
  vi.mocked(getOrganizationTaskLogs).mockResolvedValue({
    total: 0,
    items: [],
    task_reservation_quota: 60,
  })
  vi.mocked(submitOrganizationTask)
    .mockRejectedValueOnce(new Error('offline'))
    .mockResolvedValueOnce({
      task_row_id: '25',
      task_id: 'confirmed-task',
      status: 'SUBMITTED',
    })
  const client = await renderScope()
  await user.click(await screen.findByRole('combobox', { name: 'View scope' }))
  await user.click(
    await screen.findByRole('option', { name: 'Example studio' })
  )
  await user.click(
    await screen.findByRole('button', { name: 'Submit organization task' })
  )
  expect(
    screen.getByText('This task reserves 60 quota units from Example studio.')
  ).toBeVisible()
  await user.type(
    screen.getByRole('textbox', { name: 'Prompt' }),
    'first request'
  )
  await user.click(screen.getByRole('button', { name: 'Submit' }))
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Submission unconfirmed'
  )
  await user.click(screen.getByRole('button', { name: 'Cancel' }))
  vi.mocked(getOrganizationTaskLogs).mockRejectedValueOnce(new Error('offline'))
  await user.click(screen.getByRole('button', { name: 'Refresh' }))
  await user.click(
    await screen.findByRole('button', { name: /retry|try again/i })
  )
  const scope = screen.getByRole('combobox', { name: 'View scope' })
  await user.click(scope)
  await user.click(await screen.findByRole('option', { name: 'Personal' }))
  expect(
    screen.queryByRole('textbox', { name: 'Prompt' })
  ).not.toBeInTheDocument()
  await user.click(scope)
  await user.click(
    await screen.findByRole('option', { name: 'Example studio' })
  )
  await user.click(
    await screen.findByRole('button', { name: 'Submit organization task' })
  )
  expect(screen.getByRole('textbox', { name: 'Prompt' })).toHaveValue(
    'first request'
  )
  await user.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByText(/confirmed-task/)).toBeVisible()
  const calls = vi.mocked(submitOrganizationTask).mock.calls
  expect(calls).toHaveLength(2)
  expect(calls[0].slice(0, 6)).toEqual([
    12,
    'fixture-session',
    '16',
    expect.stringMatching(/^[0-9a-f-]{36}$/),
    60,
    'first request',
  ])
  expect(calls[1].slice(0, 6)).toEqual(calls[0].slice(0, 6))
  client.clear()
})

test('closing the artifact dialog abandons a pending organization file download', async () => {
  vi.mocked(getOrganizationTaskLogs).mockResolvedValue({
    total: 1,
    items: [
      {
        task_row_id: '24',
        task_id: 'studio-task',
        platform: 'organization-task',
        status: 'SUCCESS',
        submit_time: 1,
      },
    ],
  })
  vi.mocked(getOrganizationTaskArtifacts).mockResolvedValue(['result'])
  let finish!: (file: Blob) => void
  vi.mocked(getOrganizationTaskFile).mockImplementation(
    () =>
      new Promise((resolve) => {
        finish = resolve
      })
  )
  const save = vi.spyOn(fileExport, 'downloadBlob').mockImplementation(() => {})
  try {
    await renderScope()
    await userEvent.click(
      await screen.findByRole('combobox', { name: 'View scope' })
    )
    await userEvent.click(
      await screen.findByRole('option', { name: 'Example studio' })
    )
    await userEvent.click(
      await screen.findByRole('button', { name: 'Artifacts' })
    )
    await userEvent.click(
      await screen.findByRole('button', { name: 'Download result' })
    )
    const [selection, key, signal] = vi.mocked(getOrganizationTaskFile).mock
      .calls[0]
    expect(selection).toMatchObject({
      orgId: '16',
      rowId: '24',
      taskId: 'studio-task',
      actorId: 12,
      sid: 'fixture-session',
    })
    expect(key).toBe('result')
    await userEvent.keyboard('{Escape}')
    expect(signal.aborted).toBe(true)
    await act(async () => finish(new Blob(['previous organization'])))
    expect(save).not.toHaveBeenCalled()
  } finally {
    save.mockRestore()
  }
})
