import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'

import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { organizationId } from '@/features/auth/secure-verification/api'
import { toIntlLocale } from '@/i18n/languages'
import {
  api,
  organizationRequestOptions,
  type ExpectedAuthIdentity,
} from '@/lib/api'
import { formatNumber, formatTimestampToDate } from '@/lib/format'
import { ROLE } from '@/lib/roles'
import { useAuthStore } from '@/stores/auth-store'

const directoryPage = z.object({
  items: z.array(
    z.object({
      organization_id: organizationId,
      name: z.string(),
      active_members: z.number().int().nonnegative(),
      created_at: z.number().int(),
      platform_disabled: z.boolean(),
      self_disabled: z.boolean(),
      dissolved: z.boolean(),
    })
  ),
  next_after_id: organizationId.nullable(),
})

export function PlatformOrganizationDirectorySection() {
  const userId = useAuthStore((s) =>
    s.auth.user?.role === ROLE.SUPER_ADMIN ? s.auth.user.id : undefined
  )
  const sid = useAuthStore((s) => s.auth.session?.sid)
  if (!userId || !sid) return null
  return <Directory key={`${userId}:${sid}`} userId={userId} sid={sid} />
}

function Directory({ userId, sid }: ExpectedAuthIdentity) {
  const { t, i18n } = useTranslation()
  const [draft, setDraft] = useState('')
  const [name, setName] = useState('')
  const [cursors, setCursors] = useState(['0'])
  const after = cursors.at(-1) ?? '0'
  const query = useQuery({
    queryKey: ['organizations', userId, sid, 'platform-directory', name, after],
    queryFn: async ({ signal }) => {
      try {
        const response = await api.get('/api/platform/organizations', {
          ...organizationRequestOptions({ userId, sid }, signal),
          params: { ...(name && { name }), after_id: after },
        })
        if (response.data.success === true) {
          return directoryPage.parse(response.data.data)
        }
      } catch {
        // Keep transport errors and their request configuration out of the cache.
      }
      throw new Error('Unable to load organizations')
    },
    gcTime: 0,
    staleTime: 0,
    retry: false,
    refetchOnWindowFocus: 'always',
    meta: { errorToast: false },
  })
  const page = query.data
  const next = page?.next_after_id
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  let content
  if (query.isFetching || query.isPending) {
    content = <LoadingState />
  } else if (query.isError || !page) {
    content = (
      <ErrorState
        title={t('Unable to load organizations')}
        onRetry={() => void query.refetch()}
      />
    )
  } else if (page.items.length === 0) {
    content = <EmptyState title={t('No results found')} />
  } else {
    content = (
      <Table aria-label={t('Organization directory')}>
        <TableHeader>
          <TableRow>
            <TableHead>{t('Organization ID')}</TableHead>
            <TableHead>{t('Name')}</TableHead>
            <TableHead>{t('Status')}</TableHead>
            <TableHead>{t('Active members')}</TableHead>
            <TableHead>{t('Created At')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {page.items.map((row) => (
            <TableRow key={row.organization_id}>
              <TableCell>{row.organization_id}</TableCell>
              <TableCell className='max-w-xs break-words whitespace-normal'>
                {row.name}
              </TableCell>
              <TableCell>
                {[
                  row.dissolved && t('Dissolved'),
                  row.platform_disabled && t('Disabled by platform'),
                  row.self_disabled && t('Disabled by organization owner'),
                ]
                  .filter(Boolean)
                  .join(' · ') || t('Enabled')}
              </TableCell>
              <TableCell>{formatNumber(row.active_members, locale)}</TableCell>
              <TableCell>{formatTimestampToDate(row.created_at)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    )
  }
  return (
    <div className='space-y-4'>
      <form
        className='flex max-w-xl items-end gap-2'
        onSubmit={(event) => {
          event.preventDefault()
          if (draft === name && after === '0') void query.refetch()
          setName(draft)
          setCursors(['0'])
        }}
      >
        <div className='flex-1 space-y-2'>
          <Label htmlFor='directory-name'>{t('Exact organization name')}</Label>
          <Input
            id='directory-name'
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
          />
        </div>
        <Button type='submit'>{t('Search')}</Button>
      </form>
      {content}
      {(cursors.length > 1 || next) && (
        <div className='flex gap-2'>
          <Button
            variant='outline'
            disabled={cursors.length === 1 || query.isFetching}
            onClick={() => setCursors(cursors.slice(0, -1))}
          >
            {t('Previous')}
          </Button>
          <Button
            variant='outline'
            disabled={!next || query.isFetching || query.isError}
            onClick={() => {
              if (next) setCursors([...cursors, next])
            }}
          >
            {t('Next')}
          </Button>
        </div>
      )}
    </div>
  )
}
