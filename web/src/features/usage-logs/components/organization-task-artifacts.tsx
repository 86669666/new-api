import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Button } from '@/components/ui/button'
import {
  getOrganizationTaskArtifacts,
  getOrganizationTaskFile,
  type OrganizationTaskSelection,
} from '@/features/organizations/api'

import { downloadBlob } from '../lib/export'

export function OrganizationTaskArtifacts(
  props: OrganizationTaskSelection & { orgName: string }
) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <Dialog
      open={open}
      onOpenChange={setOpen}
      title={t('Artifacts')}
      description={`${props.orgName} · ${props.taskId}`}
      trigger={
        <Button variant='outline' size='sm'>
          {t('Artifacts')}
        </Button>
      }
    >
      {open && <OrganizationTaskFiles {...props} />}
    </Dialog>
  )
}

function OrganizationTaskFiles(selection: OrganizationTaskSelection) {
  const { t } = useTranslation()
  const active = useRef<AbortController | null>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  useEffect(() => () => active.current?.abort(), [])
  const files = useQuery({
    queryKey: [
      'organizations',
      selection.actorId,
      selection.sid,
      selection.orgId,
      'artifacts',
      selection.rowId,
      selection.taskId,
    ],
    queryFn: ({ signal }) => getOrganizationTaskArtifacts(selection, signal),
    gcTime: 0,
    retry: false,
    meta: { errorToast: false },
  })

  async function download(key: string) {
    if (active.current) return
    const controller = new AbortController()
    active.current = controller
    setBusy(true)
    setFailed(false)
    try {
      const blob = await getOrganizationTaskFile(
        selection,
        key,
        controller.signal
      )
      if (!controller.signal.aborted) downloadBlob(`task-${key}.bin`, blob)
    } catch {
      if (!controller.signal.aborted) setFailed(true)
    } finally {
      active.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  if (files.isPending) return <LoadingState />
  if (files.isError) {
    return (
      <ErrorState
        title={t('Failed to load artifacts')}
        onRetry={() => void files.refetch()}
      />
    )
  }
  if (!files.data.length) return <EmptyState title={t('No results found')} />
  return (
    <div className='space-y-2'>
      {files.data.map((key) => (
        <div className='flex items-center justify-between gap-3' key={key}>
          <span className='font-mono text-sm break-all'>{key}</span>
          <Button
            variant='outline'
            disabled={busy}
            onClick={() => void download(key)}
            aria-label={`${t('Download')} ${key}`}
          >
            {t('Download')}
          </Button>
        </div>
      ))}
      {failed && <p role='alert'>{t('Failed to load artifacts')}</p>}
    </div>
  )
}
