import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { v4 as uuid } from 'uuid'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import {
  OrganizationRequestFailure,
  submitOrganizationTask,
} from '@/features/organizations/api'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'

export type OrganizationTaskIntent = { id: string; text: string }
type Props = {
  actorId: number
  sid: string
  orgId: string
  orgName: string
  reservation: number
  unconfirmed: Map<string, OrganizationTaskIntent>
  refresh: () => void
}

export function OrganizationTaskSubmission(props: Props) {
  const { t, i18n } = useTranslation()
  const [open, setOpen] = useState(false)
  const [text, setText] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [taskId, setTaskId] = useState('')
  const tooLong = new TextEncoder().encode(text).length > 4096
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => active.current?.abort(), [])

  async function confirm() {
    if (active.current || !text.trim() || tooLong) return
    const controller = new AbortController()
    active.current = controller
    setPending(true)
    const previous = props.unconfirmed.get(props.orgId)
    const intent = previous?.text === text ? previous : { id: uuid(), text }
    props.unconfirmed.set(props.orgId, intent)
    try {
      const receipt = await submitOrganizationTask(
        props.actorId,
        props.sid,
        props.orgId,
        intent.id,
        props.reservation,
        intent.text,
        controller.signal
      )
      if (controller.signal.aborted) return
      props.unconfirmed.delete(props.orgId)
      setTaskId(receipt.task_id)
      setError('')
      setOpen(false)
      props.refresh()
    } catch (failure) {
      if (controller.signal.aborted) return
      const status =
        failure instanceof OrganizationRequestFailure
          ? failure.status
          : undefined
      if (
        status &&
        [400, 401, 402, 403, 404, 409, 413, 415, 429].includes(status)
      ) {
        // A later refusal cannot settle an earlier ambiguous attempt.
        if (intent !== previous) props.unconfirmed.delete(props.orgId)
        if (status === 402) {
          setError('Insufficient available organization wallet balance.')
        } else if (status === 400 || status === 413 || status === 415) {
          setError('Invalid organization request.')
        } else {
          setError('Refresh the list and try again.')
        }
        if (status === 403 || status === 404) props.refresh()
      } else {
        setError(
          'Submission unconfirmed. Retry this request or check the task list.'
        )
      }
    } finally {
      active.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }

  return (
    <>
      <Button
        size='sm'
        onClick={() => {
          const last = props.unconfirmed.get(props.orgId)
          setText(last?.text ?? '')
          setError(
            last
              ? 'Submission unconfirmed. Retry this request or check the task list.'
              : ''
          )
          setTaskId('')
          setOpen(true)
        }}
      >
        {t('Submit organization task')}
      </Button>
      {taskId && (
        <span role='status'>
          {t('Task ID')}: {taskId}
        </span>
      )}
      <ConfirmDialog
        open={open}
        onOpenChange={(next) => {
          if (!active.current) setOpen(next)
        }}
        title={t('Submit organization task')}
        desc={t(
          'This task reserves {{amount}} quota units from {{organization}}.',
          {
            organization: props.orgName,
            amount: formatNumber(
              props.reservation,
              toIntlLocale(i18n.resolvedLanguage || i18n.language)
            ),
          }
        )}
        confirmText={error ? t('Retry') : t('Submit')}
        disabled={!text.trim() || tooLong}
        isLoading={pending}
        handleConfirm={() => void confirm()}
      >
        <label className='space-y-1'>
          <span>{t('Prompt')}</span>
          <Textarea
            value={text}
            readOnly={pending}
            maxLength={4096}
            onChange={(e) => {
              setError('')
              setText(e.target.value)
            }}
          />
        </label>
        {tooLong && <p role='alert'>{t('The prompt exceeds 4096 bytes.')}</p>}
        {error && <p role='alert'>{t(error)}</p>}
      </ConfirmDialog>
    </>
  )
}
