import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  SecureVerificationDialog,
  useSecureVerification,
  type OrganizationVerificationOperation,
} from '@/features/auth/secure-verification'
import { organizationId } from '@/features/auth/secure-verification/api'
import { applyOrganizationAuthReplacement } from '@/lib/api'
import { ROLE } from '@/lib/roles'
import { useAuthStore } from '@/stores/auth-store'

import {
  readPlatformState,
  previewPlatformState,
  writePlatformState,
  type PlatformOrganizationState,
} from './platform-organization-state-api'

type Preview = Extract<
  OrganizationVerificationOperation,
  { scope: 'platform.organization.disable' }
>

export function PlatformOrganizationStateSection() {
  const root = useAuthStore(
    (s) => s.auth.user?.role === ROLE.SUPER_ADMIN && !!s.auth.session
  )
  return root ? <PlatformOrganizationForm /> : null
}

function PlatformOrganizationForm() {
  const { t } = useTranslation()
  const [id, setId] = useState('')
  const [state, setState] = useState<PlatformOrganizationState | null>(null)
  const [reason, setReason] = useState('')
  const [preview, setPreview] = useState<Preview | null>(null)
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const active = useRef<AbortController | null>(null)
  const expectedRotation = useRef<string | null>(null)
  const verification = useSecureVerification()

  useEffect(() => {
    const unsubscribe = useAuthStore.subscribe((next, previous) => {
      const nextSid = next.auth.session?.sid
      if (
        next.auth.user?.id === previous.auth.user?.id &&
        next.auth.user?.role === previous.auth.user?.role &&
        (nextSid === previous.auth.session?.sid ||
          (nextSid && nextSid === expectedRotation.current))
      ) {
        return
      }
      active.current?.abort()
      active.current = null
      setBusy(false)
      setState(null)
      setPreview(null)
      setReason('')
      setNotice('')
      setId('')
    })
    return () => {
      unsubscribe()
      active.current?.abort()
    }
  }, [])

  async function perform(action: 'lookup' | 'preview' | 'apply') {
    const auth = useAuthStore.getState().auth
    if (
      active.current ||
      auth.user?.role !== ROLE.SUPER_ADMIN ||
      !auth.session
    ) {
      return
    }
    const identity = { userId: auth.user.id, sid: auth.session.sid }
    const controller = new AbortController()
    const { signal } = controller
    active.current = controller
    setBusy(true)
    setNotice('')
    let submitted = false
    try {
      if (action === 'lookup') {
        setState(null)
        setReason('')
        const result = await readPlatformState(id, identity, signal)
        signal.throwIfAborted()
        setState(result)
      } else if (action === 'preview' && state) {
        const result = await previewPlatformState(
          state,
          state.platform_disabled ? '' : reason,
          identity,
          signal
        )
        signal.throwIfAborted()
        setPreview(result)
      } else if (action === 'apply' && state && preview) {
        setPreview(null)
        const proof = await verification.requestVerification({
          ...preview,
          description: t('Confirm {{action}} for {{name}} ({{id}}).', {
            action: preview.context.command.disabled
              ? t('Disable')
              : t('Enable'),
            name: state.name,
            id: state.organization_id,
          }),
        })
        if (!proof) return
        signal.throwIfAborted()
        expectedRotation.current = proof.auth_bundle.session.sid
        try {
          applyOrganizationAuthReplacement(proof.auth_bundle, identity, signal)
        } finally {
          expectedRotation.current = null
        }
        const current = {
          userId: identity.userId,
          sid: proof.auth_bundle.session.sid,
        }
        submitted = true
        const revision = await writePlatformState(
          preview,
          proof.proof_token,
          current,
          signal
        )
        const result = await readPlatformState(
          state.organization_id,
          current,
          signal
        )
        signal.throwIfAborted()
        setState(result)
        setReason('')
        setNotice(
          result.revision === revision &&
            result.platform_disabled === preview.context.command.disabled
            ? 'Organization state updated.'
            : 'Organization state changed. Review the current state.'
        )
      }
    } catch {
      if (!signal.aborted) {
        setState(null)
        setPreview(null)
        if (submitted) {
          setNotice(
            'The result could not be confirmed. Refresh the organization before trying again.'
          )
        } else if (action === 'apply') {
          setNotice('Verification failed. Please try again.')
        } else {
          setNotice('Unable to load organization')
        }
      }
    } finally {
      if (active.current === controller) {
        active.current = null
        setBusy(false)
      }
    }
  }

  const action = state?.platform_disabled ? t('Enable') : t('Disable')
  return (
    <div className='max-w-xl space-y-4'>
      <form
        className='flex items-end gap-2'
        onSubmit={(event) => {
          event.preventDefault()
          void perform('lookup')
        }}
      >
        <div className='flex-1 space-y-2'>
          <Label htmlFor='platform-org-id'>{t('Organization ID')}</Label>
          <Input
            id='platform-org-id'
            inputMode='numeric'
            value={id}
            disabled={busy || !!preview}
            onChange={(event) => {
              setId(event.target.value)
              setState(null)
              setReason('')
              setNotice('')
            }}
          />
        </div>
        <Button
          type='submit'
          disabled={busy || !!preview || !organizationId.safeParse(id).success}
        >
          {t('Look up organization')}
        </Button>
      </form>
      {notice && <p role='status'>{t(notice)}</p>}
      {state && (
        <section
          className='space-y-3 rounded-md border p-4'
          aria-label={t('Organization state')}
        >
          <h3 className='font-semibold'>
            {state.name} ({state.organization_id})
          </h3>
          <p>
            {t('Platform status')}:{' '}
            {state.platform_disabled ? t('Disabled') : t('Enabled')}
          </p>
          {state.self_disabled && <p>{t('Disabled by organization owner')}</p>}
          {state.dissolved && <p>{t('Dissolved')}</p>}
          {!state.dissolved && (
            <>
              {!state.platform_disabled && (
                <div className='space-y-2'>
                  <Label htmlFor='platform-org-reason'>
                    {t('Reason (optional)')}
                  </Label>
                  <Input
                    id='platform-org-reason'
                    value={reason}
                    disabled={busy || !!preview}
                    onChange={(event) => setReason(event.target.value)}
                  />
                </div>
              )}
              <Button
                type='button'
                variant={state.platform_disabled ? 'outline' : 'destructive'}
                disabled={busy || !!preview || [...reason].length > 128}
                onClick={() => void perform('preview')}
              >
                {action}
              </Button>
            </>
          )}
        </section>
      )}
      <ConfirmDialog
        open={!!preview}
        onOpenChange={(open) => {
          if (!open) setPreview(null)
        }}
        title={t('Confirm organization status change')}
        desc={
          state && preview ? (
            <div className='space-y-2'>
              <p>
                {t('Confirm {{action}} for {{name}} ({{id}}).', {
                  action,
                  name: state.name,
                  id: state.organization_id,
                })}
              </p>
              {preview.context.command.disabled && (
                <p>
                  {t(
                    'Disabling this organization revokes its pending invitations and cancels any pending ownership transfer.'
                  )}
                </p>
              )}
              {preview.context.command.reason && (
                <p>
                  {t('Reason')}: {preview.context.command.reason}
                </p>
              )}
            </div>
          ) : (
            ''
          )
        }
        confirmText={action}
        destructive={preview?.context.command.disabled}
        handleConfirm={() => void perform('apply')}
      />
      <SecureVerificationDialog {...verification.dialogProps} />
    </div>
  )
}
