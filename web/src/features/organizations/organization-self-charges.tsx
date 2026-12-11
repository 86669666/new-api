import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Button } from '@/components/ui/button'
import {
  Collapsible,
  CollapsibleTrigger,
  CollapsibleContent,
} from '@/components/ui/collapsible'
import { toIntlLocale } from '@/i18n/languages'
import { formatQuota, formatNumber, formatTimestamp } from '@/lib/format'

import { getOrganizationSelfCharges } from './api'

type ChargeListProps = { actorId: number; sid: string; orgId: string }

export function OrganizationSelfCharges(props: ChargeListProps) {
  const { t } = useTranslation()
  return (
    <Collapsible>
      <CollapsibleTrigger render={<Button variant='outline' size='sm' />}>
        {t('My charges in this organization')}
      </CollapsibleTrigger>
      <CollapsibleContent>
        <ChargeList {...props} />
      </CollapsibleContent>
    </Collapsible>
  )
}

function ChargeList(props: ChargeListProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [cursors, setCursors] = useState(['0'])
  const afterId = cursors.at(-1) ?? '0'
  const query = useQuery({
    queryKey: [
      'organizations',
      props.actorId,
      props.sid,
      props.orgId,
      'self-charges',
      afterId,
    ],
    queryFn: ({ signal }) =>
      getOrganizationSelfCharges(
        props.actorId,
        props.sid,
        props.orgId,
        afterId,
        signal
      ),
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: 'always',
    meta: { errorToast: false },
  })
  if (query.isFetching || query.isPending) return <LoadingState />
  if (query.isError) {
    return (
      <ErrorState
        title={t('Unable to load charges')}
        onRetry={() => void query.refetch()}
      />
    )
  }
  const next = query.data.next_after_id
  return (
    <section
      aria-label={t('My charges in this organization')}
      className='space-y-2 py-2'
    >
      {query.data.items.length === 0 && (
        <EmptyState title={t('No records')} className='min-h-0' />
      )}
      <ul className='divide-y text-sm'>
        {query.data.items.map((charge) => {
          const units = Number(charge.actual)
          return (
            <li key={charge.charge_id} className='space-y-1 py-2'>
              <p className='font-medium'>
                {t('Charge #{{id}}', { id: charge.charge_id })}
              </p>
              <p>
                {t('Charged {{amount}} ({{units}} quota units)', {
                  amount: formatQuota(units),
                  units: formatNumber(units, locale),
                })}
              </p>
              <p>
                {t('Settled on {{date}}', {
                  date: formatTimestamp(charge.settled_at),
                })}
              </p>
              {charge.state === 'refunded' &&
                charge.refunded_at !== undefined && (
                  <p>
                    {t('Fully refunded on {{date}} · Net paid {{amount}}', {
                      date: formatTimestamp(charge.refunded_at),
                      amount: formatQuota(0),
                    })}
                  </p>
                )}
            </li>
          )
        })}
      </ul>
      {(cursors.length > 1 || next) && (
        <div className='flex justify-between gap-2'>
          <Button
            variant='outline'
            size='sm'
            disabled={cursors.length === 1}
            onClick={() => setCursors((c) => c.slice(0, -1))}
          >
            {t('Previous')}
          </Button>
          <Button
            variant='outline'
            size='sm'
            disabled={!next}
            onClick={() => {
              if (next) setCursors((c) => [...c, next])
            }}
          >
            {t('Next')}
          </Button>
        </div>
      )}
    </section>
  )
}
