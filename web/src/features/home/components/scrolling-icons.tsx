/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { cn } from '@/lib/utils'

import { IconCard } from './icon-card'

interface ScrollingIconsProps {
  icons: readonly string[]
  direction?: 'up' | 'down'
  className?: string
}

/**
 * Scrolling icon column with seamless loop animation
 */
export function ScrollingIcons({
  icons,
  direction = 'up',
  className,
}: ScrollingIconsProps) {
  const animationClass =
    direction === 'up' ? 'animate-scroll-up' : 'animate-scroll-down'

  // Equal names have no separate identity in the input. Number only copies
  // of that name so inserting or moving a different icon preserves its cards.
  const copies = new Map<string, number>()
  const cards = icons.map((name) => {
    const copy = copies.get(name) ?? 0
    copies.set(name, copy + 1)
    return { name, key: `${name}:${copy}` }
  })

  return (
    <div
      className={cn(
        'scroll-container hidden h-[360px] overflow-hidden lg:block',
        className
      )}
    >
      <div className={cn('flex flex-col gap-5', animationClass)}>
        {/* First set */}
        {cards.map((card) => (
          <IconCard
            key={`${direction}-original-${card.key}`}
            iconName={card.name}
          />
        ))}
        {/* Duplicate set for seamless loop */}
        {cards.map((card) => (
          <IconCard
            key={`${direction}-repeat-${card.key}`}
            iconName={card.name}
            className='aria-hidden'
          />
        ))}
      </div>
    </div>
  )
}
