import { Dialog as DialogPrimitive } from '@base-ui/react/dialog'
import { createContext, useCallback, useContext, useLayoutEffect, useRef, useState } from 'react'
import type { ComponentProps, Ref } from 'react'
import { cn } from '../../lib/cn.ts'

export type DialogProps = DialogPrimitive.Root.Props & {
  /**
   * When false, an Escape key press cannot dismiss the dialog (for example
   * while a destructive mutation is in flight). Base UI reports the reason on
   * `onOpenChange`, so the guard cancels only the escape-key path and still
   * allows close-button / outside-press dismissal.
   */
  closeOnEscape?: boolean
}

/**
 * Open state as the root last committed it (controlled `open` prop, or the
 * uncontrolled state tracked through `onOpenChange`). DialogContent reads it to
 * release background `inert` the moment closing starts, before Base UI hands
 * focus back to the trigger, instead of after the exit transition.
 */
const DialogOpenContext = createContext<boolean | null>(null)

/** Accessible modal root over @base-ui/react Dialog. */
export function Dialog({ closeOnEscape = true, onOpenChange, ...props }: DialogProps) {
  const [uncontrolledOpen, setUncontrolledOpen] = useState(props.defaultOpen ?? false)
  const open = props.open ?? uncontrolledOpen
  return (
    <DialogOpenContext.Provider value={open}>
      <DialogPrimitive.Root
        {...props}
        onOpenChange={(next, details) => {
          if (!next && !closeOnEscape && details.reason === 'escape-key') {
            details.cancel()
            return
          }
          onOpenChange?.(next, details)
          if (!details.isCanceled) setUncontrolledOpen(next)
        }}
      />
    </DialogOpenContext.Provider>
  )
}

export const DialogTrigger = DialogPrimitive.Trigger
export const DialogClose = DialogPrimitive.Close

export function DialogTitle({ className, ...props }: DialogPrimitive.Title.Props) {
  return (
    <DialogPrimitive.Title
      data-slot="dialog-title"
      className={cn('text-[14px] font-semibold tracking-[-0.012em] text-fg', className)}
      {...props}
    />
  )
}

export function DialogDescription({ className, ...props }: DialogPrimitive.Description.Props) {
  return (
    <DialogPrimitive.Description
      data-slot="dialog-description"
      className={cn('text-[12px] leading-5 text-fg-muted', className)}
      {...props}
    />
  )
}

export type DialogContentProps = DialogPrimitive.Popup.Props & {
  ref?: Ref<HTMLDivElement>
  /**
   * Skip the enter/exit transition entirely. Use for keyboard-triggered,
   * many-times-a-day surfaces (⌘K palette, `?` shortcut sheet) that must be
   * fully opaque on their first frame. Pointer-opened occasional modals keep
   * the default 150ms fade + scale.
   */
  instant?: boolean
}

// Enter: 150ms ease-kovo fade (+ .98 scale on the popup). Exit is shorter
// (100ms) so dismissal feels immediate. Origin stays centred for modals.
const BACKDROP_MOTION =
  'transition-opacity duration-150 ease-kovo data-[ending-style]:duration-100 data-[ending-style]:opacity-0 data-[starting-style]:opacity-0'
const POPUP_MOTION = [
  'transition-[opacity,scale] duration-150 ease-kovo data-[ending-style]:duration-100',
  'data-[ending-style]:scale-[.98] data-[ending-style]:opacity-0',
  'data-[starting-style]:scale-[.98] data-[starting-style]:opacity-0',
].join(' ')
const NO_MOTION = 'transition-none duration-0'

const TABBABLE_SELECTOR = [
  'a[href]', 'area[href]', 'button', 'input', 'select', 'textarea', 'iframe', 'summary',
  'audio[controls]', 'video[controls]', '[contenteditable]:not([contenteditable="false"])', '[tabindex]',
].join(',')

/** Keyboard-reachable descendants of `root` in DOM order (enabled, rendered, not inert, tabIndex >= 0). */
function tabbablesIn(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(TABBABLE_SELECTOR)].filter(el =>
    el.tabIndex >= 0
    && !(el as HTMLButtonElement).disabled
    && !el.closest('[inert]')
    && el.getClientRects().length > 0
    && getComputedStyle(el).visibility !== 'hidden')
}

// Open modal popups, innermost last: only the top one handles Tab.
const openTraps: HTMLElement[] = []
// How many open traps hold each background element inert (overlapping modals release in any order).
const inertHolds = new Map<Element, number>()
const SKIP_INERT = new Set(['SCRIPT', 'STYLE', 'LINK', 'TEMPLATE', 'NOSCRIPT'])

/**
 * Airtight modal focus containment for `popup` until the returned cleanup runs:
 * every <body> child outside the popup's portal becomes `inert` (Base UI only
 * sets aria-hidden), and Tab / Shift+Tab wrap synchronously at the popup edges.
 */
function containFocus(popup: HTMLElement): () => void {
  const doc = popup.ownerDocument
  const portalRoot = popup.closest('[data-base-ui-portal]') ?? popup
  const held: Element[] = []
  for (const child of doc.body.children) {
    if (child.contains(portalRoot) || SKIP_INERT.has(child.tagName)) continue
    const holds = inertHolds.get(child)
    if (holds) inertHolds.set(child, holds + 1)
    else if (child instanceof HTMLElement && !child.inert) {
      child.inert = true
      inertHolds.set(child, 1)
    } else continue
    held.push(child)
  }
  openTraps.push(popup)

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key !== 'Tab' || event.altKey || event.ctrlKey || event.metaKey || event.defaultPrevented) return
    if (openTraps.at(-1) !== popup) return
    const tabbables = tabbablesIn(popup)
    const active = doc.activeElement
    const first = tabbables[0]
    const last = tabbables.at(-1)
    const move = (target: HTMLElement | undefined) => {
      event.preventDefault()
      ;(target ?? popup).focus()
    }
    if (!first || !last) return move(undefined)
    if (!active || !popup.contains(active)) {
      // Focus sits in a popover/menu layered above this dialog: let that layer handle Tab.
      const inOtherLayer = active && active !== doc.body && !active.closest('[data-base-ui-focus-guard]')
        && !held.some(el => el.contains(active))
      if (inOtherLayer) return
      return move(event.shiftKey ? last : first)
    }
    const position = (el: HTMLElement) => active.compareDocumentPosition(el)
    if (event.shiftKey) {
      if (active === popup || !tabbables.some(el => el !== active && position(el) & Node.DOCUMENT_POSITION_PRECEDING)) move(last)
    } else if (!tabbables.some(el => el !== active && position(el) & Node.DOCUMENT_POSITION_FOLLOWING)) {
      move(first)
    }
  }
  doc.addEventListener('keydown', onKeyDown, true)

  return () => {
    doc.removeEventListener('keydown', onKeyDown, true)
    const index = openTraps.lastIndexOf(popup)
    if (index >= 0) openTraps.splice(index, 1)
    for (const el of held) {
      const holds = (inertHolds.get(el) ?? 1) - 1
      if (holds > 0) inertHolds.set(el, holds)
      else {
        inertHolds.delete(el)
        ;(el as HTMLElement).inert = false
      }
    }
  }
}

/**
 * Portal-rendered content: a single-border panel over a soft scrim, centred in
 * a scrollable viewport. Base UI moves initial focus in and restores it on
 * close; `containFocus` makes the trap airtight: Tab / Shift+Tab wrap
 * synchronously at the popup's edges (Base UI's focus guards only redirect on
 * the next animation frame, so fast or repeated Tab presses walked out into
 * the app shell) and every background sibling of the portal is `inert` while open.
 */
export function DialogContent({ className, children, instant = false, ref, ...props }: DialogContentProps) {
  const open = useContext(DialogOpenContext) ?? true
  const [popup, setPopup] = useState<HTMLDivElement | null>(null)
  const forwardedRef = useRef(ref)
  forwardedRef.current = ref
  const popupRef = useCallback((node: HTMLDivElement | null) => {
    setPopup(node)
    const target = forwardedRef.current
    if (typeof target === 'function') target(node)
    else if (target) target.current = node
  }, [])
  useLayoutEffect(() => {
    if (!open || !popup) return
    return containFocus(popup)
  }, [open, popup])
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Backdrop
        data-slot="dialog-backdrop"
        className={cn('fixed inset-0 z-[60] bg-scrim', instant ? NO_MOTION : BACKDROP_MOTION)}
      />
      <DialogPrimitive.Viewport
        data-slot="dialog-viewport"
        className="fixed inset-0 z-[60] flex items-center justify-center overflow-y-auto p-4"
      >
        <DialogPrimitive.Popup
          data-slot="dialog-content"
          className={cn(
            'w-full max-w-[520px] rounded-card border border-line-2 bg-panel text-fg shadow-popover outline-none',
            instant ? NO_MOTION : POPUP_MOTION,
            className,
          )}
          {...props}
          ref={popupRef}
        >
          {children}
        </DialogPrimitive.Popup>
      </DialogPrimitive.Viewport>
    </DialogPrimitive.Portal>
  )
}

export function DialogHeader({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="dialog-header" className={cn('flex flex-col gap-1 px-4 pb-2 pt-4', className)} {...props} />
}

export function DialogBody({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="dialog-body" className={cn('px-4 py-2 text-[12.5px] text-fg-muted', className)} {...props} />
}

export function DialogFooter({ className, ...props }: ComponentProps<'div'>) {
  return (
    <div
      data-slot="dialog-footer"
      className={cn('flex items-center justify-end gap-2 border-t border-line bg-sunk px-4 py-2.5', className)}
      {...props}
    />
  )
}
