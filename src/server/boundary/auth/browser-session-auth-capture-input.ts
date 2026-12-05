/**
 * Operator mouse/keyboard input forwarded to an interactive capture page over CDP `Input.*`
 * (split from `browser-session-auth.ts`).
 */

export interface CaptureMouseInput {
  type: 'mousePressed' | 'mouseReleased' | 'mouseMoved' | 'mouseWheel'
  x: number
  y: number
  button?: 'none' | 'left' | 'middle' | 'right'
  clickCount?: number
  deltaX?: number
  deltaY?: number
  modifiers?: number
}

export interface CaptureKeyInput {
  type: 'keyDown' | 'keyUp' | 'char' | 'insertText'
  key?: string
  code?: string
  text?: string
  windowsVirtualKeyCode?: number
  modifiers?: number
}

export interface PlaywrightCdpSessionLike {
  send(method: string, params?: Record<string, unknown>): Promise<unknown>
  on(event: string, listener: (payload: Record<string, unknown>) => void): void
  detach?(): Promise<void>
}

/** Forwards one clamped operator mouse event (viewport-bounded coordinates) to the capture page. */
export async function dispatchCaptureMouseInput(
  cdp: PlaywrightCdpSessionLike,
  viewport: { width: number; height: number },
  input: CaptureMouseInput,
): Promise<void> {
  const x = Math.max(
    0,
    Math.min(viewport.width, Number.isFinite(input.x) ? Math.round(input.x) : 0),
  )
  const y = Math.max(
    0,
    Math.min(viewport.height, Number.isFinite(input.y) ? Math.round(input.y) : 0),
  )
  const button =
    input.button ?? (input.type === 'mouseMoved' || input.type === 'mouseWheel' ? 'none' : 'left')
  const params: Record<string, unknown> = {
    type: input.type,
    x,
    y,
    button,
    modifiers: typeof input.modifiers === 'number' ? input.modifiers : 0,
  }
  if (input.type === 'mousePressed' || input.type === 'mouseReleased') {
    params.clickCount = Math.max(1, Math.min(3, Math.floor(input.clickCount ?? 1)))
  }
  if (input.type === 'mouseWheel') {
    params.deltaX = Number.isFinite(input.deltaX) ? input.deltaX : 0
    params.deltaY = Number.isFinite(input.deltaY) ? input.deltaY : 0
  }
  await cdp.send('Input.dispatchMouseEvent', params)
}

/** Forwards one operator keyboard event (or bounded `insertText`) to the capture page. */
export async function dispatchCaptureKeyInput(
  cdp: PlaywrightCdpSessionLike,
  input: CaptureKeyInput,
): Promise<void> {
  if (input.type === 'insertText') {
    if (typeof input.text === 'string' && input.text.length > 0) {
      await cdp.send('Input.insertText', { text: input.text.slice(0, 4096) })
    }
    return
  }
  const params: Record<string, unknown> = {
    type: input.type,
    modifiers: typeof input.modifiers === 'number' ? input.modifiers : 0,
  }
  if (typeof input.key === 'string') params.key = input.key
  if (typeof input.code === 'string') params.code = input.code
  if (typeof input.text === 'string') params.text = input.text
  if (typeof input.windowsVirtualKeyCode === 'number') {
    params.windowsVirtualKeyCode = input.windowsVirtualKeyCode
    params.nativeVirtualKeyCode = input.windowsVirtualKeyCode
  }
  await cdp.send('Input.dispatchKeyEvent', params)
}
