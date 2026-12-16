import React, { useEffect, useRef } from 'react'

// Modal window on the native <dialog>: focus trap, Esc and inert background come with it.
// variant "drawer" is the topic sidebar; "modal" is centred (a bottom sheet on phones).
export function Dialog({ label, variant = 'modal', onClose, children }: { label: string; variant?: 'modal' | 'drawer'; onClose: () => void; children: React.ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const pressedBackdrop = useRef(false)
  useEffect(() => {
    const dialog = ref.current!
    if (!dialog.open) dialog.showModal()
    dialog.querySelector<HTMLElement>('[data-autofocus]')?.focus()
  }, [])
  return <dialog ref={ref} className={variant} aria-label={label} onClose={onClose}
    onPointerDown={e => { pressedBackdrop.current = e.target === e.currentTarget }}
    onClick={e => { if (pressedBackdrop.current && e.target === e.currentTarget) onClose() }}>
    <div className="dialog-body">
      <div className="dialog-head"><h2>{label}</h2><button className="icon" aria-label="Close" onClick={onClose}><Icon name="close"/></button></div>
      {children}
    </div>
  </dialog>
}

const paths = {
  menu: 'M4 6h16M4 12h16M4 18h16',
  close: 'M6 6l12 12M18 6L6 18',
  plus: 'M12 5v14M5 12h14',
  link: 'M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1',
  send: 'M4 12l16-8-6 16-3-7z',
  more: 'M12 5h.01M12 12h.01M12 19h.01',
  trash: 'M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13M10 11v5M14 11v5',
  pin: 'M9 4h6l-1 6 4 4H6l4-4zM12 14v6',
  bell: 'M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4',
  up: 'M12 19V5M6 11l6-6 6 6',
}
export const Icon = ({ name }: { name: keyof typeof paths }) =>
  <svg className={`i i-${name}`} viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth={name === 'more' ? 3 : 1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]}/></svg>
