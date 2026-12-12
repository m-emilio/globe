import React, {
  useCallback,
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type HTMLAttributes,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";

type FloatingChromeProps = HTMLAttributes<HTMLDivElement> & {
  children: ReactNode;
  /** Extra class names merged with floating-chrome */
  className?: string;
  windowControls?: {
    title: string;
    details: string;
    onClose: () => void;
    href: string;
    standalone?: boolean;
  };
};

type DragState = {
  pointerId: number;
  startX: number;
  startY: number;
  origLeft: number;
  origTop: number;
};

type ResizeState = {
  pointerId: number;
  startX: number;
  startY: number;
  origWidth: number;
  origHeight: number;
  left: number;
  bottom: number;
};

/** Only start a drag from these chrome surfaces — never from scrollable body content. */
const DRAG_HANDLE_SELECTOR = [
  ".un-panel-header",
  ".weather-panel-header",
  ".nearby-panel-header",
  ".transit-panel-header",
  ".activity-header",
  ".menu-section-title",
  ".modal-content > h2",
  ".floating-chrome-drag",
].join(", ");

const INTERACTIVE_SELECTOR =
  "button, a, input, select, textarea, label, option, summary, [role='button'], [role='menuitem'], [contenteditable='true'], .floating-chrome-resize";

/**
 * Wraps a popup/panel so users can drag it (click-hold on the header)
 * and resize it from the bottom-right grip. Unmount (close) fully resets layout.
 */
export function FloatingChrome({
  children,
  className = "",
  style,
  onPointerDown,
  windowControls,
  ...rest
}: FloatingChromeProps) {
  const rootRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<DragState | null>(null);
  const resizeRef = useRef<ResizeState | null>(null);

  // null = use original CSS placement; set after first drag
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  // null = use original CSS size; set only after an explicit user resize
  const [size, setSize] = useState<{ width: number; height: number } | null>(
    null,
  );

  const isMinimized = className.includes("un-panel-minimized");
  const hasWindowControls = Boolean(windowControls);
  const [expanded, setExpanded] = useState(Boolean(windowControls?.standalone));
  const resizeMapWindow = useCallback((left: number, bottom: number, width: number, height: number) => {
    const maxWidth = Math.max(1, window.innerWidth - 16);
    const maxHeight = Math.max(1, window.innerHeight - 16);
    const nextWidth = Math.min(maxWidth, Math.max(240, width));
    const nextHeight = Math.min(maxHeight, Math.max(160, height));
    setSize({ width: nextWidth, height: nextHeight });
    setPos({
      left: Math.min(Math.max(8, left), window.innerWidth - nextWidth - 8),
      top: Math.min(Math.max(8, bottom - nextHeight), window.innerHeight - nextHeight - 8),
    });
  }, []);

  const onDragPointerDown = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      onPointerDown?.(e);
      if (e.defaultPrevented || expanded) return;
      if (e.button !== 0) return;

      const target = e.target;
      if (!(target instanceof Element)) return;

      // Never steal events from buttons/links/inputs
      if (target.closest(INTERACTIVE_SELECTOR)) return;

      // Only drag from the header / designated handle — body stays free for scroll
      if (!target.closest(DRAG_HANDLE_SELECTOR)) return;

      const el = rootRef.current;
      if (!el) return;

      const rect = el.getBoundingClientRect();
      dragRef.current = {
        pointerId: e.pointerId,
        startX: e.clientX,
        startY: e.clientY,
        origLeft: rect.left,
        origTop: rect.top,
      };

      // Anchor with left/top only — do not lock height/width (avoids minimize + scroll glitches)
      setPos({ left: rect.left, top: rect.top });

      try {
        el.setPointerCapture(e.pointerId);
      } catch {
        // ignore
      }
      // Keep default touch scrolling behavior elsewhere; only prevent text selection while dragging
      e.preventDefault();
    },
    [onPointerDown, expanded],
  );

  const onResizePointerDown = useCallback(
    (e: ReactPointerEvent<HTMLElement>) => {
      e.stopPropagation();
      e.preventDefault();
      if (e.button !== 0) return;

      const el = rootRef.current;
      if (!el) return;

      // Visual box only — avoid content-scroll height when measuring
      const rect = el.getBoundingClientRect();
      resizeRef.current = {
        pointerId: e.pointerId,
        startX: e.clientX,
        startY: e.clientY,
        origWidth: rect.width,
        origHeight: rect.height,
        left: rect.left,
        bottom: rect.bottom,
      };

      // Keep position stable while resizing (switch to left/top anchors)
      setPos((prev) => prev ?? { left: rect.left, top: rect.top });
      setSize({ width: rect.width, height: rect.height });

      try {
        // Capture on the panel root so the grip stays under the pointer
        // even if the handle reflows mid-drag.
        el.setPointerCapture(e.pointerId);
      } catch {
        try {
          e.currentTarget.setPointerCapture(e.pointerId);
        } catch {
          // ignore
        }
      }
    },
    [],
  );

  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      const el = rootRef.current;

      if (dragRef.current && e.pointerId === dragRef.current.pointerId) {
        e.preventDefault();
        const { startX, startY, origLeft, origTop } = dragRef.current;
        const dx = e.clientX - startX;
        const dy = e.clientY - startY;
        const width = el?.getBoundingClientRect().width ?? 200;
        const height = el?.getBoundingClientRect().height ?? 120;
        const maxLeft = Math.max(0, window.innerWidth - (hasWindowControls ? width : Math.min(width, 80)));
        const maxTop = Math.max(0, window.innerHeight - (hasWindowControls ? height : Math.min(height, 48)));
        setPos({
          left: Math.min(Math.max(0, origLeft + dx), maxLeft),
          top: Math.min(Math.max(0, origTop + dy), maxTop),
        });
        return;
      }

      if (resizeRef.current && e.pointerId === resizeRef.current.pointerId) {
        e.preventDefault();
        const { startX, startY, origWidth, origHeight, left, bottom } = resizeRef.current;
        if (hasWindowControls) {
          resizeMapWindow(left, bottom, origWidth + e.clientX - startX, origHeight + startY - e.clientY);
          return;
        }
        const minW = 220;
        const minH = 140;
        // Leave room so the panel never leaves the viewport
        const originLeft = el?.getBoundingClientRect().left ?? 0;
        const originTop = el?.getBoundingClientRect().top ?? 0;
        const maxW = Math.max(minW, window.innerWidth - originLeft - 8);
        const maxH = Math.max(minH, window.innerHeight - originTop - 8);
        const nextW = Math.min(
          maxW,
          Math.max(minW, origWidth + (e.clientX - startX)),
        );
        const nextH = Math.min(
          maxH,
          Math.max(minH, origHeight + (e.clientY - startY)),
        );
        setSize({ width: nextW, height: nextH });
      }
    };

    const onUp = (e: PointerEvent) => {
      if (dragRef.current && e.pointerId === dragRef.current.pointerId) {
        dragRef.current = null;
      }
      if (resizeRef.current && e.pointerId === resizeRef.current.pointerId) {
        resizeRef.current = null;
      }
    };

    window.addEventListener("pointermove", onMove, { passive: false });
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    };
  }, [hasWindowControls, resizeMapWindow]);

  useEffect(() => {
    if (!hasWindowControls || expanded || !pos) return;
    const keepOnScreen = () => {
      const rect = rootRef.current?.getBoundingClientRect();
      if (rect && (rect.right > window.innerWidth || rect.bottom > window.innerHeight)) {
        resizeMapWindow(rect.left, rect.bottom, rect.width, rect.height);
      }
    };
    keepOnScreen();
    window.addEventListener("resize", keepOnScreen);
    return () => window.removeEventListener("resize", keepOnScreen);
  }, [expanded, hasWindowControls, pos, resizeMapWindow]);

  const mergedStyle: CSSProperties = {
    ...style,
    ...(pos
      ? {
          position: "fixed",
          left: pos.left,
          top: pos.top,
          right: "auto",
          bottom: "auto",
          margin: 0,
        }
      : null),
    ...(size
      ? {
          width: size.width,
          maxWidth: "none",
          // While minimized, never force a tall locked height
          ...(isMinimized
            ? { height: "auto", maxHeight: "none" }
            : {
                height: size.height,
                maxHeight: "none",
                // Keep chrome layout stable so the grip never scrolls away
                overflow: "hidden",
              }),
        }
      : null),
    ...(expanded ? {
      top: "max(8px, var(--safe-top))",
      right: "max(8px, var(--safe-right))",
      bottom: "max(8px, var(--safe-bottom))",
      left: "max(8px, var(--safe-left))",
      width: "auto",
      height: "auto",
      maxWidth: "none",
      maxHeight: "none",
      margin: 0,
      zIndex: 1220,
    } : null),
  };

  return (
    <div
      ref={rootRef}
      className={["floating-chrome", className].filter(Boolean).join(" ")}
      data-resized={size ? "true" : undefined}
      {...rest}
      style={mergedStyle}
      onPointerDown={onDragPointerDown}
      onKeyDown={(event) => {
        rest.onKeyDown?.(event);
        if (event.defaultPrevented || !windowControls || windowControls.standalone || event.key !== "Escape") return;
        event.preventDefault();
        event.stopPropagation();
        if (expanded) setExpanded(false);
        else windowControls.onClose();
      }}
    >
      {windowControls ? (
        <>
          <div className="nearby-panel-header map-window-header">
            <div>
              <h3>{windowControls.title}</h3>
              <span>{windowControls.details}</span>
            </div>
            <div className="activity-header-actions">
              {!expanded && (
                <button type="button" className="activity-window-action activity-resize-handle"
                  aria-label={`Resize ${windowControls.title}`}
                  title="Drag or use arrow keys to resize. Home resets."
                  onPointerDown={onResizePointerDown}
                  onKeyDown={(event) => {
                    if (event.key === "Home") {
                      event.preventDefault();
                      setPos(null);
                      setSize(null);
                      return;
                    }
                    const dw = event.key === "ArrowRight" ? 32 : event.key === "ArrowLeft" ? -32 : 0;
                    const dh = event.key === "ArrowUp" ? 32 : event.key === "ArrowDown" ? -32 : 0;
                    const rect = rootRef.current?.getBoundingClientRect();
                    if ((!dw && !dh) || !rect) return;
                    event.preventDefault();
                    resizeMapWindow(rect.left, rect.bottom, rect.width + dw, rect.height + dh);
                  }}
                >⤢</button>
              )}
              {windowControls.standalone ? (
                <a className="activity-window-action activity-globe-link" href="/">← Globe</a>
              ) : (
                <a className="activity-window-action" href={windowControls.href} target="_blank"
                  rel="noopener noreferrer" aria-label={`Open ${windowControls.title} in new tab`} title="New tab"
                ><i className="activity-popout-icon" aria-hidden="true" /></a>
              )}
              <button type="button" className="activity-window-action"
                aria-label={expanded ? "Restore map window size" : "Make map window full screen"}
                onClick={() => setExpanded((value) => !value)}
                title={expanded ? "Restore size" : "Full screen"}
              >{expanded ? "▣" : "⛶"}</button>
              <button type="button" className="activity-close-btn"
                aria-label={`Close ${windowControls.title}`} onClick={windowControls.onClose}
              >×</button>
            </div>
          </div>
          <div className="map-window-content">{children}</div>
        </>
      ) : children}
      {!isMinimized && !windowControls && (
        <div
          className="floating-chrome-resize"
          onPointerDown={onResizePointerDown}
          aria-hidden="true"
          title="Drag to resize"
        />
      )}
    </div>
  );
}
