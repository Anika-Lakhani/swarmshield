import { useEffect, useRef, useState } from "react";
import type { Scene } from "@/lib/deck/scenes";
export function ScaledSlide({
  scene,
  step = 4,
  onEdit,
}: {
  scene: Scene;
  step?: number;
  onEdit?: ((index: number, text: string) => void) | undefined;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(0);
  useEffect(() => {
    const node = ref.current;
    if (!node) return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry)
        setScale(Math.min(entry.contentRect.width / 1920, entry.contentRect.height / 1080));
    });
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  return (
    <div ref={ref} className="scaled-stage">
      <div className="slide-content" style={{ transform: `scale(${scale})` }}>
        {scene.elements.map((e, i) => {
          if (e.reveal && e.reveal > step) return null;
          if (e.kind === "line")
            return (
              <svg
                key={i}
                className={`scene-line tone-${e.tone ?? "border"}`}
                viewBox="0 0 1920 1080"
              >
                <defs>
                  <marker
                    id={`arrow-${scene.id}-${i}`}
                    markerWidth="8"
                    markerHeight="8"
                    refX="6"
                    refY="3"
                    orient="auto"
                  >
                    <path d="M0,0 L0,6 L6,3 z" fill="currentColor" />
                  </marker>
                </defs>
                <line
                  x1={e.x}
                  y1={e.y}
                  x2={e.x + e.w}
                  y2={e.y + e.h}
                  stroke="currentColor"
                  strokeWidth="2"
                  markerEnd={e.arrow ? `url(#arrow-${scene.id}-${i})` : undefined}
                />
              </svg>
            );
          const pos = { left: e.x, top: e.y, width: e.w, height: e.h };
          if (e.kind === "text")
            return (
              <div
                key={i}
                className={`scene-text font-${e.font ?? "body"} tone-${e.tone ?? "ink"} ${e.bold ? "scene-bold" : ""} ${e.align === "center" ? "scene-center" : ""} ${e.text?.includes("[") ? "scene-placeholder" : ""}`}
                style={{ ...pos, fontSize: e.size }}
                contentEditable={Boolean(onEdit)}
                suppressContentEditableWarning
                onBlur={(ev) => onEdit?.(i, ev.currentTarget.innerText)}
              >
                {e.text}
              </div>
            );
          if (e.kind === "table")
            return (
              <table key={i} className="scene-table" style={pos}>
                <tbody>
                  {e.rows?.map((row, ri) => (
                    <tr key={ri}>
                      {row.map((cell, ci) => (
                        <td key={ci}>{cell}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            );
          return (
            <div
              key={i}
              className={`scene-shape shape-${e.kind} fill-${e.fill ?? "bg"} border-${e.tone ?? "border"} ${e.dashed ? "shape-dashed" : ""}`}
              style={{ ...pos, opacity: e.opacity ?? 1 }}
            />
          );
        })}
      </div>
    </div>
  );
}
