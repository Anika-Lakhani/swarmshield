import { useEffect, useRef, useState } from "react";
import {
  BadgeCheck,
  CircleCheck,
  Clock,
  Database,
  Globe,
  KeyRound,
  ListChecks,
  Lock,
  Timer,
  TriangleAlert,
  UserCheck,
  Users,
  type LucideIcon,
} from "lucide-react";
import type { Element, IconName, Scene } from "@/lib/deck/scenes";
import { parseRich, SWARM_LINES, SWARM_NODES } from "@/lib/deck/rich";

const ICONS: Record<IconName, LucideIcon> = {
  "badge-check": BadgeCheck,
  users: Users,
  clock: Clock,
  alert: TriangleAlert,
  globe: Globe,
  "list-checks": ListChecks,
  timer: Timer,
  "circle-check": CircleCheck,
  "user-check": UserCheck,
  database: Database,
  lock: Lock,
  key: KeyRound,
};

function RichText({ text }: { text: string }) {
  return (
    <>
      {parseRich(text).map((run, i) =>
        run.style ? (
          <span key={i} className={`run-${run.style}`}>
            {run.text}
          </span>
        ) : (
          run.text
        ),
      )}
    </>
  );
}

function Swarm({ e }: { e: Element }) {
  return (
    <svg
      className={`scene-swarm tone-${e.tone ?? "cyan"}`}
      viewBox="0 0 900 1080"
      style={{
        left: e.x,
        top: e.y,
        width: e.w,
        height: e.h,
        opacity: e.opacity ?? 0.5,
        transform: e.flip ? "scaleX(-1)" : undefined,
      }}
      aria-hidden="true"
    >
      <g stroke="currentColor" strokeOpacity="0.35" strokeWidth="2">
        {SWARM_LINES.map(([x1, y1, x2, y2], i) => (
          <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} />
        ))}
      </g>
      <g fill="currentColor">
        {SWARM_NODES.map(([cx, cy, r, o], i) => (
          <circle key={i} cx={cx} cy={cy} r={r} fillOpacity={o} />
        ))}
      </g>
    </svg>
  );
}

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
      <div
        className={`slide-content bg-${scene.bg ?? "corner"}`}
        style={{ transform: `scale(${scale})` }}
      >
        {scene.elements.map((e, i) => {
          if (e.reveal && e.reveal > step) return null;
          if (e.kind === "swarm") return <Swarm key={i} e={e} />;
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
                    markerWidth="6"
                    markerHeight="6"
                    refX="4.5"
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
                  strokeWidth={e.width ?? 2}
                  strokeDasharray={e.dashed ? "8 6" : undefined}
                  markerEnd={e.arrow ? `url(#arrow-${scene.id}-${i})` : undefined}
                />
              </svg>
            );
          const pos = { left: e.x, top: e.y, width: e.w, height: e.h };
          if (e.kind === "image")
            return (
              <img key={i} className="scene-image" src={e.src} alt="SwarmShield" style={pos} />
            );
          if (e.kind === "icon") {
            const Icon = ICONS[e.icon ?? "badge-check"];
            return (
              <Icon
                key={i}
                className={`scene-icon tone-${e.tone ?? "cyan"}`}
                style={pos}
                strokeWidth={2}
                aria-hidden="true"
              />
            );
          }
          if (e.kind === "text") {
            const classes = [
              "scene-text",
              `font-${e.font ?? "body"}`,
              `tone-${e.tone ?? "ink"}`,
              e.bold && "scene-bold",
              e.align === "center" && "scene-center",
              e.align === "right" && "scene-right",
              e.strike && "scene-strike",
              e.gradient && `text-grad-${e.gradient}`,
              e.text?.includes("[") && "scene-placeholder",
            ];
            return (
              <div
                key={i}
                className={classes.filter(Boolean).join(" ")}
                style={{ ...pos, fontSize: e.size, letterSpacing: e.tracking }}
                contentEditable={Boolean(onEdit)}
                suppressContentEditableWarning
                onBlur={(ev) => onEdit?.(i, ev.currentTarget.innerText)}
              >
                <RichText text={e.text ?? ""} />
              </div>
            );
          }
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
          const look = e.variant
            ? `variant-${e.variant}`
            : `fill-${e.fill ?? "bg"} border-${e.tone ?? "border"} ${e.dashed ? "shape-dashed" : ""}`;
          return (
            <div
              key={i}
              className={`scene-shape shape-${e.kind} ${look}`}
              style={{ ...pos, opacity: e.opacity ?? 1 }}
            />
          );
        })}
      </div>
    </div>
  );
}
