import type { Background, Element, Scene, Tone, Variant } from "./scenes";
import { parseRich, SWARM_LINES, SWARM_NODES, type RunStyle } from "./rich";

// PowerPoint can't do CSS gradients or glows, so each style maps to its closest solid look.
export const exportPalette: Record<Tone, string> = {
  bg: "0B0F17",
  panel: "141A26",
  border: "232B3B",
  ink: "E8ECF2",
  soft: "BFC7D5",
  muted: "8A94A6",
  dim: "5B6576",
  rose: "D9B8BC",
  cyan: "22D3EE",
  coral: "FF5C5C",
  mint: "34D399",
};
const backgrounds: Record<Background, string> = {
  corner: "0D141E",
  hook: "0D1720",
  gap: "160E13",
  center: "0D1720",
};
type Look = { fill?: string; line?: string; width?: number; dash?: boolean; radius?: number };
const variants: Record<Variant, Look> = {
  card: { fill: "131A27", line: "232B3B", width: 1, radius: 0.2 },
  dark: { fill: "121823", line: "232B3B", width: 1, radius: 0.2 },
  flat: { fill: "121822", line: "232B3B", width: 1, radius: 0.16 },
  mint: { fill: "0E231E", line: "34D399", width: 2, radius: 0.2 },
  cyan: { fill: "0F2733", line: "22D3EE", width: 2, radius: 0.2 },
  coral: { fill: "1F1216", line: "FF5C5C", width: 1, radius: 0.2 },
  wide: { fill: "0F2C2E", line: "34D399", width: 2, radius: 0.2 },
  outline: { fill: "0E1A24", line: "22D3EE", width: 2, radius: 0.12 },
  dashed: { fill: "0B0F17", line: "8A94A6", width: 2, dash: true, radius: 0.16 },
  pill: { line: "232B3B", width: 2, dash: true, radius: 0.24 },
  ring: { fill: "10303A", line: "22D3EE", width: 2 },
  core: { fill: "22D3EE" },
  chip: { fill: "0B0F17", line: "232B3B", width: 1, radius: 0.12 },
  "chip-mint": { fill: "0F2A24", line: "34D399", width: 1, radius: 0.12 },
};
const runColor: Record<RunStyle, Tone> = { b: "ink", cyan: "cyan", cb: "cyan", mint: "mint" };
const fontFace = (e: Element) =>
  e.font === "display" ? "Space Grotesk" : e.font === "mono" ? "JetBrains Mono" : "Inter";

/** Fetches an image as a data URL (browser). Return null to leave the image out. */
export type ImageLoader = (src: string) => Promise<string | null>;
const fetchImage: ImageLoader = async (src) => {
  try {
    const blob = await (await fetch(src)).blob();
    return await new Promise((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result as string);
      reader.onerror = () => resolve(null);
      reader.readAsDataURL(blob);
    });
  } catch {
    return null;
  }
};

export async function makePowerPoint(scenes: Scene[], loadImage: ImageLoader = fetchImage) {
  const { default: PptxGenJS } = await import("pptxgenjs");
  const pptx = new PptxGenJS();
  pptx.defineLayout({ name: "SWARMSHIELD", width: 20, height: 11.25 });
  pptx.layout = "SWARMSHIELD";
  pptx.title = "SwarmShield — SpeedHacks 2026";
  pptx.subject = "A security team of one gets a swarm.";
  pptx.author = "SwarmShield";
  pptx.theme = { headFontFace: "Space Grotesk", bodyFontFace: "Inter" };
  const images = new Map<string, string | null>();
  for (const scene of scenes) {
    const s = pptx.addSlide();
    s.background = { color: backgrounds[scene.bg ?? "corner"] };
    s.addNotes(scene.notes);
    for (const e of scene.elements) {
      const box = { x: e.x / 96, y: e.y / 96, w: e.w / 96, h: e.h / 96 };
      if (e.kind === "text") {
        const base = e.gradient === "cyan" ? "cyan" : (e.tone ?? "ink");
        s.addText(
          parseRich(e.text ?? "").map((run) => ({
            text: run.text,
            options: {
              color: exportPalette[run.style ? runColor[run.style] : base],
              bold: run.style === "b" || run.style === "cb" || (e.bold ?? false),
            },
          })),
          {
            ...box,
            fontFace: fontFace(e),
            fontSize: (e.size ?? 32) * 0.75,
            align: e.align ?? "left",
            valign: "top",
            margin: 0,
            paraSpaceAfter: 0,
            ...(e.tracking ? { charSpacing: e.tracking * 0.75 } : {}),
            ...(e.strike ? { strike: "sngStrike" as const } : {}),
          },
        );
      } else if (e.kind === "image" && e.src) {
        if (!images.has(e.src)) images.set(e.src, await loadImage(e.src));
        const data = images.get(e.src);
        if (data) s.addImage({ ...box, data });
      } else if (e.kind === "swarm") {
        // The decorative network, drawn as faint lines and dots.
        const k = e.w / 900;
        const px = (x: number) => (e.flip ? e.x + e.w - x * k : e.x + x * k) / 96;
        const transparency = Math.round(100 - (e.opacity ?? 0.5) * 50);
        const color = exportPalette[e.tone ?? "cyan"];
        for (const [x1, y1, x2, y2] of SWARM_LINES) {
          const [ax, bx] = [px(x1), px(x2)];
          s.addShape("line", {
            x: Math.min(ax, bx),
            y: (e.y + Math.min(y1, y2) * k) / 96,
            w: Math.abs(bx - ax),
            h: (Math.abs(y2 - y1) * k) / 96,
            flipH: bx < ax !== y2 < y1,
            line: { color, width: 1, transparency },
          });
        }
        for (const [cx, cy, r, o] of SWARM_NODES) {
          const d = (2 * r * k) / 96;
          s.addShape("ellipse", {
            x: px(cx) - d / 2,
            y: (e.y + cy * k) / 96 - d / 2,
            w: d,
            h: d,
            fill: { color, transparency: Math.round(100 - (e.opacity ?? 0.5) * o * 100) },
            line: { color, transparency: 100 },
          });
        }
      } else if (e.kind === "icon") {
        continue; // icons are decorative; PowerPoint gets the text only
      } else if (e.kind === "table")
        s.addTable(
          (e.rows ?? []).map((row, i) =>
            row.map((text, j) => ({
              text,
              options: {
                color: exportPalette[j === 2 ? "cyan" : j === 1 ? "muted" : "ink"],
                fill: { color: exportPalette.panel },
                bold: i === 0,
                border: { color: exportPalette[j === 2 ? "cyan" : "border"], pt: 1 },
              },
            })),
          ),
          { ...box, fontFace: "Inter", fontSize: 24, margin: 18, autoPage: false },
        );
      else if (e.kind === "line") {
        const flipH = e.w < 0 !== e.h < 0;
        s.addShape("line", {
          x: (e.x + Math.min(0, e.w)) / 96,
          y: (e.y + Math.min(0, e.h)) / 96,
          w: Math.abs(e.w) / 96,
          h: Math.abs(e.h) / 96,
          flipH,
          line: {
            color: exportPalette[e.tone ?? "border"],
            width: (e.width ?? 2) * 0.75,
            dashType: e.dashed ? "dash" : "solid",
            ...(e.arrow
              ? e.w < 0 || e.h < 0
                ? { beginArrowType: "triangle" as const }
                : { endArrowType: "triangle" as const }
              : {}),
          },
        });
      } else {
        const look: Look = e.variant
          ? variants[e.variant]
          : {
              fill: exportPalette[e.fill ?? "bg"],
              line: exportPalette[e.tone ?? "border"],
              width: 1,
              dash: e.dashed ?? false,
            };
        const ellipse = e.kind === "ellipse";
        s.addShape(ellipse ? "ellipse" : look.radius ? "roundRect" : "rect", {
          ...box,
          ...(look.radius && !ellipse ? { rectRadius: look.radius } : {}),
          fill: look.fill ? { color: look.fill } : { color: exportPalette.bg, transparency: 100 },
          line: look.line
            ? { color: look.line, width: look.width ?? 1, dashType: look.dash ? "dash" : "solid" }
            : { color: exportPalette.bg, transparency: 100 },
        });
      }
    }
  }
  return pptx;
}
export async function exportPowerPoint(scenes: Scene[], loadImage?: ImageLoader) {
  const pptx = await makePowerPoint(scenes, loadImage);
  const { default: JSZip } = await import("jszip");
  const zip = await JSZip.loadAsync(await pptx.write({ outputType: "arraybuffer" }));
  // Normalize known generator defects: dangling content types, duplicate shape IDs,
  // and presentation child ordering. This keeps the native file schema-valid.
  const types = zip.file("[Content_Types].xml");
  if (types) {
    const xml = await types.async("string");
    zip.file(
      "[Content_Types].xml",
      xml.replace(/<Override\b[^>]*PartName="([^"]+)"[^>]*\/?\s*>/g, (entry, path: string) =>
        zip.file(path.slice(1)) ? entry : "",
      ),
    );
  }
  for (const path of Object.keys(zip.files).filter((p) => /^ppt\/slides\/slide\d+\.xml$/.test(p))) {
    const entry = zip.file(path);
    if (!entry) continue;
    let id = 0;
    zip.file(
      path,
      (await entry.async("string")).replace(
        /(<p:cNvPr\b[^>]*\bid=")\d+("[^>]*>)/g,
        (_match, start: string, end: string) => `${start}${++id}${end}`,
      ),
    );
  }
  const presentation = zip.file("ppt/presentation.xml");
  if (presentation) {
    let xml = await presentation.async("string");
    const notesMaster = xml.match(/<p:notesMasterIdLst\b[\s\S]*?<\/p:notesMasterIdLst>/)?.[0];
    if (notesMaster)
      xml = xml
        .replace(notesMaster, "")
        .replace("</p:sldMasterIdLst>", `</p:sldMasterIdLst>${notesMaster}`);
    const defaultStyle = xml.match(/<p:defaultTextStyle\b[\s\S]*?<\/p:defaultTextStyle>/)?.[0];
    if (defaultStyle)
      xml = xml
        .replace(defaultStyle, "")
        .replace("</p:presentation>", `${defaultStyle}</p:presentation>`);
    zip.file("ppt/presentation.xml", xml);
  }
  return zip.generateAsync({ type: "arraybuffer", compression: "DEFLATE" });
}
export async function downloadPowerPoint(scenes: Scene[]) {
  const data = await exportPowerPoint(scenes);
  const url = URL.createObjectURL(
    new Blob([data], {
      type: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = "SwarmShield-SpeedHacks-2026.pptx";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
