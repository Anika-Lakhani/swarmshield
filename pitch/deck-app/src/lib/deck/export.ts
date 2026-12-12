import type { Scene, Tone } from "./scenes";
// Exact user palette is shared through design-system variables in the browser.
export const exportPalette: Record<Tone, string> = {
  bg: "0B0F17",
  panel: "141A26",
  border: "232B3B",
  ink: "E8ECF2",
  muted: "8A94A6",
  cyan: "22D3EE",
  coral: "FF5C5C",
  mint: "34D399",
};
export async function makePowerPoint(scenes: Scene[]) {
  const { default: PptxGenJS } = await import("pptxgenjs");
  const pptx = new PptxGenJS();
  pptx.defineLayout({ name: "SWARMSHIELD", width: 20, height: 11.25 });
  pptx.layout = "SWARMSHIELD";
  pptx.title = "SwarmShield — SpeedHacks 2026";
  pptx.subject = "A security team of one gets a swarm.";
  pptx.author = "SwarmShield";
  pptx.theme = { headFontFace: "Space Grotesk", bodyFontFace: "Inter" };
  for (const scene of scenes) {
    const s = pptx.addSlide();
    s.background = { color: exportPalette.bg };
    s.addNotes(scene.notes);
    for (const e of scene.elements) {
      const box = { x: e.x / 96, y: e.y / 96, w: e.w / 96, h: e.h / 96 };
      if (e.kind === "text")
        s.addText(e.text ?? "", {
          ...box,
          fontFace:
            e.font === "display" ? "Space Grotesk" : e.font === "mono" ? "JetBrains Mono" : "Inter",
          fontSize: (e.size ?? 32) * 0.75,
          color: exportPalette[e.tone ?? "ink"],
          bold: e.bold ?? false,
          align: e.align ?? "left",
          valign: "top",
          margin: 0,
          breakLine: false,
          paraSpaceAfter: 0,
        });
      else if (e.kind === "table")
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
          {
            ...box,
            colW: [4.3, 5.8, 7.9],
            rowH: 1.04,
            fontFace: "Inter",
            fontSize: 24,
            margin: 18,
            autoPage: false,
            border: { pt: 1, color: exportPalette.border },
          },
        );
      else {
        const isLine = e.kind === "line";
        s.addShape(isLine ? "line" : e.kind === "ellipse" ? "ellipse" : "rect", {
          ...box,
          fill: {
            color: exportPalette[e.fill ?? "bg"],
            transparency: isLine ? 100 : e.opacity ? 100 - e.opacity * 100 : 0,
          },
          line: {
            color: exportPalette[e.tone ?? "border"],
            width: isLine ? 1.25 : 1,
            dashType: e.dashed ? "dash" : "solid",
            ...(e.arrow ? { endArrowType: "triangle" as const } : {}),
          },
        });
      }
    }
  }
  return pptx;
}
export async function exportPowerPoint(scenes: Scene[]) {
  const pptx = await makePowerPoint(scenes);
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
