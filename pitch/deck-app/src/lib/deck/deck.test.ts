import JSZip from "jszip";
import { describe, expect, it } from "vitest";
import { exportPowerPoint } from "./export";
import { deck } from "./scenes";

describe("deck", () => {
  it("has every slide on the 1920x1080 canvas, with speaker notes on the main slides", () => {
    expect(deck.map((s) => s.id)).toEqual([
      "hook",
      "problem",
      "solution",
      "how",
      "built",
      "roadmap",
      "market",
      "close",
      "sources",
    ]);
    for (const scene of deck.slice(0, 8)) expect(scene.notes.length).toBeGreaterThan(40);
    for (const e of deck.flatMap((s) => s.elements)) {
      expect(e.x).toBeGreaterThanOrEqual(0);
      expect(e.x + Math.max(e.w, 0)).toBeLessThanOrEqual(1920);
      expect(e.y + Math.max(e.h, 0)).toBeLessThanOrEqual(1080);
    }
  });

  it("slide 6 describes the real apps, with no simulated-flag copy or placeholders left", () => {
    const roadmap = deck.find((s) => s.id === "roadmap")!;
    const text = roadmap.elements.map((e) => e.text ?? "").join("\n") + roadmap.notes;
    expect(text).toContain("What's still demo");
    expect(text).not.toMatch(/toggleable|simulated|\[DEMO/);
  });

  it("exports a PowerPoint file with one slide per scene", async () => {
    const zip = await JSZip.loadAsync(await exportPowerPoint(deck));
    const slides = Object.keys(zip.files).filter((p) => /^ppt\/slides\/slide\d+\.xml$/.test(p));
    expect(slides).toHaveLength(deck.length);
  });
});
