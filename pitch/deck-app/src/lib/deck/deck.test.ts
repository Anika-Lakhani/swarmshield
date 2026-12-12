import { readFile } from "node:fs/promises";
import JSZip from "jszip";
import { describe, expect, it } from "vitest";
import { exportPowerPoint } from "./export";
import { deck } from "./scenes";

describe("deck", () => {
  it("has every slide on the 1920x1080 canvas, with speaker notes on the main slides", () => {
    expect(deck.map((s) => s.id)).toEqual([
      "hook",
      "problem",
      "gap",
      "solution",
      "how",
      "built",
      "roadmap",
      "market",
      "close",
      "credits",
      "architecture",
      "sources",
    ]);
    for (const scene of deck.slice(0, 11)) expect(scene.notes.length).toBeGreaterThan(40);
    for (const e of deck.flatMap((s) => s.elements)) {
      expect(e.x).toBeGreaterThanOrEqual(0);
      expect(e.x + Math.max(e.w, 0)).toBeLessThanOrEqual(1920);
      expect(e.y + Math.max(e.h, 0)).toBeLessThanOrEqual(1080);
    }
  });

  it("slide 6 describes the real apps, with no simulated-flag copy or placeholders left", () => {
    const roadmap = deck.find((s) => s.id === "roadmap")!;
    const text = roadmap.elements.map((e) => e.text ?? "").join("\n") + roadmap.notes;
    expect(text).toContain("WHAT'S STILL DEMO");
    expect(text).not.toMatch(/toggleable|simulated|\[DEMO/);
  });

  it("exports a PowerPoint file with one slide per scene, notes and the logo", async () => {
    const loadImage = async (src: string) =>
      `data:image/png;base64,${(await readFile(`public${src}`)).toString("base64")}`;
    const zip = await JSZip.loadAsync(await exportPowerPoint(deck, loadImage));
    const files = Object.keys(zip.files);
    expect(files.filter((p) => /^ppt\/slides\/slide\d+\.xml$/.test(p))).toHaveLength(deck.length);
    expect(files.some((p) => p.startsWith("ppt/media/"))).toBe(true);
    const solution = await zip.file("ppt/slides/slide4.xml")!.async("string");
    expect(solution).toContain("background process"); // inline-styled run survives
    expect(solution).not.toContain("{cyan:"); // markup doesn't leak into the file
  });

  it("uses only known inline styles, and every image exists", async () => {
    for (const e of deck.flatMap((s) => s.elements)) {
      if (e.text) expect(e.text).not.toMatch(/\{(?!b:|cyan:|cb:|mint:)[a-z]+:/);
      if (e.src) await expect(readFile(`public${e.src}`)).resolves.toBeTruthy();
    }
  });
});
