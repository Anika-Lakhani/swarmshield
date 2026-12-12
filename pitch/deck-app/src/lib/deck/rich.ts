// Inline styling inside one text element: "Once a year → {cb:Every release}".
//   {b:…}     bold, in the slide's ink colour
//   {cyan:…}  cyan          {cb:…}  cyan and bold
//   {mint:…}  mint
// Tokens don't nest. Anything outside a token uses the element's own tone.
export type RunStyle = "b" | "cyan" | "cb" | "mint";
export type Run = { text: string; style?: RunStyle };

const TOKEN = /\{(b|cyan|cb|mint):([^{}]*)\}/g;

export function parseRich(text: string): Run[] {
  const runs: Run[] = [];
  let last = 0;
  for (const m of text.matchAll(TOKEN)) {
    if (m.index > last) runs.push({ text: text.slice(last, m.index) });
    runs.push({ text: m[2] ?? "", style: m[1] as RunStyle });
    last = m.index + m[0].length;
  }
  if (last < text.length) runs.push({ text: text.slice(last) });
  return runs;
}

export const plainText = (text: string) =>
  parseRich(text)
    .map((r) => r.text)
    .join("");

// The decorative swarm network, in a 900×1080 box (from the Claude Slides version).
export const SWARM_LINES: [number, number, number, number][] = [
  [620, 90, 760, 170],
  [760, 170, 680, 330],
  [540, 220, 680, 330],
  [680, 330, 840, 300],
  [680, 330, 600, 480],
  [600, 480, 780, 450],
  [600, 480, 700, 600],
  [700, 600, 860, 560],
  [700, 600, 640, 740],
  [520, 620, 640, 740],
  [640, 740, 800, 700],
  [640, 740, 740, 840],
  [740, 840, 580, 880],
  [740, 840, 680, 980],
  [470, 380, 600, 480],
  [380, 520, 520, 620],
  [420, 760, 580, 880],
];
export const SWARM_NODES: [number, number, number, number][] = [
  [620, 90, 5, 0.8],
  [760, 170, 4, 0.6],
  [540, 220, 3, 0.5],
  [840, 300, 5, 0.7],
  [680, 330, 7, 0.9],
  [470, 380, 3, 0.4],
  [780, 450, 4, 0.6],
  [600, 480, 6, 0.9],
  [860, 560, 3, 0.5],
  [700, 600, 7, 1],
  [520, 620, 4, 0.5],
  [800, 700, 5, 0.7],
  [640, 740, 6, 0.9],
  [420, 760, 3, 0.4],
  [740, 840, 5, 0.8],
  [580, 880, 4, 0.6],
  [860, 900, 3, 0.5],
  [680, 980, 4, 0.6],
  [500, 1000, 3, 0.4],
  [820, 1040, 3, 0.5],
  [380, 520, 3, 0.4],
  [300, 860, 2, 0.3],
  [880, 120, 3, 0.5],
  [450, 140, 2, 0.3],
];
