# SwarmShield pitch deck

The SpeedHacks 2026 pitch as an editable React app, rebuilt from the Lovable export. Every slide
is data on a 1920×1080 canvas, so editing the deck means editing a TypeScript file.

Requires Node 20+ (`.nvmrc` pins 22).

```sh
cd pitch/deck-app
npm install
npm run dev        # http://127.0.0.1:5180
npm test           # slide order, canvas bounds, slide 6 copy, PowerPoint export
npm run build      # type-check + static build in dist/
```

## Editing

| File | What it holds |
|---|---|
| `src/lib/deck/scenes.ts` | The 12 slides (9 main, a credits slide, then 2 backup: architecture and sources). Helpers: `t()` text, `card()` styled box, `l()`/`arrow()` lines, `icon()`, `logo()`, `swarm()` background pattern; `reveal` = click step |
| `src/lib/deck/rich.ts` | Inline styles inside a line: `{b:…}` bold, `{cyan:…}`, `{cb:…}` cyan bold, `{mint:…}` |
| `src/lib/deck/notes.ts` | Speaker notes, one entry per slide, in order |
| `src/lib/deck/export.ts` | PowerPoint export (pptxgenjs) |
| `src/components/deck/` | The studio UI (`DeckStudio`) and slide renderer (`ScaledSlide`) |
| `src/styles.css` | Theme colours, slide backgrounds and card styles (`variant-*`) |
| `public/logo-full.png` | The logo used on the slides |

Text on a slide can also be edited in the browser (click it), but those edits aren't saved:
copy them back into `scenes.ts`.

## Presenting and exporting

- **Present:** the Present button or F5. Arrow keys / space to advance; `G` for the overview.
- **Presenter view:** the monitor icon under the slide opens notes, a timer and the next slide in
  a second window that stays in sync.
- **Export:** PowerPoint (.pptx, editable, with notes), Google Slides (upload that .pptx), or
  Print / PDF (opens `?print`; print to PDF at 1920×1080).

## Which version is this?

The Lovable draft's structure, restyled to match the later Claude Slides version (the PDF at the
repo root): gradient backgrounds, glowing cards, icons, the logo and the swarm pattern. It also
picks up that version's content: the separate "The Gap" slide, the "why we're different" box on
the solution slide, "Built with" in place of the sponsor placeholders, and the team names on the
close. "Where we are" (slide 7) describes the real demo apps. `SwarmShield-Pitch.pdf` predates
the restyle; re-export it with Export → Print / PDF.

PowerPoint export keeps the layout, colours and text styles, but not gradients, glows or icons,
and uses Space Grotesk / Inter only if they're installed.

Changes from the Lovable export: plain Vite + React instead of TanStack Start, Nitro and
`@lovable.dev/vite-tanstack-config`; runtime dependencies cut from 54 to 9;
sources formatted with Prettier; tests added.
