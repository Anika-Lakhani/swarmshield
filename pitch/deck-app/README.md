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
| `src/lib/deck/scenes.ts` | The 9 slides. Helpers: `t()` text, `r()` box, `l()` line/arrow; `reveal` = click step |
| `src/lib/deck/notes.ts` | Speaker notes, one entry per slide, in order |
| `src/lib/deck/export.ts` | PowerPoint export (pptxgenjs) |
| `src/components/deck/` | The studio UI (`DeckStudio`) and slide renderer (`ScaledSlide`) |
| `src/styles.css` | Theme colours and all deck styles |

Text on a slide can also be edited in the browser (click it), but those edits aren't saved:
copy them back into `scenes.ts`.

## Presenting and exporting

- **Present:** the Present button or F5. Arrow keys / space to advance; `G` for the overview.
- **Presenter view:** the monitor icon under the slide opens notes, a timer and the next slide in
  a second window that stays in sync.
- **Export:** PowerPoint (.pptx, editable, with notes), Google Slides (upload that .pptx), or
  Print / PDF (opens `?print`; print to PDF at 1920×1080).

## Which version is this?

This is the Lovable draft (8 slides plus a sources appendix), with slide 6 updated for the real
demo apps. The PDF at the repo root, `SwarmShield-Pitch.pdf`, was exported from a later version
made in Claude Slides (`pitch/deck/` holds an earlier copy of it): it adds a "The Gap" slide,
fills in the team names, and drops the market slide. Placeholders still open here: the
Darwin/Sparta boxes on slide 5, its sponsor sentence in the notes, and the team line on slide 8.

Changes from the Lovable export: plain Vite + React instead of TanStack Start, Nitro and
`@lovable.dev/vite-tanstack-config`; runtime dependencies cut from 54 to 9;
sources formatted with Prettier; tests added.
