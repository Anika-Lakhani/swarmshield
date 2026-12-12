import { useCallback, useEffect, useRef, useState } from "react";
import {
  ArrowDownToLine,
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Clock3,
  Expand,
  Grid2X2,
  LoaderCircle,
  MessageSquare,
  MonitorPlay,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Presentation,
  Printer,
  SwatchBook,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { ScaledSlide } from "./ScaledSlide";
import { deck, type Scene } from "@/lib/deck/scenes";
import { downloadPowerPoint } from "@/lib/deck/export";
export function DeckStudio() {
  const [scenes, setScenes] = useState<Scene[]>(deck);
  const [index, setIndex] = useState(0);
  const [step, setStep] = useState(4);
  const [ready, setReady] = useState(false);
  const [overview, setOverview] = useState(false);
  const [notesOpen, setNotesOpen] = useState(true);
  const [sidebar, setSidebar] = useState(true);
  const [presenting, setPresenting] = useState(false);
  const [presenter, setPresenter] = useState(false);
  const [printing, setPrinting] = useState(false);
  const [exportMenu, setExportMenu] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  const [google, setGoogle] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const touch = useRef<number | null>(null);
  const channel = useRef<BroadcastChannel | null>(null);
  const scene = scenes[index] ?? scenes[0];
  const go = useCallback(
    (next: number, reveal?: number) => {
      const idx = Math.max(0, Math.min(scenes.length - 1, next));
      setIndex(idx);
      setStep(reveal ?? 4);
      setOverview(false);
      const url = new URL(window.location.href);
      url.searchParams.set("slide", String(idx + 1));
      url.searchParams.set("step", String(reveal ?? 4));
      window.history.replaceState(null, "", url);
      channel.current?.postMessage({ index: idx, step: reveal ?? 4 });
    },
    [scenes.length],
  );
  const advance = useCallback(() => {
    if (index === 0 && step < 4) {
      go(0, step + 1);
      return;
    }
    go(index + 1);
  }, [go, index, step]);
  const previous = useCallback(() => {
    if (index === 0 && step > 0) {
      go(0, step - 1);
      return;
    }
    go(index - 1);
  }, [go, index, step]);
  useEffect(() => {
    const read = () => {
      const p = new URLSearchParams(window.location.search);
      setIndex(Math.max(0, Math.min(deck.length - 1, (Number(p.get("slide")) || 1) - 1)));
      setStep(p.has("step") ? Math.min(4, Math.max(0, Number(p.get("step")) || 0)) : 4);
      setPrinting(p.has("print"));
      setPresenter(p.has("presenter"));
    };
    read();
    setSidebar(!window.matchMedia("(max-width:640px)").matches);
    setReady(true);
    window.addEventListener("popstate", read);
    return () => window.removeEventListener("popstate", read);
  }, []);
  useEffect(() => {
    if (!ready) return;
    document.title = `${index + 1}/${scenes.length} — ${scene?.title} — SwarmShield`;
  }, [ready, index, scene?.title, scenes.length]);
  useEffect(() => {
    channel.current = new BroadcastChannel("swarmshield-presenter");
    channel.current.onmessage = (event) => {
      if (event.data.request) {
        channel.current?.postMessage({ index, step });
        return;
      }
      if (typeof event.data.index === "number") {
        setIndex(event.data.index);
        setStep(event.data.step ?? 4);
      }
    };
    if (presenter) channel.current.postMessage({ request: true });
    return () => channel.current?.close();
  }, [presenter, index, step]);
  useEffect(() => {
    if (!presenter && !presenting) return;
    const timer = setInterval(() => setElapsed((n) => n + 1), 1000);
    return () => clearInterval(timer);
  }, [presenter, presenting]);
  useEffect(() => {
    const change = () => {
      if (!document.fullscreenElement) setPresenting(false);
    };
    document.addEventListener("fullscreenchange", change);
    return () => document.removeEventListener("fullscreenchange", change);
  }, []);
  const startPresent = useCallback(async () => {
    setPresenting(true);
    setOverview(false);
    setElapsed(0);
    if (index === 0) go(0, 0);
    try {
      await document.documentElement.requestFullscreen();
    } catch {
      /* Presentation still works without fullscreen permission. */
    }
  }, [go, index]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement)?.closest('textarea,input,[contenteditable="true"]')) return;
      if (["ArrowRight", " ", "PageDown"].includes(e.key)) {
        e.preventDefault();
        advance();
      }
      if (["ArrowLeft", "PageUp"].includes(e.key)) {
        e.preventDefault();
        previous();
      }
      if (e.key === "Home") go(0);
      if (e.key === "End") go(scenes.length - 1);
      if (e.key === "g" || e.key === "G") setOverview((v) => !v);
      if (e.key === "F5") {
        e.preventDefault();
        void startPresent();
      }
      if (e.key === "Escape") {
        setPresenting(false);
        setOverview(false);
        setExportMenu(false);
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [advance, previous, go, startPresent, scenes.length]);
  const download = async () => {
    setExporting(true);
    setExportMenu(false);
    setExportError("");
    try {
      await downloadPowerPoint(scenes);
    } catch {
      setExportError("The PowerPoint download didn’t finish. Please try again.");
    } finally {
      setExporting(false);
    }
  };
  const edit = (element: number, text: string) =>
    setScenes((current) =>
      current.map((s, i) =>
        i === index
          ? { ...s, elements: s.elements.map((e, j) => (j === element ? { ...e, text } : e)) }
          : s,
      ),
    );
  const updateNotes = (notes: string) =>
    setScenes((current) => current.map((s, i) => (i === index ? { ...s, notes } : s)));
  if (!scene) return null;
  if (printing)
    return (
      <main className="print-deck">
        {scenes.map((s) => (
          <section className="print-sheet" key={s.id}>
            <ScaledSlide scene={s} />
          </section>
        ))}
      </main>
    );
  if (presenter)
    return (
      <main className="presenter-view">
        <header className="presenter-header">
          <span className="brand">
            SwarmShield <span className="text-muted-foreground">/ Presenter</span>
          </span>
          <span className="timer">
            <Clock3 size={16} />
            {String(Math.floor(elapsed / 60)).padStart(2, "0")}:
            {String(elapsed % 60).padStart(2, "0")}
          </span>
          <Button variant="outline" onClick={() => setElapsed(0)}>
            Reset timer
          </Button>
        </header>
        <div className="presenter-columns">
          <section>
            <h2>Current slide</h2>
            <div className="presenter-slide">
              <ScaledSlide scene={scene} step={step} />
            </div>
            <div className="presenter-nav">
              <Button variant="outline" size="icon" title="Previous slide" onClick={previous}>
                <ArrowLeft />
              </Button>
              <Button variant="outline" size="icon" title="Next slide" onClick={advance}>
                <ArrowRight />
              </Button>
            </div>
            <h2>Speaker notes</h2>
            <p className="presenter-notes">{scene.notes || "No speaker notes."}</p>
          </section>
          <section>
            <h2>Up next</h2>
            <div className="presenter-slide next-slide">
              <ScaledSlide scene={scenes[index + 1] ?? scene} />
            </div>
          </section>
        </div>
      </main>
    );
  return (
    <main
      className={`deck-studio ${presenting ? "is-presenting" : ""} ${!sidebar ? "sidebar-closed" : ""}`}
    >
      <header className="studio-toolbar">
        <div className="toolbar-brand">
          <span className="swarm-logo" aria-hidden="true">
            <i />
            <i />
            <i />
            <i />
            <i />
            <i />
            <i />
          </span>
          <span className="brand">SwarmShield</span>
          <span className="toolbar-divider" />
          <div className="document-name">
            SpeedHacks 2026<span>Pitch deck</span>
          </div>
        </div>
        <div className="toolbar-actions">
          <span className="deck-status">
            <span />
            Ready to present
          </span>
          <Button
            variant="ghost"
            size="icon"
            title="Slide overview"
            aria-label="Slide overview"
            onClick={() => setOverview((v) => !v)}
            className={overview ? "tool-active" : ""}
          >
            <Grid2X2 />
          </Button>
          <div className="export-control">
            <Button variant="outline" onClick={() => setExportMenu((v) => !v)} disabled={exporting}>
              {exporting ? <LoaderCircle className="animate-spin" /> : <ArrowDownToLine />}
              <span className="export-label">Export</span>
              <ChevronDown />
            </Button>
            {exportMenu && (
              <div className="export-menu">
                <Button variant="ghost" onClick={download}>
                  <Presentation />
                  PowerPoint (.pptx)
                </Button>
                <Button
                  variant="ghost"
                  onClick={() => {
                    setGoogle(true);
                    setExportMenu(false);
                  }}
                >
                  <Grid2X2 />
                  Google Slides
                </Button>
                <Button
                  variant="ghost"
                  onClick={() => {
                    setExportMenu(false);
                    window.open("?print", "_blank");
                  }}
                >
                  <Printer />
                  Print / PDF
                </Button>
              </div>
            )}
          </div>
          <Button onClick={() => void startPresent()}>
            <Play />
            <span>Present</span>
          </Button>
        </div>
      </header>
      <aside className="slide-sidebar">
        <div className="sidebar-heading">
          <span>SLIDES</span>
          <Button variant="ghost" size="icon" title="Hide slides" onClick={() => setSidebar(false)}>
            <PanelLeftClose />
          </Button>
        </div>
        <div className="thumbnail-list">
          {scenes.map((s, i) => (
            <Button
              key={s.id}
              variant="ghost"
              className={`thumbnail-item ${i === index ? "selected" : ""}`}
              aria-label={`Open ${s.title}`}
              onClick={() => go(i)}
            >
              <div className="thumbnail-frame">
                <ScaledSlide scene={s} />
              </div>
              <div className="thumbnail-caption">
                <span>{s.title}</span>
                {i === index && <span className="active-dot" />}
              </div>
            </Button>
          ))}
        </div>
        <div className="sidebar-footer">
          <SwatchBook size={15} />
          <span>Night Shift</span>
          <span className="theme-swatch" />
        </div>
      </aside>
      <section className="workspace">
        <div className="canvas-heading">
          <div>
            <Button
              variant="ghost"
              size="icon"
              title={sidebar ? "Hide slides" : "Show slides"}
              onClick={() => setSidebar((v) => !v)}
            >
              {sidebar ? <PanelLeftClose /> : <PanelLeftOpen />}
            </Button>
            <span>{overview ? "Slide overview" : scene.title}</span>
            {["architecture", "sources"].includes(scene.id) && (
              <span className="backup-label">BACKUP</span>
            )}
          </div>
          <Button
            variant="ghost"
            size="icon"
            title="Full screen"
            onClick={() => void startPresent()}
          >
            <Expand />
          </Button>
        </div>
        {overview ? (
          <div className="overview-grid">
            {scenes.map((s, i) => (
              <Button variant="ghost" key={s.id} className="overview-item" onClick={() => go(i)}>
                <div className="overview-frame">
                  <ScaledSlide scene={s} />
                </div>
                <span>{s.title}</span>
              </Button>
            ))}
          </div>
        ) : (
          <div
            className="canvas-area"
            onTouchStart={(e) => {
              touch.current = e.touches[0]?.clientX ?? null;
            }}
            onTouchEnd={(e) => {
              const end = e.changedTouches[0]?.clientX;
              if (touch.current !== null && end !== undefined) {
                const delta = end - touch.current;
                if (Math.abs(delta) > 50) delta < 0 ? advance() : previous();
              }
              touch.current = null;
            }}
          >
            <div
              className="main-slide"
              onClick={() => {
                if (presenting) advance();
              }}
            >
              <ScaledSlide scene={scene} step={step} onEdit={presenting ? undefined : edit} />
            </div>
            <div className="canvas-controls">
              <div className="canvas-label">
                <span className="live-dot" />
                16:9 <span className="control-separator">·</span> 1920 × 1080
              </div>
              <div className="slide-navigation">
                <Button
                  variant="ghost"
                  size="icon"
                  title="Previous slide"
                  aria-label="Previous slide"
                  disabled={index === 0 && step === 0}
                  onClick={previous}
                >
                  <ArrowLeft />
                </Button>
                <span>{scene.title}</span>
                <Button
                  variant="ghost"
                  size="icon"
                  title="Next slide"
                  aria-label="Next slide"
                  disabled={index === scenes.length - 1}
                  onClick={advance}
                >
                  <ArrowRight />
                </Button>
              </div>
              <Button
                variant="ghost"
                size="icon"
                title="Open presenter view"
                onClick={() =>
                  window.open(
                    `?presenter&slide=${index + 1}&step=${step}`,
                    "swarmshield-presenter",
                    "width=1400,height=950",
                  )
                }
              >
                <MonitorPlay />
              </Button>
            </div>
          </div>
        )}
        <section className={`notes-panel ${!notesOpen ? "notes-collapsed" : ""}`}>
          <div className="notes-heading">
            <Button
              variant="ghost"
              className="notes-toggle"
              onClick={() => setNotesOpen((v) => !v)}
            >
              <MessageSquare />
              <span>Speaker notes</span>
              <ChevronRight className={notesOpen ? "notes-chevron open" : "notes-chevron"} />
            </Button>
            {notesOpen && <span className="notes-label">{scene.title}</span>}
          </div>
          {notesOpen && (
            <textarea
              aria-label="Speaker notes"
              value={scene.notes}
              onChange={(e) => updateNotes(e.target.value)}
              placeholder="Add speaker notes…"
            />
          )}
        </section>
      </section>
      {presenting && (
        <Button
          className="exit-presentation"
          variant="outline"
          size="icon"
          title="Exit presentation"
          onClick={() => {
            setPresenting(false);
            if (document.fullscreenElement) void document.exitFullscreen();
          }}
        >
          <X />
        </Button>
      )}
      {google && (
        <div className="modal-backdrop">
          <section className="export-dialog">
            <div className="dialog-heading">
              <h2>Open in Google Slides</h2>
              <Button
                variant="ghost"
                size="icon"
                aria-label="Close Google Slides instructions"
                onClick={() => setGoogle(false)}
              >
                <X />
              </Button>
            </div>
            <p>
              Download the editable PowerPoint file, then upload it to Google Drive and choose{" "}
              <strong>Open with → Google Slides</strong>.
            </p>
            <p>
              Text, tables, shapes and speaker notes are included. Click-to-reveal steps are
              exported fully visible.
            </p>
            <Button onClick={() => void download()} disabled={exporting}>
              {exporting ? <LoaderCircle className="animate-spin" /> : <ArrowDownToLine />}Download
              PowerPoint
            </Button>
          </section>
        </div>
      )}
      {exportError && (
        <div className="export-error" role="alert">
          {exportError}
          <Button
            variant="ghost"
            size="icon"
            aria-label="Dismiss error"
            onClick={() => setExportError("")}
          >
            <X />
          </Button>
        </div>
      )}
    </main>
  );
}
