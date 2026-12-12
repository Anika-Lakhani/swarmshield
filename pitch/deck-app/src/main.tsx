import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { DeckStudio } from "@/components/deck/DeckStudio";
import "./styles.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <DeckStudio />
  </StrictMode>,
);
