import React from "react";
import { createRoot } from "react-dom/client";
import CommercialApp from "./CommercialApp";
import { ConsoleErrorBoundary } from "./ConsoleErrorBoundary";
import { LanguageProvider } from "./i18n";
import "./styles.css";
createRoot(document.getElementById("root")!).render(<React.StrictMode><ConsoleErrorBoundary><LanguageProvider><CommercialApp /></LanguageProvider></ConsoleErrorBoundary></React.StrictMode>);
