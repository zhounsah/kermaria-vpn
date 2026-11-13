import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { MockApp } from "./MockApp";
import { isMockUi } from "./mock";
import { ConsoleErrorBoundary } from "./ConsoleErrorBoundary";
import "./styles.css";
createRoot(document.getElementById("root")!).render(<React.StrictMode><ConsoleErrorBoundary>{isMockUi() ? <MockApp /> : <App />}</ConsoleErrorBoundary></React.StrictMode>);
