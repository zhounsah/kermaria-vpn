import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { ConsoleErrorBoundary } from "./ConsoleErrorBoundary";
import "./styles.css";
createRoot(document.getElementById("root")!).render(<React.StrictMode><ConsoleErrorBoundary><App /></ConsoleErrorBoundary></React.StrictMode>);
