import React from "react";
import { createRoot } from "react-dom/client";
import CommercialApp from "./CommercialApp";
import { ConsoleErrorBoundary } from "./ConsoleErrorBoundary";
import "./styles.css";
createRoot(document.getElementById("root")!).render(<React.StrictMode><ConsoleErrorBoundary><CommercialApp /></ConsoleErrorBoundary></React.StrictMode>);
