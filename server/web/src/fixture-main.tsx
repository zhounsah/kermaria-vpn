// Independent development fixture entry, excluded from the commercial build.
import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { MockApp } from "./MockApp";
import { isMockUi } from "./mock";
import "./styles.css";
createRoot(document.getElementById("root")!).render(<React.StrictMode>{isMockUi()?<MockApp/>:<App/>}</React.StrictMode>);
