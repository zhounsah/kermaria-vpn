// Independent development fixture entry, excluded from the commercial build.
import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { MockApp } from "./MockApp";
import { isMockUi } from "./mock";
import "./styles.css";
import { LanguageProvider } from "./i18n";
createRoot(document.getElementById("root")!).render(<React.StrictMode><LanguageProvider>{isMockUi()?<MockApp/>:<App/>}</LanguageProvider></React.StrictMode>);
