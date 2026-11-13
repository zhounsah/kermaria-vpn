import { Component, type ReactNode } from "react";

export class ConsoleErrorBoundary extends Component<{children: ReactNode}, {failed: boolean}> {
  state = {failed: false};
  static getDerivedStateFromError() { return {failed: true}; }
  render() {
    if (!this.state.failed) return this.props.children;
    const secure = globalThis.isSecureContext;
    const browserReady = typeof globalThis.crypto?.randomUUID === "function";
    return <main className="console-startup" role="alert">
      <h1>Kermaria VPN</h1>
      <h2>La console ne peut pas s’afficher</h2>
      <p>Une erreur de l’interface a interrompu son affichage. Le service VPN continue de fonctionner indépendamment de cette page.</p>
      {!secure && <p>Le navigateur ne considère pas cette connexion comme sécurisée. Vérifiez l’adresse HTTPS et la confiance du certificat serveur auprès de votre administrateur.</p>}
      {!browserReady && <p>Une fonction de sécurité du navigateur est indisponible. Aucun identifiant de commande de remplacement n’a été généré.</p>}
      <p>Code de diagnostic : {secure && browserReady ? "INTERFACE_RENDER" : "BROWSER_SECURITY_CONTEXT"}.</p>
      <button type="button" onClick={() => window.location.reload()}>Recharger la console</button>
    </main>;
  }
}
