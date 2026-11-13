#!/usr/bin/env python3
"""LAB_ONLY : banc de demonstration Web -> moteur reel, sur la boucle locale.

Demarre une PKI de laboratoire jetable, le moteur Rust et l'API de controle
.NET servant la console Web compilee, puis rend la main a l'operateur. Rien
n'est simule : la console parle a une API reelle, qui parle au moteur reel.

Ce banc ne couvre ni le parcours WPF ni le miniport NDIS : il s'arrete a la
frontiere du poste client. Voir docs/SPRINT_11_INTEGRATION_20261113.md.

Le jeton d'administration n'est jamais ecrit sur la sortie standard : il est
depose dans le dossier de campagne, sous la racine privee a ACL restreintes.
"""
import argparse
import base64
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
GENERATEUR = RACINE / "lab/interop/tests/phase10_guest_fixture.py"
RACINE_PRIVEE = Path(os.environ.get("KVPN_LAB_SECRETS_ROOT", r"C:\LAB_ONLY-KVP\pki"))
os.environ["KVPN_LAB_SECRETS_ROOT"] = str(RACINE_PRIVEE)
CIBLE = Path(os.environ.get("KVPN_SPRINT11_TARGET", RACINE / ".build/cargo-gnu/release"))
API_DLL = RACINE / "server/control-api/Kermaria.ControlApi/bin/Release/net10.0/Kermaria.ControlApi.dll"
CONSOLE = RACINE / "server/web/dist"
ORGANISATION = "lab-org"


def port(udp=False):
    """Port libre sur la boucle locale, reserve sur le bon protocole.

    Windows reserve des plages par protocole : un port libre en TCP peut etre
    interdit en UDP, et le moteur echoue alors au bind avec l'erreur 10013.
    """
    genre = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, genre) as prise:
        prise.bind(("127.0.0.1", 0))
        return prise.getsockname()[1]


def attendre(url, jeton, processus, secondes=20):
    limite = time.monotonic() + secondes
    entetes = {} if jeton is None else {"Authorization": "Bearer " + jeton}
    while time.monotonic() < limite:
        if processus.poll() is not None:
            raise RuntimeError("Processus arrete avant d'etre pret")
        try:
            demande = urllib.request.Request(url, headers=entetes)
            with urllib.request.urlopen(demande, timeout=5) as reponse:
                if reponse.status == 200:
                    return json.load(reponse)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ConnectionError):
            pass
        time.sleep(0.2)
    raise TimeoutError("Service non pret : " + url)


def arreter(processus):
    if processus is not None and processus.poll() is None:
        processus.terminate()
        try:
            processus.wait(timeout=5)
        except subprocess.TimeoutExpired:
            processus.kill()
            processus.wait(timeout=5)


def preparer_console():
    """Place la console compilee la ou l'API la sert, sans la dupliquer ailleurs."""
    racine_statique = API_DLL.parent / "wwwroot"
    if not CONSOLE.is_dir():
        raise FileNotFoundError(
            "Console non compilee : " + str(CONSOLE)
            + ". Executer npm ci puis npm run build dans server/web.")
    if racine_statique.exists():
        shutil.rmtree(racine_statique)
    shutil.copytree(CONSOLE, racine_statique)
    return racine_statique


def attendre_interruption(*processus):
    """Attend Ctrl+C sans consommer de CPU, en surveillant les processus."""
    while True:
        for enfant in processus:
            if enfant is not None and enfant.poll() is not None:
                raise RuntimeError("Un composant du banc s'est arrete")
        time.sleep(0.5)


def main(conserver, duree):
    for binaire in (CIBLE / "kvp-server-lab.exe", API_DLL):
        if not binaire.is_file():
            raise FileNotFoundError(binaire)
    preparer_console()
    RACINE_PRIVEE.mkdir(parents=True, exist_ok=True)
    base = RACINE_PRIVEE / ("demo11-" + uuid.uuid4().hex)
    base.mkdir()
    if base.resolve().parent != RACINE_PRIVEE.resolve() or base.is_symlink():
        raise RuntimeError("Dossier de campagne non sur")
    moteur = api = None
    try:
        subprocess.run([sys.executable, str(GENERATEUR), str(base), "--retain-signer"],
                       check=True, stdout=subprocess.DEVNULL)
        (base / "signer-journal").write_bytes(b"")
        (base / "signer-secret").write_bytes(secrets.token_bytes(32))
        http = set()
        while len(http) < 2:
            http.add(port())
        port_moteur, port_api = sorted(http)
        port_quic = port(udp=True)
        while port_quic in http:
            port_quic = port(udp=True)
        # Les jetons d'identite de l'API doivent etre du base64 standard de
        # 32 octets exactement, verifie par LabSettings.Validate : une forme
        # url-safe est refusee au demarrage.
        jeton_admin = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        jeton_auditeur = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        jeton_moteur = secrets.token_urlsafe(32)
        jeton_controle = secrets.token_urlsafe(32)

        env_moteur = os.environ.copy()
        env_moteur.update(
            KVPN_LAB_POLICY_ORGANIZATION=ORGANISATION,
            KVPN_LAB_POLICY_STATE=str(base / "policy-journal"),
            KVPN_LAB_POLICY_JOURNAL_KEY=str(base / "journal-key.bin"),
            KVPN_LAB_ENGINE_TOKEN=jeton_moteur,
            KVPN_LAB_ENGINE_ORGANIZATION=ORGANISATION,
            KVPN_LAB_ENGINE_PORT=str(port_moteur),
            KVPN_LAB_CONTROL_TOKEN=jeton_controle,
            KVPN_LAB_CONTROL_ORGANIZATION=ORGANISATION,
            KVPN_LAB_CONTROL_JOURNAL=str(base / "control-journal"))
        with (base / "moteur.log").open("ab") as journal:
            moteur = subprocess.Popen(
                [str(CIBLE / "kvp-server-lab.exe"), "127.0.0.1:" + str(port_quic),
                 str(base / "server.der"), str(base / "server.key.der"), str(base / "ca.der"),
                 str(base / "policy.json"), str(base / "policy.sig"), str(base / "public.bin")],
                env=env_moteur, cwd=RACINE, stdout=journal, stderr=journal)
        try:
            attendre("http://127.0.0.1:" + str(port_moteur)
                     + "/internal/v1/status?organization=" + ORGANISATION, jeton_moteur, moteur)
        except Exception as erreur:
            fin = (base / "moteur.log").read_text(encoding="utf-8", errors="replace")[-600:]
            raise RuntimeError("Moteur non pret : " + fin) from erreur

        env_api = os.environ.copy()
        env_api.update(
            KVPN_LAB_ADMIN_TOKEN=jeton_admin, KVPN_LAB_AUDITOR_TOKEN=jeton_auditeur,
            KVPN_LAB_ORGANIZATION=ORGANISATION, KVPN_LAB_AUDIT_PATH=str(base / "audit.jsonl"),
            KVPN_LAB_PORT=str(port_api), KVPN_LAB_ENGINE_TOKEN=jeton_moteur,
            KVPN_LAB_ENGINE_PORT=str(port_moteur), KVPN_LAB_CONTROL_TOKEN=jeton_controle,
            KVPN_LAB_WEB_ORIGIN="http://127.0.0.1:" + str(port_api))
        with (base / "api.log").open("ab") as journal:
            api = subprocess.Popen(["dotnet", str(API_DLL)], env=env_api, cwd=RACINE,
                                   stdout=journal, stderr=journal)
        sante = attendre("http://127.0.0.1:" + str(port_api) + "/api/v1/health", jeton_admin, api)
        if sante.get("engineState") != "available":
            raise RuntimeError("Le moteur n'est pas vu comme disponible par l'API")

        acces = base / "acces-console.json"
        acces.write_text(json.dumps({
            "utc": datetime.now(timezone.utc).isoformat(), "mode": "LAB_ONLY",
            "console": "http://127.0.0.1:" + str(port_api) + "/",
            "organisation": ORGANISATION,
            "jetonAdministrateur": jeton_admin,
            "jetonAuditeur": jeton_auditeur,
            "quic": "127.0.0.1:" + str(port_quic),
            "campagne": base.name,
        }, ensure_ascii=False, indent=2), encoding="utf-8")

        print(json.dumps({
            "mode": "LAB_ONLY", "etat": "pret",
            "console": "http://127.0.0.1:" + str(port_api) + "/",
            "moteur": "disponible",
            "accesConsole": str(acces),
            "campagne": str(base),
            "remarque": "jetons dans accesConsole, jamais sur la sortie standard",
        }, ensure_ascii=False), flush=True)

        if duree:
            time.sleep(duree)
        else:
            attendre_interruption(moteur, api)
    except KeyboardInterrupt:
        pass
    finally:
        arreter(api)
        arreter(moteur)
        if conserver:
            print("Campagne conservee : " + str(base), file=sys.stderr)
        else:
            if base.resolve().parent != RACINE_PRIVEE.resolve() or not base.name.startswith("demo11-"):
                raise RuntimeError("Refus de nettoyer un dossier inattendu")
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    analyseur = argparse.ArgumentParser(description="Banc de demonstration LAB_ONLY")
    analyseur.add_argument("--conserver", action="store_true",
                           help="conserve la campagne et ses cles apres l'arret")
    analyseur.add_argument("--duree", type=int, default=0,
                           help="duree en secondes, 0 pour attendre Ctrl+C")
    arguments = analyseur.parse_args()
    main(arguments.conserver, arguments.duree)
