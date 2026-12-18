#!/usr/bin/env python3
"""
Applica la personalizzazione "cassa" al sorgente di RustDesk (fork).

Viene eseguito dal workflow GitHub `apk-cassa.yml` subito dopo il checkout, perché
server e chiave stanno nel submodule `libs/hbb_common`, che un fork non può
modificare in modo permanente. Usa solo la libreria standard di Python.

Cosa cambia:
  - server ID/relay e chiave pubblica (costanti in hbb_common/config.rs)
  - nome dell'app, applicationId Android, icone e logo
  - (opzionale) nome interno: testi nell'app e nome del file di configurazione
  - impostazioni bloccate: solo password permanente, niente "accetta con clic"
  - avvio automatico: all'accensione, all'apertura dell'app e subito dopo l'attivazione,
    e richiesta guidata di tutti i permessi mancanti (dipendono dalla versione di Android)
  - all'apertura l'app mostra subito la pagina "Condividi schermo" con l'ID in grande,
    anche prima di avviare il servizio
  - controllo su Android 5 e 6 con le azioni di accessibilità (clic, scorrimento), con avviso
  - (opzionale) attivazione con codice: password casuale per cassa, registrazione e agente
    verso il registro delle casse (alternativa alla password fissa)
  - (opzionale) password fissa (dal secret GitHub CASSA_PASSWORD, salvata come hash),
    blocco del cambio password e del cambio ID, avviso "Security Alert" nascosto,
    modalità solo-in-entrata

Ogni sostituzione viene verificata: se il sorgente di RustDesk è cambiato e un punto
non si trova più, lo script si ferma con errore invece di produrre un'APK sbagliata.

Uso:
    python3 personalizzazione/personalizza.py --radice . --cartella personalizzazione
    python3 personalizza.py --radice /percorso/fork --cartella ... --prova   (non scrive nulla)
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import urlparse

MARCATORE = "applica_impostazioni_cassa"


class Errore(Exception):
    pass


class Sorgente:
    """Tiene in memoria i file modificati; li scrive solo alla fine se tutto è andato bene."""

    def __init__(self, radice: Path):
        self.radice = radice
        self.file: dict[Path, str] = {}
        self.originali: dict[Path, str] = {}
        self.log: list[str] = []

    def leggi(self, rel: str) -> str:
        p = self.radice / rel
        if p not in self.file:
            if not p.is_file():
                raise Errore(f"file non trovato: {rel}")
            testo = p.read_text(encoding="utf-8")
            self.file[p] = testo
            self.originali[p] = testo
        return self.file[p]

    def sostituisci(self, rel: str, vecchio: str, nuovo: str, volte: int | None = 1, descr: str = ""):
        """volte=1: deve comparire esattamente una volta; volte=None: almeno una."""
        testo = self.leggi(rel)
        n = testo.count(vecchio)
        if (volte is None and n == 0) or (volte is not None and n != volte):
            atteso = "almeno 1" if volte is None else str(volte)
            raise Errore(f"{rel}: trovato {n} volte (atteso {atteso}) il testo:\n    {vecchio!r}")
        self.file[self.radice / rel] = testo.replace(vecchio, nuovo)
        self.log.append(f"ok  {rel}: {descr or vecchio[:60]!r} ({n}x)")

    def sostituisci_re(self, rel: str, modello: str, nuovo: str, descr: str):
        testo = self.leggi(rel)
        nuovo_testo, n = re.subn(modello, lambda m: m.expand(nuovo), testo, flags=re.M)
        if n != 1:
            raise Errore(f"{rel}: il modello {modello!r} trovato {n} volte (atteso 1)")
        self.file[self.radice / rel] = nuovo_testo
        self.log.append(f"ok  {rel}: {descr}")

    def aggiungi_in_fondo(self, rel: str, testo_agg: str, descr: str):
        testo = self.leggi(rel)
        self.file[self.radice / rel] = testo.rstrip("\n") + "\n" + testo_agg
        self.log.append(f"ok  {rel}: {descr}")

    def scrivi(self):
        for p, testo in self.file.items():
            if testo != self.originali[p]:
                p.write_text(testo, encoding="utf-8")


def stringa_dart(s: str) -> str:
    """Letterale stringa Dart tra apici singoli."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'").replace("$", "\\$") + "'"


def stringa_rust(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def xml_esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "\\'")


def carica_config(cartella: Path) -> dict:
    cfg = json.loads((cartella / "config.json").read_text(encoding="utf-8"))
    for k in ("nome_app", "application_id"):
        if not str(cfg.get(k, "")).strip():
            raise Errore(f"config.json: manca '{k}'")
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+", cfg["application_id"]):
        raise Errore("config.json: application_id non valido (es. it.tuaazienda.assistenza)")
    # server e chiave: entrambi o nessuno (nessuno = server pubblici RustDesk, solo per prove).
    # Con 'attivazione' la chiave NON va scritta qui: la consegna il registro a chi ha un codice valido.
    cfg["server"] = str(cfg.get("server", "")).strip()
    cfg["chiave"] = str(cfg.get("chiave", "")).strip()
    if cfg.get("attivazione"):
        if cfg["chiave"]:
            raise Errore("config.json: con 'attivazione' lascia 'chiave' vuota: la consegna il registro "
                         "(nell'APK e nel fork pubblico la leggerebbe chiunque)")
    elif bool(cfg["server"]) != bool(cfg["chiave"]):
        raise Errore("config.json: 'server' e 'chiave' vanno compilati insieme (o lasciati vuoti entrambi)")
    if cfg["chiave"] and not re.fullmatch(r"[A-Za-z0-9+/=]{40,60}", cfg["chiave"]):
        raise Errore("config.json: 'chiave' non sembra una chiave RustDesk (contenuto di id_ed25519.pub)")
    if cfg["server"] and not re.fullmatch(r"[A-Za-z0-9.\-:]+", cfg["server"]):
        raise Errore("config.json: 'server' non valido")
    if re.search(r'["\\<>&$]', cfg["nome_app"]):
        raise Errore('config.json: nome_app non può contenere " \\ < > & $')
    if cfg.get("nome_interno") and not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{2,29}", cfg["nome_interno"]):
        raise Errore("config.json: nome_interno solo lettere e numeri, senza spazi (es. AssistenzaCasse)")
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", cfg.get("colore_sfondo_icona", "#ffffff")):
        raise Errore("config.json: colore_sfondo_icona deve essere tipo #ffffff")
    if cfg.get("attivazione"):
        if cfg.get("password_fissa") or cfg.get("password_hash"):
            raise Errore("config.json: 'attivazione' e 'password_fissa' sono alternativi (con l'attivazione "
                         "la password la genera ogni cassa)")
        if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?/?", str(cfg.get("registro", ""))):
            raise Errore("config.json: con 'attivazione' serve 'registro', es. https://nextsupport.bmsistemi.eu")
    return cfg


def hash_password(pw: str) -> tuple[str, str]:
    """Stesso formato di RustDesk: "00" + base64(sha256(password + salt)).
    Sale ricavato dalla password: tutte le build danno lo stesso risultato."""
    salt = hashlib.sha256(("bm-cassa-salt:" + pw).encode()).hexdigest()[:16]
    h1 = hashlib.sha256(pw.encode() + salt.encode()).digest()
    return "00" + base64.b64encode(h1).decode(), salt


def imposta_password(cfg: dict, prova: bool, log: list[str]):
    """Password fissa: dal secret GitHub CASSA_PASSWORD (variabile d'ambiente)."""
    pw = os.environ.get("CASSA_PASSWORD", "")
    if cfg.get("attivazione"):
        if pw:
            log.append("--  secret CASSA_PASSWORD ignorato: con l'attivazione ogni cassa genera la sua password")
        return
    if pw:
        if len(pw) < 8:
            raise Errore("CASSA_PASSWORD troppo corta (minimo 8 caratteri, meglio 12+)")
        cfg["password_hash"], cfg["password_salt"] = hash_password(pw)
        log.append("ok  password fissa dal secret CASSA_PASSWORD")
    elif cfg.get("password_hash"):
        log.append("ok  password fissa da config.json (hash)")
    elif cfg.get("password_fissa"):
        if prova:
            log.append("--  password fissa: verrà presa dal secret CASSA_PASSWORD durante la build")
        else:
            raise Errore("password_fissa è attivo ma manca il secret CASSA_PASSWORD su GitHub")
    if cfg.get("password_bloccata") and not (cfg.get("password_hash") or cfg.get("password_fissa")):
        raise Errore("password_bloccata senza password fissa: la cassa resterebbe senza password")


def codice_rust(cfg: dict) -> str:
    righe_hard = []
    if cfg.get("password_hash") and cfg.get("password_salt"):
        righe_hard.append(f'        h.insert("password".to_owned(), {stringa_rust(cfg["password_hash"])}.to_owned());')
        righe_hard.append(f'        h.insert("salt".to_owned(), {stringa_rust(cfg["password_salt"])}.to_owned());')
    if cfg.get("solo_in_entrata"):
        righe_hard.append('        h.insert("conn-type".to_owned(), "incoming".to_owned());')
    righe_builtin = []
    if cfg.get("password_bloccata"):
        righe_builtin.append('        b.insert("disable-change-permanent-password".to_owned(), "Y".to_owned());')
    if cfg.get("id_bloccato"):
        righe_builtin.append('        b.insert("disable-change-id".to_owned(), "Y".to_owned());')
    if cfg.get("attivazione"):
        # la chiave ricevuta dal registro non deve comparire in Impostazioni > ID/Relay Server
        righe_builtin.append('        b.insert("hide-server-settings".to_owned(), "Y".to_owned());')
    blocco_hard = ""
    if righe_builtin:
        blocco_hard += (
            "    {\n"
            "        let mut b = config::BUILTIN_SETTINGS.write().unwrap();\n"
            + "\n".join(righe_builtin) + "\n"
            "    }\n"
        )
    if righe_hard:
        blocco_hard += (
            "    {\n"
            "        let mut h = config::HARD_SETTINGS.write().unwrap();\n"
            + "\n".join(righe_hard) + "\n"
            "    }\n"
        )
    avvio_bm = ""
    if cfg.get("attivazione"):
        avvio_bm = "    #[cfg(target_os = \"android\")]\n    bm_cassa::avvia();\n"
    return f"""
/// Personalizzazione casse (aggiunta da personalizzazione/personalizza.py).
/// Chiamata sia all'avvio dell'interfaccia sia all'avvio del servizio al boot.
pub fn {MARCATORE}() {{
    {{
        let mut s = config::OVERWRITE_SETTINGS.write().unwrap();
        s.insert("verification-method".to_owned(), "use-permanent-password".to_owned());
        s.insert("approve-mode".to_owned(), "password".to_owned());
        // RustDesk salva "N" quando l'Accessibilità si interrompe e al boot non lo ripristina:
        // il controllo dipende solo dal servizio di Accessibilità
        s.insert("enable-keyboard".to_owned(), "Y".to_owned());
    }}
    config::DEFAULT_LOCAL_SETTINGS
        .write()
        .unwrap()
        .insert("show-scam-warning".to_owned(), "N".to_owned());
    // icona galleggiante spenta di base: si può riaccendere dalle Impostazioni
    config::DEFAULT_LOCAL_SETTINGS
        .write()
        .unwrap()
        .insert("disable-floating-window".to_owned(), "Y".to_owned());
    // niente "Powered by RustDesk" nelle Impostazioni
    config::BUILTIN_SETTINGS
        .write()
        .unwrap()
        .insert("hide-powered-by-me".to_owned(), "Y".to_owned());
{blocco_hard}{avvio_bm}}}
"""


RUST_ATTIVAZIONE = r"""
/// Attivazione con codice e agente per le casse Android (aggiunto da personalizzazione/personalizza.py).
/// Gira in un thread del processo dell'app (interfaccia o servizio al boot):
///  - la schermata "Attivazione" (Dart) scrive l'opzione bm-richiesta;
///  - qui si verifica il codice (il registro risponde con server e chiave RustDesk), si genera la
///    password, la si imposta e si registra la cassa sul registro;
///  - poi, ogni ~10 minuti, si comunica lo stato e si rigenera la password se la rubrica lo chiede.
/// La password non viene mai mostrata; il token del dispositivo resta nella cartella privata dell'app.
#[cfg(target_os = "android")]
pub mod bm_cassa {
    use hbb_common::{
        config::{self, Config},
        log,
        rand::{self, Rng},
        serde_json::{self, json, Value},
    };
    use std::{
        path::PathBuf,
        sync::{Mutex, Once},
        time::{Duration, Instant},
    };

    const REGISTRO: &str = "@@REGISTRO@@";
    // server scritto nell'APK (vuoto = server pubblici, prove). La chiave arriva solo dal registro.
    const SERVER: &str = "@@SERVER@@";
    const OPT_RICHIESTA: &str = "bm-richiesta";
    const OPT_STATO: &str = "bm-stato";
    const INTERVALLO_PREDEFINITO: u64 = 600;
    const FILE_TOKEN: &str = "bm_token";
    const FILE_SOSPESO: &str = "bm_in_sospeso";

    static AVVIO: Once = Once::new();
    // ANDROID_ID, modello, versione di Android: passati da Kotlin all'avvio dell'app
    static DISPOSITIVO: Mutex<(String, String, String)> =
        Mutex::new((String::new(), String::new(), String::new()));

    pub fn avvia() {
        AVVIO.call_once(|| {
            std::thread::spawn(ciclo);
        });
    }

    #[no_mangle]
    pub unsafe extern "system" fn Java_ffi_FFI_bmSetDispositivo(
        mut env: jni::JNIEnv,
        _class: jni::objects::JClass,
        android_id: jni::objects::JString,
        modello: jni::objects::JString,
        versione: jni::objects::JString,
    ) {
        let mut leggi = |s: &jni::objects::JString| -> String {
            match env.get_string(s) {
                Ok(v) => String::from(v),
                Err(_) => String::new(),
            }
        };
        let valori = (leggi(&android_id), leggi(&modello), leggi(&versione));
        *DISPOSITIVO.lock().unwrap() = valori;
    }

    fn ciclo() {
        // al boot il servizio parte prima che sia impostata la cartella di configurazione
        while config::APP_DIR.read().unwrap().is_empty() {
            std::thread::sleep(Duration::from_secs(1));
        }
        std::thread::sleep(Duration::from_secs(3));
        if Config::get_option(OPT_STATO).contains("\"in_corso\"") && Config::get_option(OPT_RICHIESTA).is_empty() {
            Config::set_option(OPT_STATO.to_owned(), String::new());
        }
        let mut prossimo = Instant::now();
        loop {
            let richiesta = Config::get_option(OPT_RICHIESTA);
            if !richiesta.is_empty() {
                Config::set_option(OPT_RICHIESTA.to_owned(), String::new());
                attiva(&richiesta);
                prossimo = Instant::now();
            }
            if Instant::now() >= prossimo {
                let attesa = giro_agente();
                prossimo = Instant::now() + Duration::from_secs(attesa);
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    fn percorso(nome: &str) -> PathBuf {
        Config::path(nome)
    }

    fn leggi_file(nome: &str) -> String {
        std::fs::read_to_string(percorso(nome)).unwrap_or_default().trim().to_owned()
    }

    fn scrivi_file(nome: &str, testo: &str) -> bool {
        let p = percorso(nome);
        if let Some(cartella) = p.parent() {
            let _ = std::fs::create_dir_all(cartella);
        }
        std::fs::write(&p, testo).is_ok()
    }

    fn rimuovi_file(nome: &str) {
        let _ = std::fs::remove_file(percorso(nome));
    }

    fn scrivi_stato(stato: &str, messaggio: &str, codice_cassa: &str) {
        let valore = json!({"stato": stato, "messaggio": messaggio, "codice_cassa": codice_cassa});
        Config::set_option(OPT_STATO.to_owned(), valore.to_string());
    }

    fn nuova_password() -> String {
        const ALFABETO: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
        let mut rng = rand::rngs::OsRng;
        (0..24).map(|_| ALFABETO[rng.gen_range(0..ALFABETO.len())] as char).collect()
    }

    /// Imposta la password anche se il cambio dal menu è bloccato.
    fn imposta_password(pw: &str) -> bool {
        let chiave = "disable-change-permanent-password";
        let blocco = config::BUILTIN_SETTINGS.write().unwrap().remove(chiave);
        let ok = Config::set_permanent_password(pw);
        if let Some(v) = blocco {
            config::BUILTIN_SETTINGS.write().unwrap().insert(chiave.to_owned(), v);
        }
        ok
    }

    fn dati_dispositivo() -> (String, String, String) {
        let (mut id, mut modello, mut versione) = DISPOSITIVO.lock().unwrap().clone();
        if id.is_empty() {
            id = crate::encode64(hbb_common::get_uuid());
        }
        if modello.is_empty() {
            modello = "Android".to_owned();
        }
        if versione.is_empty() {
            versione = "Android".to_owned();
        }
        (format!("ANDROID-{}", id), modello, versione)
    }

    fn post(percorso_api: &str, corpo: &Value, token: &str) -> Result<(u16, Value), String> {
        let url = format!("{}{}", REGISTRO.trim_end_matches('/'), percorso_api);
        let client = if url.starts_with("https://") {
            crate::hbbs_http::create_http_client_with_url_strict(&url).map_err(|e| e.to_string())?
        } else {
            crate::hbbs_http::create_http_client_with_url(&url)
        };
        let mut richiesta = client.post(&url).timeout(Duration::from_secs(30)).json(corpo);
        if !token.is_empty() {
            richiesta = richiesta.header("Authorization", format!("Bearer {}", token));
        }
        let risposta = richiesta.send().map_err(|e| e.to_string())?;
        let stato = risposta.status().as_u16();
        let dati: Value = risposta.json().unwrap_or(Value::Null);
        Ok((stato, dati))
    }

    /// Server e chiave dalla risposta del registro. Ok(None): registro di prova senza server aziendale.
    fn server_da_risposta(v: &Value) -> Result<Option<(String, String)>, &'static str> {
        let campo = |k: &str| -> String {
            v.get("rustdesk")
                .and_then(|r| r.get(k))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_owned()
        };
        let (host, chiave) = (campo("host"), campo("chiave"));
        match (host.is_empty(), chiave.is_empty()) {
            (false, false) => Ok(Some((host, chiave))),
            (true, true) if SERVER.is_empty() => Ok(None),
            _ => Err("Server non configurato sul registro: contatta l'assistenza."),
        }
    }

    /// Stesse opzioni impostate dall'installer Windows; la chiave viene riletta a ogni connessione.
    fn applica_server(host: &str, chiave: &str) {
        Config::set_option("custom-rendezvous-server".to_owned(), host.to_owned());
        Config::set_option("relay-server".to_owned(), host.to_owned());
        Config::set_option("key".to_owned(), chiave.to_owned());
        crate::rendezvous_mediator::RendezvousMediator::restart();
    }

    fn attiva(richiesta: &str) {
        let r: Value = serde_json::from_str(richiesta).unwrap_or(Value::Null);
        let testo = |k: &str| -> String {
            r.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_owned()
        };
        let codice = testo("codice");
        let codice_cassa = testo("codice_cassa").to_uppercase();
        let punto = testo("punto_vendita");
        scrivi_stato("in_corso", "Registrazione in corso...", &codice_cassa);
        // prima il codice: se non è valido la cassa resta com'era
        let server = match post("/api/attivazione/verifica", &json!({"codice": codice}), "") {
            Ok((200, v)) => match server_da_risposta(&v) {
                Ok(s) => s,
                Err(e) => {
                    scrivi_stato("errore", e, &codice_cassa);
                    return;
                }
            },
            Ok((_, v)) => {
                let errore = v.get("errore").and_then(|e| e.as_str()).unwrap_or("errore del registro");
                scrivi_stato("errore", errore, &codice_cassa);
                return;
            }
            Err(e) => {
                scrivi_stato("errore", &format!("Registro non raggiungibile: {}", e), &codice_cassa);
                return;
            }
        };
        let pw = nuova_password();
        if !imposta_password(&pw) {
            scrivi_stato("errore", "Impossibile impostare la password sulla cassa.", &codice_cassa);
            return;
        }
        let (hw, modello, versione_os) = dati_dispositivo();
        let corpo = json!({
            "codice": codice,
            "codice_cassa": codice_cassa,
            "rustdesk_id": Config::get_id(),
            "password": pw,
            "sistema": "android",
            "hostname": modello,
            "hw_uuid": hw,
            "versione_os": versione_os,
            "versione_rustdesk": crate::VERSION,
            "punto_vendita": punto,
        });
        match post("/api/attivazione", &corpo, "") {
            Ok((200, v)) => {
                let token = v.get("token").and_then(|t| t.as_str()).unwrap_or("");
                if token.is_empty() || !scrivi_file(FILE_TOKEN, token) {
                    scrivi_stato("errore", "Risposta del registro non valida.", &codice_cassa);
                    return;
                }
                rimuovi_file(FILE_SOSPESO);
                if let Some((host, chiave)) = &server {
                    applica_server(host, chiave);
                }
                scrivi_stato("attivata", "Cassa registrata nella rubrica.", &codice_cassa);
                log::info!("BM: cassa {} attivata", codice_cassa);
            }
            Ok((_, v)) => {
                let errore = v.get("errore").and_then(|e| e.as_str()).unwrap_or("errore del registro");
                scrivi_stato("errore", errore, &codice_cassa);
            }
            Err(e) => {
                scrivi_stato("errore", &format!("Registro non raggiungibile: {}", e), &codice_cassa);
            }
        }
    }

    fn consegna(token: &str, pw: &str) -> bool {
        match post("/api/dispositivo/password", &json!({"password": pw}), token) {
            Ok((200, _)) => {
                rimuovi_file(FILE_SOSPESO);
                log::info!("BM: nuova password consegnata al registro");
                true
            }
            _ => {
                log::warn!("BM: consegna della password non riuscita, ritento");
                false
            }
        }
    }

    /// Un giro dell'agente; restituisce i secondi da attendere prima del prossimo.
    fn giro_agente() -> u64 {
        let token = leggi_file(FILE_TOKEN);
        if token.is_empty() {
            return 60;
        }
        // una password cambiata ma non consegnata va consegnata prima di tutto
        let sospesa = leggi_file(FILE_SOSPESO);
        if !sospesa.is_empty() && !consegna(&token, &sospesa) {
            return 120;
        }
        let (_, modello, versione_os) = dati_dispositivo();
        let corpo = json!({
            "rustdesk_id": Config::get_id(),
            "versione_rustdesk": crate::VERSION,
            "hostname": modello,
            "versione_os": versione_os,
        });
        let intervallo = match post("/api/dispositivo/stato", &corpo, &token) {
            Ok((200, v)) => {
                if v.get("rigenera").and_then(|r| r.as_bool()).unwrap_or(false) {
                    let pw = nuova_password();
                    if scrivi_file(FILE_SOSPESO, &pw) && imposta_password(&pw) {
                        consegna(&token, &pw);
                    } else {
                        rimuovi_file(FILE_SOSPESO);
                        log::error!("BM: impostazione della nuova password non riuscita");
                    }
                }
                v.get("intervallo").and_then(|i| i.as_u64()).unwrap_or(INTERVALLO_PREDEFINITO)
            }
            Ok((401, _)) => {
                log::warn!("BM: dispositivo non riconosciuto o dismesso");
                INTERVALLO_PREDEFINITO * 6
            }
            Ok((s, _)) => {
                log::warn!("BM: registro HTTP {}", s);
                INTERVALLO_PREDEFINITO
            }
            Err(e) => {
                log::warn!("BM: registro non raggiungibile: {}", e);
                INTERVALLO_PREDEFINITO
            }
        };
        intervallo.clamp(60, 3600) + rand::thread_rng().gen_range(0..90)
    }
}
"""

DART_ATTIVAZIONE = """
/// Personalizzazione casse: attivazione con codice (registro delle casse).
/// Scrive la richiesta nell'opzione bm-richiesta; la registra il servizio (Rust), che
/// risponde nell'opzione bm-stato.
class AttivazioneCard extends StatefulWidget {
  const AttivazioneCard({Key? key}) : super(key: key);

  @override
  State<AttivazioneCard> createState() => _AttivazioneCardState();
}

class _AttivazioneCardState extends State<AttivazioneCard> {
  final _codice = TextEditingController();
  final _cassa = TextEditingController();
  final _punto = TextEditingController();
  Timer? _timer;
  String _stato = '';
  String _messaggio = '';
  String _codiceCassa = '';

  @override
  void initState() {
    super.initState();
    _leggi();
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _leggi());
  }

  @override
  void dispose() {
    _timer?.cancel();
    _codice.dispose();
    _cassa.dispose();
    _punto.dispose();
    super.dispose();
  }

  Future<void> _leggi() async {
    final grezzo = await bind.mainGetOption(key: 'bm-stato');
    if (!mounted) return;
    var stato = '';
    var messaggio = '';
    var cassa = '';
    if (grezzo.isNotEmpty) {
      try {
        final m = jsonDecode(grezzo) as Map<String, dynamic>;
        stato = (m['stato'] ?? '').toString();
        messaggio = (m['messaggio'] ?? '').toString();
        cassa = (m['codice_cassa'] ?? '').toString();
      } catch (_) {}
    }
    if (_stato == 'in_corso_locale' && stato != 'attivata' && stato != 'errore') {
      return; // richiesta appena inviata: aspetta la risposta del servizio
    }
    if (stato != _stato || messaggio != _messaggio || cassa != _codiceCassa) {
      setState(() {
        _stato = stato;
        _messaggio = messaggio;
        _codiceCassa = cassa;
      });
    }
  }

  Future<void> _attiva() async {
    final codice = _codice.text.trim().toUpperCase();
    final cassa = _cassa.text.trim().toUpperCase();
    if (codice.isEmpty) {
      setState(() {
        _stato = 'errore';
        _messaggio = 'Inserisci il codice di attivazione.';
      });
      return;
    }
    if (!RegExp(r'^[A-Z0-9][A-Z0-9_-]{2,31}$').hasMatch(cassa)) {
      setState(() {
        _stato = 'errore';
        _messaggio = 'Codice cassa non valido: da 3 a 32 caratteri, lettere, numeri, - e _.';
      });
      return;
    }
    await bind.mainSetOption(
        key: 'bm-richiesta',
        value: jsonEncode({
          'codice': codice,
          'codice_cassa': cassa,
          'punto_vendita': _punto.text.trim(),
        }));
    if (!mounted) return;
    setState(() {
      _stato = 'in_corso_locale';
      _messaggio = 'Registrazione in corso...';
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_stato == 'attivata') {
      return PaddingCard(
        title: 'Cassa registrata',
        titleIcon: const Icon(Icons.verified, color: Colors.green),
        child: Text(
          _codiceCassa.isEmpty ? _messaggio : 'Codice cassa: $_codiceCassa',
          style: const TextStyle(fontSize: 16),
        ),
      );
    }
    final inCorso = _stato == 'in_corso' || _stato == 'in_corso_locale';
    return PaddingCard(
      title: 'Attivazione @@NOME@@',
      titleIcon: const Icon(Icons.key, color: Colors.blue),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text('Inserisci il codice di attivazione e il codice cassa che ti sono stati '
              'forniti. La password viene generata e registrata automaticamente: non va '
              'annotata.'),
          TextField(
            controller: _codice,
            enabled: !inCorso,
            textCapitalization: TextCapitalization.characters,
            decoration: const InputDecoration(labelText: 'Codice di attivazione'),
          ),
          TextField(
            controller: _cassa,
            enabled: !inCorso,
            textCapitalization: TextCapitalization.characters,
            decoration: const InputDecoration(labelText: 'Codice cassa (es. CLI001-PV01-C1)'),
          ),
          TextField(
            controller: _punto,
            enabled: !inCorso,
            decoration: const InputDecoration(labelText: 'Punto vendita (facoltativo)'),
          ),
          const SizedBox(height: 12),
          if (_messaggio.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(
                _messaggio,
                style: TextStyle(color: _stato == 'errore' ? Colors.red : null),
              ),
            ),
          ElevatedButton(
            onPressed: inCorso ? null : _attiva,
            child: Text(inCorso ? 'Registrazione in corso...' : 'Attiva'),
          ),
        ],
      ),
    );
  }
}
"""

DART_ID_CARD = """
/// Personalizzazione casse: ID in grande, visibile anche a servizio fermo.
class IdCassaCard extends StatefulWidget {
  const IdCassaCard({Key? key}) : super(key: key);

  @override
  State<IdCassaCard> createState() => _IdCassaCardState();
}

class _IdCassaCardState extends State<IdCassaCard> {
  String _id = '';

  @override
  void initState() {
    super.initState();
    _leggiId();
  }

  Future<void> _leggiId() async {
    final id = await bind.mainGetMyId();
    if (!mounted) return;
    if (id.isEmpty) {
      Future.delayed(const Duration(seconds: 1), _leggiId);
      return;
    }
    setState(() => _id = id);
  }

  @override
  Widget build(BuildContext context) {
    return PaddingCard(
      title: translate('ID'),
      titleIcon: const Icon(Icons.perm_identity, color: Colors.grey),
      child: SelectableText(
        _id.isEmpty ? '...' : _id,
        style: const TextStyle(fontSize: 34, fontWeight: FontWeight.bold),
      ),
    );
  }
}
"""

DART_AVVIO = """
/// Personalizzazione casse: avvia il servizio all'apertura dell'app (dopo l'attivazione, se
/// prevista) e mostra i permessi che mancano per l'avvio all'accensione.
class AvvioCassaCard extends StatefulWidget {
  const AvvioCassaCard({Key? key}) : super(key: key);

  @override
  State<AvvioCassaCard> createState() => _AvvioCassaCardState();
}

class _AvvioCassaCardState extends State<AvvioCassaCard> {
  static const _richiedeAttivazione = @@ATTIVAZIONE@@;
  // statico: un solo tentativo per apertura dell'app, così "Annulla" non riapre la richiesta
  static bool _tentato = false;
  static final Set<String> _chiesti = {};

  // non è un permesso normale: è il servizio di Accessibilità
  static const _input = 'controllo-input';

  Timer? _timer;
  bool _occupato = false;
  List<String> _mancanti = [];

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _controlla());
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _controlla());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<bool> _attivata() async {
    if (!_richiedeAttivazione) return true;
    final grezzo = await bind.mainGetOption(key: 'bm-stato');
    if (grezzo.isEmpty) return false;
    try {
      return (jsonDecode(grezzo) as Map<String, dynamic>)['stato'] == 'attivata';
    } catch (_) {
      return false;
    }
  }

  Future<void> _controlla() async {
    if (_occupato || !mounted) return;
    if (WidgetsBinding.instance.lifecycleState != AppLifecycleState.resumed) {
      return;
    }
    _occupato = true;
    try {
      // aggiorna lo stato di cattura schermo e controllo input
      await gFFI.invokeMethod('check_service');
      final pronta = await _attivata();
      final mancanti = <String>[];
      if (pronta) {
        // fino ad Android 5.1 questi permessi sono concessi con l'installazione
        final servono = [
          // "mostra sopra altre app" serve solo per l'avvio al boot, da Android 10
          if (androidVersion >= 29) kSystemAlertWindow,
          if (androidVersion >= 23) kRequestIgnoreBatteryOptimizations,
          // prima di Android 11 il sistema non permette di catturare l'audio
          if (androidVersion >= 30) kRecordAudio,
          if (androidVersion >= 33) kAndroid13Notification,
        ];
        for (final permesso in servono) {
          if (!await AndroidPermissionManager.check(permesso)) {
            mancanti.add(permesso);
          }
        }
        // dopo "mostra sopra altre app": la schermata dell'Accessibilità manda l'app in
        // secondo piano e RustDesk prova a mostrare l'icona galleggiante
        if (!gFFI.serverModel.inputOk) {
          mancanti.insert(mancanti.contains(kSystemAlertWindow) ? 1 : 0, _input);
        }
        if (androidVersion >= 30 && !mancanti.contains(kRecordAudio)) {
          await _riaccendiAudio();
        }
      }
      if (!mounted) return;
      if (mancanti.join() != _mancanti.join()) {
        setState(() => _mancanti = mancanti);
      }
      if (pronta && !_tentato) {
        _tentato = true;
        await _avvia();
      } else if (pronta && gFFI.serverModel.mediaOk) {
        // solo a servizio avviato: così non si sovrappone alla richiesta "Avvia ora"
        await _chiediProssimo();
      }
    } catch (e) {
      debugPrint('AvvioCassaCard: $e');
    } finally {
      _occupato = false;
    }
  }

  /// RustDesk spegne l'audio quando manca il permesso e non lo riaccende dopo averlo ottenuto:
  /// lo si riaccende una volta sola, poi vale la scelta fatta con l'interruttore.
  Future<void> _riaccendiAudio() async {
    const riacceso = 'bm-audio-riacceso';
    if (bind.mainGetLocalOption(key: riacceso) == 'Y') return;
    await bind.mainSetOption(key: kOptionEnableAudio, value: defaultOptionYes);
    await bind.mainSetLocalOption(key: riacceso, value: 'Y');
    await gFFI.serverModel.checkAndroidPermission();
  }

  /// Apre la richiesta di Android. Non si aspetta l'esito: se il permesso è negato Android non
  /// risponde, quindi lo rilegge _controlla quando si torna nell'app.
  void _consenti(String permesso) {
    if (permesso == _input) {
      AndroidPermissionManager.startAction(kActionAccessibilitySettings);
    } else {
      AndroidPermissionManager.request(permesso);
    }
  }

  /// Chiede i permessi mancanti uno alla volta, una volta per apertura dell'app.
  Future<void> _chiediProssimo() async {
    final daChiedere = _mancanti.where((p) => !_chiesti.contains(p));
    if (daChiedere.isEmpty) return;
    final permesso = daChiedere.first;
    _chiesti.add(permesso);
    // queste due schermate di Android non spiegano cosa fare: prima un avviso
    if (permesso == _input || permesso == kSystemAlertWindow) {
      var testo = 'Nella prossima schermata attiva @@NOME@@, poi torna qui. '
          'Serve per ripartire da sola quando si accende la cassa.';
      if (permesso == _input) {
        testo = 'Nella prossima schermata apri @@NOME@@, attivala e conferma, poi torna '
            'qui. Senza, il tecnico vede lo schermo ma non può toccarlo.';
        if (androidVersion >= 33) {
          testo += ' Se la voce è bloccata: Impostazioni, App, @@NOME@@, menu in alto a '
              'destra, "Consenti impostazioni con restrizioni".';
        }
      }
      final procedi = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (context) => AlertDialog(
          title: Text(_nome(permesso)),
          content: Text(testo),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(false),
              child: const Text('Più tardi'),
            ),
            TextButton(
              onPressed: () => Navigator.of(context).pop(true),
              child: const Text('Continua'),
            ),
          ],
        ),
      );
      if (procedi != true) return;
    }
    _consenti(permesso);
    // lascia aprire la schermata di Android prima del prossimo controllo
    await Future.delayed(const Duration(seconds: 2));
  }

  Future<void> _avvia() async {
    // Le versioni precedenti spegnevano l'avvio all'accensione aprendo le Impostazioni senza
    // permessi: lo riaccende una volta sola, poi vale la scelta fatta nelle Impostazioni.
    const ripristinato = 'bm-avvio-ripristinato';
    if (bind.mainGetLocalOption(key: ripristinato) != 'Y') {
      await gFFI.invokeMethod(AndroidChannel.kSetStartOnBootOpt, true);
      await bind.mainSetLocalOption(key: ripristinato, value: 'Y');
    }
    if (gFFI.serverModel.isStart) return;
    // fino ad Android 9 la richiesta di cattura schermo ha la casella "Non mostrare più":
    // va spuntata, altrimenti la richiesta torna a ogni accensione
    const avvisato = 'bm-avviso-cattura';
    if (androidVersion < 29 && bind.mainGetLocalOption(key: avvisato) != 'Y') {
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (context) => AlertDialog(
          title: const Text('Cattura dello schermo'),
          content: const Text('Nella prossima finestra spunta "Non mostrare più", '
              'poi tocca "Avvia ora". Così la richiesta non torna a ogni accensione.'),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('Continua'),
            ),
          ],
        ),
      );
      await bind.mainSetLocalOption(key: avvisato, value: 'Y');
    }
    await gFFI.serverModel.startService();
  }

  String _nome(String permesso) {
    if (permesso == _input) return 'Controllo input (Accessibilità)';
    if (permesso == kRecordAudio) return 'Audio';
    if (permesso == kSystemAlertWindow) return 'Mostra sopra altre app';
    if (permesso == kRequestIgnoreBatteryOptimizations) {
      return 'Batteria senza restrizioni';
    }
    return 'Notifiche';
  }

  @override
  Widget build(BuildContext context) {
    if (_mancanti.isEmpty) {
      return const SizedBox.shrink();
    }
    return PaddingCard(
      title: 'Avvio automatico',
      titleIcon: const Icon(Icons.power_settings_new, color: Colors.orange),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text('Concedi questi permessi: servono per il controllo completo '
              'della cassa e per ripartire da soli quando si accende.'),
          for (final permesso in _mancanti)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: ElevatedButton(
                onPressed: () => _consenti(permesso),
                child: Text('Consenti: ${_nome(permesso)}'),
              ),
            ),
        ],
      ),
    );
  }
}
"""

# Android 5 e 6 non hanno dispatchGesture (API 24): i clic del tecnico andrebbero persi.
KOTLIN_TOCCHI_ANDROID5 = """
/**
 * Personalizzazione casse: controllo su Android 5 e 6, dove non si possono simulare i tocchi.
 * Si chiede all'elemento che sta sotto il puntatore di eseguire l'azione (premi, pressione
 * lunga, scorri). Non sono possibili trascinamenti liberi e gesti con due dita.
 * Lo stato si usa solo dal thread di [coda].
 */
internal class TocchiAndroid5(private val servizio: AccessibilityService) {
    private val logTag = "tocchi android5"
    private val thread = android.os.HandlerThread("tocchi-android5").apply { start() }
    private val coda = Handler(thread.looper)
    private val densita = servizio.resources.displayMetrics.density
    private val soglia = ViewConfiguration.get(servizio).scaledTouchSlop
    private val durataLunga =
        ViewConfiguration.getTapTimeout().toLong() + ViewConfiguration.getLongPressTimeout().toLong()

    private var x = 0
    private var y = 0
    private var inizioX = 0
    private var inizioY = 0
    private var premuto = false
    private var trascinato = false
    private var consumato = false
    private var ultimaRotella = 0L

    private val pressioneLunga = Runnable {
        if (premuto && !trascinato) consumato = premi(x, y, AccessibilityNodeInfo.ACTION_LONG_CLICK)
    }

    /** Restituisce false per i tasti Indietro/Home/Recenti, che funzionano già su ogni versione. */
    fun mouse(mask: Int, nx: Int, ny: Int, scala: Int): Boolean {
        when (mask) {
            0, LEFT_MOVE -> esegui { sposta(max(0, nx) * scala, max(0, ny) * scala) }
            LEFT_DOWN -> esegui { giu() }
            LEFT_UP -> esegui { su() }
            RIGHT_UP -> esegui { premi(x, y, AccessibilityNodeInfo.ACTION_LONG_CLICK) }
            MOUSE_TYPE_WHEEL -> if (ny != 0) esegui { rotella(ny < 0) }
            WHEEL_DOWN -> esegui { rotella(true) }
            WHEEL_UP -> esegui { rotella(false) }
            else -> return false
        }
        return true
    }

    /** Trascinamento con un dito da un telefono o tablet. */
    fun tocco(mask: Int, nx: Int, ny: Int, scala: Int) {
        when (mask) {
            TOUCH_PAN_START -> esegui {
                sposta(max(0, nx) * scala, max(0, ny) * scala)
                giu()
            }
            TOUCH_PAN_UPDATE -> esegui { sposta(max(0, x - nx * scala), max(0, y - ny * scala)) }
            TOUCH_PAN_END -> esegui { su() }
        }
    }

    fun chiudi() {
        thread.quit()
    }

    private fun esegui(azione: () -> Unit) {
        coda.post {
            try {
                azione()
            } catch (e: Exception) {
                Log.e(logTag, "errore: $e")
            }
        }
    }

    private fun sposta(nx: Int, ny: Int) {
        x = nx
        y = ny
        if (premuto && (abs(x - inizioX) > soglia || abs(y - inizioY) > soglia)) {
            trascinato = true
            coda.removeCallbacks(pressioneLunga)
        }
    }

    private fun giu() {
        coda.removeCallbacks(pressioneLunga)
        inizioX = x
        inizioY = y
        premuto = true
        trascinato = false
        consumato = false
        coda.postDelayed(pressioneLunga, durataLunga)
    }

    private fun su() {
        if (!premuto) return
        premuto = false
        coda.removeCallbacks(pressioneLunga)
        if (consumato) return
        if (trascinato) trascina(x - inizioX, y - inizioY)
        else premi(x, y, AccessibilityNodeInfo.ACTION_CLICK)
    }

    private fun trascina(dx: Int, dy: Int) {
        val verticale = abs(dy) >= abs(dx)
        if (verticale && dy > 0 && inizioY <= 24 * densita) {
            servizio.performGlobalAction(AccessibilityService.GLOBAL_ACTION_NOTIFICATIONS)
            return
        }
        val nodo = trova(inizioX, inizioY) { scorre(it, verticale, true) } ?: return
        if (cursore(nodo)) {
            // ogni azione sposta il cursore di circa un quinto
            val r = Rect()
            nodo.getBoundsInScreen(r)
            val passi = Math.round(abs(dx) * 5f / max(1, r.width())).coerceIn(1, 5)
            repeat(passi) { scorri(nodo, dx > 0) }
        } else {
            scorri(nodo, if (verticale) dy < 0 else dx < 0)
        }
    }

    private fun rotella(avanti: Boolean) {
        // ogni azione scorre quasi una schermata: uno scatto veloce non deve saltarne molte
        val ora = android.os.SystemClock.uptimeMillis()
        if (ora - ultimaRotella < 250) return
        ultimaRotella = ora
        trova(x, y) { scorre(it, true, false) }?.let { scorri(it, avanti) }
    }

    private fun scorri(nodo: AccessibilityNodeInfo, avanti: Boolean) {
        val fatto = nodo.performAction(
            if (avanti) AccessibilityNodeInfo.ACTION_SCROLL_FORWARD
            else AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
        )
        Log.d(logTag, "scorri avanti:$avanti ${nodo.className} $fatto")
    }

    private fun premi(px: Int, py: Int, azione: Int): Boolean {
        val nodo = trova(px, py) {
            (it.actions and azione) != 0 || (if (azione == AccessibilityNodeInfo.ACTION_CLICK)
                it.isClickable else it.isLongClickable)
        }
        // un pulsante disattivato assorbe il tocco: non si preme quello che ci sta dietro
        if (nodo == null || !nodo.isEnabled) {
            Log.d(logTag, "niente da premere in $px,$py")
            return false
        }
        if (azione == AccessibilityNodeInfo.ACTION_CLICK && nodo.isEditable) {
            nodo.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
        }
        val fatto = nodo.performAction(azione)
        Log.d(logTag, "premi azione:$azione ${nodo.className} $fatto")
        return fatto
    }

    private fun cursore(n: AccessibilityNodeInfo) = n.className?.contains("SeekBar") == true

    private fun scorre(n: AccessibilityNodeInfo, verticale: Boolean, ancheCursori: Boolean): Boolean {
        val azioni = AccessibilityNodeInfo.ACTION_SCROLL_FORWARD or
            AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
        if (!n.isEnabled || (n.actions and azioni) == 0) return false
        if (cursore(n)) return ancheCursori && !verticale
        val classe = n.className?.toString() ?: ""
        val orizzontale = classe.contains("Horizontal") || classe.contains("Pager")
        val soloVerticale = !orizzontale && (classe.contains("ScrollView") ||
            classe.contains("ListView") || classe.contains("GridView"))
        return if (verticale) !orizzontale else !soloVerticale
    }

    /** Elemento più interno che soddisfa [adatto], nella finestra più in alto in quel punto. */
    private fun trova(px: Int, py: Int, adatto: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo? {
        val r = Rect()
        for (finestra in servizio.windows) {
            finestra.getBoundsInScreen(r)
            // solo la prima: non si deve premere qualcosa che sta dietro
            if (r.contains(px, py)) return cerca(finestra.root, px, py, adatto)
        }
        // Android 5 a volte non elenca la finestra in primo piano (es. la schermata Home)
        return cerca(servizio.rootInActiveWindow, px, py, adatto)
    }

    private fun cerca(
        n: AccessibilityNodeInfo?, px: Int, py: Int, adatto: (AccessibilityNodeInfo) -> Boolean
    ): AccessibilityNodeInfo? {
        if (n == null || !n.isVisibleToUser) return null
        val r = Rect()
        n.getBoundsInScreen(r)
        if (!r.contains(px, py)) return null
        for (i in n.childCount - 1 downTo 0) {
            cerca(n.getChild(i), px, py, adatto)?.let { return it }
        }
        return if (adatto(n)) n else null
    }
}
"""

DART_CONTROLLO_LIMITATO = """
/// Personalizzazione casse: su Android 5 e 6 il controllo input è acceso ma limitato.
class ControlloLimitatoCard extends StatelessWidget {
  const ControlloLimitatoCard({Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    if (androidVersion <= 0 || androidVersion >= 24) {
      return const SizedBox.shrink();
    }
    return PaddingCard(
      title: 'Controllo limitato',
      titleIcon: const Icon(Icons.touch_app, color: Colors.orange),
      child: const Text('Questa versione di Android non permette il controllo completo. '
          'Da remoto si possono premere pulsanti, scorrere e scrivere, ma non trascinare '
          'liberamente. In alcune app i tocchi possono non avere effetto.'),
    );
  }
}
"""

def personalizza(radice: Path, cartella: Path, prova: bool) -> list[str]:
    cfg = carica_config(cartella)
    src = Sorgente(radice)
    nome = cfg["nome_app"]

    if MARCATORE in src.leggi("src/common.rs"):
        raise Errore("personalizzazione già applicata a questo sorgente")
    imposta_password(cfg, prova, src.log)

    # 1. server, chiave, nome (submodule hbb_common)
    conf = "libs/hbb_common/src/config.rs"
    if cfg["server"]:
        src.sostituisci_re(conf, r'^pub const RENDEZVOUS_SERVERS: &\[&str\] = &\[[^\]]*\];',
                           f'pub const RENDEZVOUS_SERVERS: &[&str] = &[{stringa_rust(cfg["server"])}];',
                           "server ID/relay")
        if cfg["chiave"]:
            src.sostituisci_re(conf, r'^pub const RS_PUB_KEY: &str = "[^"]*";',
                               f'pub const RS_PUB_KEY: &str = {stringa_rust(cfg["chiave"])};',
                               "chiave pubblica")
        else:
            src.log.append("--  chiave non inclusa nell'APK: la consegna il registro all'attivazione")
    else:
        src.log.append("--  server e chiave non indicati: restano i server pubblici di RustDesk (solo per prove)")
    if cfg.get("nome_interno"):
        # ATTENZIONE: dà il nome anche al file di configurazione (ID, password).
        # Se cambia tra un aggiornamento e l'altro, le casse perdono ID e password.
        src.sostituisci_re(conf, r'(pub static ref APP_NAME: RwLock<String> = RwLock::new\()"RustDesk"(\.to_owned\(\)\);)',
                           r"\g<1>" + stringa_rust(cfg["nome_interno"]) + r"\g<2>",
                           "nome interno (testi nell'app e file di configurazione)")

    # 2. impostazioni bloccate, chiamate in entrambi i punti di avvio
    src.aggiungi_in_fondo("src/common.rs", codice_rust(cfg), "funzione impostazioni cassa")
    ffi = "src/flutter_ffi.rs"
    src.sostituisci(ffi,
                    "    // core_main's load_custom_client does not work for flutter",
                    f"    crate::common::{MARCATORE}();\n"
                    "    // core_main's load_custom_client does not work for flutter",
                    descr="impostazioni all'avvio interfaccia")
    src.sostituisci(ffi,
                    '        log::debug!("startServer from jvm");',
                    '        log::debug!("startServer from jvm");\n'
                    f"        crate::common::{MARCATORE}();",
                    descr="impostazioni all'avvio servizio (boot)")

    # 3. Android: applicationId, nome, avvio automatico
    src.sostituisci("flutter/android/app/build.gradle",
                    'applicationId "com.carriez.flutter_hbb"',
                    f'applicationId "{cfg["application_id"]}"', descr="applicationId")
    man = "flutter/android/app/src/main/AndroidManifest.xml"
    # il manifest punta alla stringa, così apostrofi e accenti li gestisce strings.xml
    src.sostituisci(man, 'android:label="RustDesk"', 'android:label="@string/app_name"', descr="nome app")
    src.sostituisci(man, 'android:label="RustDesk Input"', 'android:label="@string/app_name"',
                    descr="nome servizio accessibilità")
    strings = "flutter/android/app/src/main/res/values/strings.xml"
    src.sostituisci(strings, "RustDesk", xml_esc(nome), volte=None, descr="testi Android")
    src.sostituisci_re("flutter/android/app/src/main/res/values/ic_launcher_background.xml",
                       r'(<color name="ic_launcher_background">)#[0-9a-fA-F]{6}(</color>)',
                       r"\g<1>" + cfg.get("colore_sfondo_icona", "#ffffff") + r"\g<2>", "colore sfondo icona")
    # Impostazioni > Info: sito nostro al posto di rustdesk.com, niente informativa privacy di RustDesk
    sito = (cfg.get("registro") or (f"https://{cfg['server']}" if cfg.get("server") else "")).rstrip("/")
    imp = "flutter/lib/mobile/pages/settings_page.dart"
    if sito:
        src.sostituisci(imp, "'https://rustdesk.com/'", stringa_dart(sito + "/"), volte=2, descr="link al sito")
        src.sostituisci(imp, "Text('rustdesk.com',", f"Text({stringa_dart(urlparse(sito).netloc)},", volte=2,
                        descr="testo del sito")
    src.sostituisci(imp,
                    "            SettingsTile(\n"
                    "              title: Text(translate(\"Privacy Statement\")),\n"
                    "              onPressed: (context) =>\n"
                    "                  launchUrlString('https://rustdesk.com/privacy.html'),\n"
                    "              leading: Icon(Icons.privacy_tip),\n"
                    "            )\n", "", descr="voce informativa privacy di RustDesk")
    src.sostituisci(imp, "import 'package:url_launcher/url_launcher_string.dart';\n", "",
                    descr="import non più usato")
    kt = "flutter/android/app/src/main/kotlin/com/carriez/flutter_hbb"
    if cfg.get("avvio_automatico", True):
        src.sostituisci(f"{kt}/BootReceiver.kt", "getBoolean(KEY_START_ON_BOOT_OPT, false)",
                        "getBoolean(KEY_START_ON_BOOT_OPT, true)", descr="avvio all'accensione (boot)")
        src.sostituisci(f"{kt}/MainActivity.kt", "getBoolean(KEY_START_ON_BOOT_OPT, false)",
                        "getBoolean(KEY_START_ON_BOOT_OPT, true)", descr="avvio all'accensione (interruttore)")
        # Per aprire la richiesta di cattura dal servizio serve "mostra sopra altre app" solo da
        # Android 10. Il permesso batteria non serve per partire, solo per restare attivi.
        src.sostituisci(f"{kt}/BootReceiver.kt",
                        "if (!XXPermissions.isGranted(context, REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, SYSTEM_ALERT_WINDOW)){",
                        "if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&\n"
                        "                !XXPermissions.isGranted(context, SYSTEM_ALERT_WINDOW)) {",
                        descr="permessi richiesti al boot secondo la versione di Android")
        src.sostituisci(f"{kt}/BootReceiver.kt",
                        '"REQUEST_IGNORE_BATTERY_OPTIMIZATIONS or SYSTEM_ALERT_WINDOW is not granted"',
                        '"SYSTEM_ALERT_WINDOW is not granted"', descr="messaggio di log al boot")
        src.sostituisci(f"{kt}/BootReceiver.kt",
                        "import android.Manifest.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS\n", "",
                        descr="import non più usato")
        imp = "flutter/lib/mobile/pages/settings_page.dart"
        src.sostituisci(imp,
                        "          enableStartOnBoot = false;\n"
                        "          gFFI.invokeMethod(AndroidChannel.kSetStartOnBootOpt, false);\n",
                        "          enableStartOnBoot = false;\n",
                        descr="aprire le Impostazioni non spegne l'avvio automatico")
        src.sostituisci(imp,
                        '          "checkAndUpdateStartOnBoot and set _enableStartOnBoot -> false");\n'
                        "      gFFI.invokeMethod(AndroidChannel.kSetStartOnBootOpt, false);\n",
                        '          "checkAndUpdateStartOnBoot and set _enableStartOnBoot -> false");\n',
                        descr="tornare nelle Impostazioni non spegne l'avvio automatico")
        src.sostituisci(imp,
                        "    // start on boot depends on ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS and SYSTEM_ALERT_WINDOW\n"
                        "    if (_hasIgnoreBattery && !_ignoreBatteryOpt) {\n"
                        "      return false;\n    }\n"
                        "    if (!await AndroidPermissionManager.check(kSystemAlertWindow)) {\n",
                        "    // stesse condizioni di BootReceiver.kt\n"
                        "    if (androidVersion >= 29 &&\n"
                        "        !await AndroidPermissionManager.check(kSystemAlertWindow)) {\n",
                        descr="interruttore coerente con i permessi richiesti al boot")
    # Android 5 e 6: azioni di accessibilità al posto dei tocchi simulati
    inp = f"{kt}/InputService.kt"
    src.sostituisci(inp, "    fun onMouseInput(mask: Int, _x: Int, _y: Int) {\n",
                    "    fun onMouseInput(mask: Int, _x: Int, _y: Int) {\n"
                    "        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N &&\n"
                    "            tocchiAndroid5.value.mouse(mask, _x, _y, SCREEN_INFO.scale)) return\n",
                    descr="clic e rotella su Android 5 e 6")
    src.sostituisci(inp, "    fun onTouchInput(mask: Int, _x: Int, _y: Int) {\n",
                    "    fun onTouchInput(mask: Int, _x: Int, _y: Int) {\n"
                    "        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {\n"
                    "            tocchiAndroid5.value.tocco(mask, _x, _y, SCREEN_INFO.scale)\n"
                    "            return\n"
                    "        }\n",
                    descr="trascinamento da telefono su Android 5 e 6")
    src.sostituisci(inp, "    private var leftIsDown = false\n",
                    "    private val tocchiAndroid5 = lazy { TocchiAndroid5(this) }\n"
                    "    private var leftIsDown = false\n", descr="gestore dei tocchi per Android 5 e 6")
    src.sostituisci(inp, "    override fun onDestroy() {\n        ctx = null\n",
                    "    override fun onDestroy() {\n        ctx = null\n"
                    "        if (tocchiAndroid5.isInitialized()) tocchiAndroid5.value.chiudi()\n",
                    descr="chiusura del gestore dei tocchi")
    src.sostituisci(inp, "        setServiceInfo(info)\n",
                    "        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {\n"
                    "            // senza eventi Android non aggiorna gli elementi che il servizio tiene in memoria\n"
                    "            // e dopo un cambio di schermata i clic non trovano più nulla\n"
                    "            info.eventTypes = AccessibilityEvent.TYPES_ALL_MASK\n"
                    "            info.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC\n"
                    "        }\n"
                    "        setServiceInfo(info)\n",
                    descr="eventi di accessibilità su Android 5 e 6")
    src.aggiungi_in_fondo(inp, KOTLIN_TOCCHI_ANDROID5, "classe TocchiAndroid5")
    src.sostituisci(f"{kt}/BootReceiver.kt", '"RustDesk is Open"', f'"{nome}"', descr="avviso al boot")
    src.sostituisci(f"{kt}/MainService.kt", 'const val DEFAULT_NOTIFY_TITLE = "RustDesk"',
                    f'const val DEFAULT_NOTIFY_TITLE = "{nome}"', descr="titolo della notifica")
    src.sostituisci(f"{kt}/MainService.kt", 'val channelName = "RustDesk Service"',
                    f'val channelName = "{nome}"', descr="nome del canale di notifica")
    src.sostituisci(f"{kt}/MainService.kt", 'description = "RustDesk Service Channel"',
                    f'description = "{nome}"', descr="descrizione del canale di notifica")
    # RustDesk segna l'icona galleggiante come creata anche se addView fallisce (manca "mostra
    # sopra altre app"): alla chiusura removeView lancia un'eccezione e l'app va in crash
    src.sostituisci(f"{kt}/FloatingWindowService.kt",
                    "        if (viewCreated) {\n"
                    "            windowManager.removeView(floatingView)\n"
                    "        }\n",
                    "        if (viewCreated) {\n"
                    "            try {\n"
                    "                windowManager.removeView(floatingView)\n"
                    "            } catch (e: Exception) {\n"
                    "                Log.d(logTag, \"removeView failed: $e\")\n"
                    "            }\n"
                    "            viewCreated = false\n"
                    "        }\n",
                    descr="icona galleggiante: niente crash se non era stata mostrata")

    # 4. Interfaccia: apre su "Condividi schermo" e mostra l'ID subito
    src.sostituisci("flutter/lib/mobile/pages/home_page.dart",
                    "    super.initState();\n    initPages();\n  }",
                    "    super.initState();\n    initPages();\n"
                    "    final paginaServer = _pages.indexWhere((p) => p is ServerPage);\n"
                    "    if (paginaServer >= 0) _selectedIndex = paginaServer;\n  }",
                    descr="pagina iniziale = Condividi schermo")
    sp = "flutter/lib/mobile/pages/server_page.dart"
    src.sostituisci(sp,
                    "                        gFFI.serverModel.isStart\n"
                    "                            ? ServerInfo()\n",
                    "                        if (!gFFI.serverModel.isStart) const IdCassaCard(),\n"
                    "                        gFFI.serverModel.isStart\n"
                    "                            ? ServerInfo()\n",
                    descr="ID visibile a servizio fermo")
    src.aggiungi_in_fondo(sp, DART_ID_CARD, "widget IdCassaCard")
    if cfg.get("nascondi_avviso_password"):
        src.sostituisci(sp, "                        buildPresetPasswordWarningMobile(),\n", "",
                        descr="avviso 'Security Alert' nascosto")

    if cfg.get("attivazione") or cfg.get("avvio_automatico", True):
        src.sostituisci(sp, "import 'dart:async';\n", "import 'dart:async';\nimport 'dart:convert';\n",
                        descr="import dart:convert")

    # 4b. Attivazione con codice (registro delle casse) e agente nel servizio
    if cfg.get("attivazione"):
        src.aggiungi_in_fondo("src/common.rs", RUST_ATTIVAZIONE.replace("@@REGISTRO@@", cfg["registro"])
                              .replace("@@SERVER@@", cfg["server"]),
                              f"attivazione e agente (registro {cfg['registro']})")
        src.sostituisci(sp, "                        if (!gFFI.serverModel.isStart) const IdCassaCard(),\n",
                        "                        const AttivazioneCard(),\n"
                        "                        if (!gFFI.serverModel.isStart) const IdCassaCard(),\n",
                        descr="schermata di attivazione")
        src.aggiungi_in_fondo(sp, DART_ATTIVAZIONE.replace("@@NOME@@", nome.replace("'", "\\'")),
                              "widget AttivazioneCard")
        src.sostituisci("flutter/android/app/src/main/kotlin/ffi.kt",
                        "    external fun startServer(app_dir: String, home_dir: String, custom_client_config: String)\n",
                        "    external fun startServer(app_dir: String, home_dir: String, custom_client_config: String)\n"
                        "    external fun bmSetDispositivo(androidId: String, modello: String, versione: String)\n",
                        descr="JNI bmSetDispositivo")
        src.sostituisci(f"{kt}/MainApplication.kt", "        FFI.onAppStart(applicationContext)\n",
                        "        FFI.onAppStart(applicationContext)\n"
                        "        try {\n"
                        "            val androidId = android.provider.Settings.Secure.getString(\n"
                        "                contentResolver, android.provider.Settings.Secure.ANDROID_ID) ?: \"\"\n"
                        "            FFI.bmSetDispositivo(androidId,\n"
                        "                \"${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}\",\n"
                        "                \"Android ${android.os.Build.VERSION.RELEASE}\")\n"
                        "        } catch (e: Throwable) {\n"
                        "            Log.e(TAG, \"bmSetDispositivo: $e\")\n"
                        "        }\n",
                        descr="ANDROID_ID, modello e versione alla parte Rust")

    # 4c. Avvio del servizio all'apertura e permessi (dopo 4b: il riquadro sta sotto l'attivazione)
    if cfg.get("avvio_automatico", True):
        src.sostituisci(sp, "                        if (!gFFI.serverModel.isStart) const IdCassaCard(),\n",
                        "                        const AvvioCassaCard(),\n"
                        "                        if (!gFFI.serverModel.isStart) const IdCassaCard(),\n",
                        descr="avvio del servizio e permessi")
        src.aggiungi_in_fondo(sp, DART_AVVIO.replace(
            "@@ATTIVAZIONE@@", "true" if cfg.get("attivazione") else "false").replace(
            "@@NOME@@", nome.replace("'", "\\'")), "widget AvvioCassaCard")

    # 4d. Avviso su Android 5 e 6
    src.sostituisci(sp, "                        if (!gFFI.serverModel.isStart) const IdCassaCard(),\n",
                    "                        const ControlloLimitatoCard(),\n"
                    "                        if (!gFFI.serverModel.isStart) const IdCassaCard(),\n",
                    descr="avviso controllo limitato")
    src.aggiungi_in_fondo(sp, DART_CONTROLLO_LIMITATO, "widget ControlloLimitatoCard")

    # 5. icone e logo (già generate da prepara_fork.py)
    icone = cartella / "icone"
    da_copiare = []
    res = radice / "flutter/android/app/src/main/res"
    for d in sorted(icone.glob("mipmap-*")):
        for f in sorted(d.glob("*.png")):
            dest = res / d.name / f.name
            if not dest.parent.is_dir():
                raise Errore(f"cartella risorse inesistente: {dest.parent}")
            da_copiare.append((f, dest))
    if not da_copiare:
        raise Errore(f"nessuna icona in {icone} (lancia prima prepara_fork.py)")
    for nome_asset in ("icon.png", "logo.png"):
        if (icone / nome_asset).is_file():
            da_copiare.append((icone / nome_asset, radice / "flutter/assets" / nome_asset))
    src.log.append(f"ok  icone/logo: {len(da_copiare)} file")

    if not prova:
        src.scrivi()
        for a, b in da_copiare:
            shutil.copyfile(a, b)
    return src.log


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--radice", default=".", help="cartella del sorgente RustDesk (default: .)")
    ap.add_argument("--cartella", default="personalizzazione", help="cartella con config.json e icone/")
    ap.add_argument("--prova", action="store_true", help="verifica soltanto, non scrive nulla")
    a = ap.parse_args()
    radice = Path(a.radice).resolve()
    cartella = Path(a.cartella)
    if not cartella.is_absolute():
        cartella = (radice / cartella) if (radice / cartella).is_dir() else cartella.resolve()
    try:
        log = personalizza(radice, cartella, a.prova)
    except (Errore, json.JSONDecodeError, OSError) as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        sys.exit(1)
    print("\n".join(log))
    print("Verifica completata (nessun file scritto)." if a.prova else "Personalizzazione applicata.")


if __name__ == "__main__":
    main()
