# Dialog and buttons
dialog-title = Impostazioni VPN
button-ok = OK
button-apply = Applica
button-cancel = Annulla
button-close = Chiudi

# Labels
label-server-address = Indirizzo server VPN
label-auth-method = Metodo di autenticazione
label-tunnel-type = Tipo di tunnel
label-cert-source = Origine del certificato
label-icon-theme = Tema icone
label-color-theme = Tema colore
label-username = Nome utente
label-username-required = Il nome utente è richiesto per l'autenticazione
label-password = Password
label-no-dns = Non modificare la configurazione del resolver DNS
label-no-split-dns = Disabilita DNS diviso per systemd-resolved
label-dns-resolver = Resolver DNS
label-dns-servers = Server DNS aggiuntivi
label-ignored-dns-servers = Server DNS ignorati
label-search-domains = Domini di ricerca aggiuntivi
label-ignored-domains = Domini di ricerca ignorati
label-routing-domains = Tratta i domini di ricerca ricevuti come domini di routing
label-ca-cert = Certificati root CA del server
label-no-cert-check = Disabilita tutti i controlli dei certificati TLS
label-password-factor = Indice del fattore password, 1..N
label-keychain = Memorizzare la password utente nel portachiavi
label-ike-lifetime = Durata IPsec IKE SA, secondi
label-ike-persist = Memorizza sessione IPsec IKE
label-ike-version = Versione del protocollo IKE
label-ike-cert-validation = Convalida del certificato del gateway IKE
label-no-keepalive = Disabilita pacchetti keepalive IPsec
label-port-knock = Abilita port knocking NAT-T
label-no-routing = Ignora tutte le route acquisite
label-default-routing = Imposta route predefinita attraverso il tunnel
label-add-routes = Route statiche aggiuntive
label-ignored-routes = Route da ignorare
label-client-cert = File certificato client
label-driver-file = File driver PKCS11
label-cert-password = Password PFX
label-pkcs11-pin = PIN PKCS11
label-cert-id = ID esadecimale del certificato PKCS11
label-cert-name = Nome comune del certificato
label-language = Lingua
label-system-default = Predefinito di sistema
label-username-password = Nome utente e password
label-auto-connect = Connetti automaticamente all'avvio
label-auto-disconnect = Disconnetti automaticamente all'uscita
label-ip-lease-time = Tempo di lease IP personalizzato, secondi
label-disable-ipv6 = La rotta predefinita disabilita IPv6
label-mtu = MTU
label-profile-name = Nome profilo
label-confirmation = Si prega di confermare
label-mobile-access = Accesso mobile
label-machine-cert-auth = Autenticazione con certificato macchina
label-supported-files = Tipi di file supportati
label-all-files = Tutti i file
label-cancel = Annulla
label-open = Apri
label-select-file = Seleziona un file
label-ca-cert-files = Certificati X.509
label-allow-forwarding = Consenti inoltro pacchetti
label-tls-version-max = Versione massima di TLS
label-use-internal-gateway-ip = Usa l'indirizzo IP interno del gateway
label-pin-required = Il PIN è richiesto per l'autenticazione del dispositivo HSM
label-pin = PIN
label-notification-level = Livello di notifica
label-profile = Profilo
label-server = Server
label-credentials = Credenziali
label-enter-server-address = Inserisci l'indirizzo del server per recuperare le opzioni di accesso
label-fetching-login-options = Recupero delle opzioni di accesso dal server…
label-fetch-login-options = Premi Invio o fai clic sul pulsante di aggiornamento per recuperare le opzioni di accesso
label-refresh-login-options = Recupera le opzioni di accesso dal server

# Tabs and expanders
tab-connection = Connessione
tab-advanced = Avanzate
tab-application = Applicazione
expand-dns = DNS
expand-routing = Routing
expand-certificates = Certificati
expand-ipsec = IPsec

# Error messages
error-no-server-name = Nessun indirizzo server specificato
error-no-auth = Nessun metodo di autenticazione selezionato
error-file-not-exist = Il file non esiste: {$path}
error-invalid-cert-id = ID certificato non in formato esadecimale: {$id}
error-ca-root-not-exist = Il percorso root CA non esiste: {$path}
error-validation = Errore di validazione
error-profile-not-found = Profilo non trovato: {$profile}
error-user-input-canceled = Input utente annullato
error-connection-cancelled = Connessione annullata
error-unknown-event = Evento sconosciuto: {$event}
error-no-service-connection = Nessuna connessione al servizio
error-empty-input = L'input non può essere vuoto
error-invalid-object = Oggetto non valido
error-no-connector = Nessun connettore tunnel
error-tunnel-disconnected = Tunnel disconnesso, ultimo messaggio: {$message}
error-unexpected-reply = Risposta inaspettata
error-auth-failed = Autenticazione fallita
error-no-login-type = Parametro obbligatorio mancante: login-type
error-connection-timeout = Timeout della connessione
error-invalid-response = Risposta non valida!
error-cannot-acquire-access-cookie = Impossibile ottenere il cookie di accesso!
error-request-failed-error-code = Richiesta fallita, codice di errore: {$error_code}
error-no-root-privileges = Questo programma deve essere eseguito come utente root!
error-no-net-admin-capability = Questo programma richiede i privilegi di root o la capability CAP_NET_ADMIN!
error-missing-required-parameters = Parametri obbligatori mancanti: nome server e/o tipo di accesso!
error-missing-server-name = Parametro obbligatorio mancante: nome server!
error-no-connector-for-challenge-code = Nessun connettore per inviare il codice di sfida!
error-probing-failed = Sondaggio fallito, il server non è raggiungibile tramite la porta NATT!
error-invalid-sexpr = sexpr non valido: {$value}
error-invalid-value = Valore non valido
error-udp-request-failed = Errore nell'invio della richiesta UDP
error-no-tty = Nessun TTY collegato per ottenere l'input dell'utente
error-invalid-auth-response = Risposta di autenticazione non valida
error-invalid-client-settings = Risposta delle impostazioni client non valida
error-invalid-cert-response = Risposta del certificato non valida
error-certificate-enrollment-failed = Registrazione del certificato fallita, codice di errore: {$code}
error-missing-cert-path = Manca il percorso al file PKCS12!
error-missing-cert-password = Manca la password PKCS12!
error-missing-reg-key = Manca la chiave di registrazione!
error-invalid-otp-reply = Risposta OTP non valida
error-udp-encap-failed = Impossibile impostare l'opzione socket UDP_ENCAP, codice di errore: {$code}
error-so-no-check-failed = Impossibile impostare l'opzione socket SO_NO_CHECK, codice di errore: {$code}
error-keepalive-failed = Keepalive fallito
error-receive-failed = Ricezione fallita
error-unknown-color-scheme = Valore schema colori sconosciuto
error-cannot-determine-ip = Impossibile determinare l'IP predefinito
error-device-not-found = Dispositivo {$device} non trovato
error-invalid-command = Comando non valido: {$command}
error-otp-browser-failed = Impossibile ottenere l'OTP dal browser
error-invalid-operation-mode = Modalità operativa non valida
error-invalid-tunnel-type = Tipo di tunnel non valido
error-invalid-cert-type = Tipo di certificato non valido
error-invalid-icon-theme = Tema icone non valido
error-no-natt-reply = Nessuna risposta NATT
error-not-implemented = Non implementato
error-unknown-packet-type = Tipo di pacchetto sconosciuto
error-no-sender = Nessun mittente
error-empty-ccc-session = Sessione CCC vuota
error-no-om-session = Nessuna sessione nella risposta, il server VPN potrebbe aver esaurito le licenze OM
error-no-office-mode-kernel-transport = Il gateway non ha assegnato alcun indirizzo Office Mode, il che richiede il trasporto tcpt o udp
error-identity-timeout = Timeout durante l'attesa della risposta di identità, il tipo di accesso è corretto?
error-not-challenge-state = Non è uno stato di sfida
error-no-pkcs8 = Nessun percorso PEM PKCS8 fornito
error-no-pkcs12 = Nessun percorso e password PKCS12 forniti
error-no-pkcs11 = Nessun PIN PKCS11 fornito
error-untrusted-pkcs11-driver = Il driver PKCS11 {$path} non è attendibile: usare un nome di libreria o un percorso assoluto modificabile solo dagli amministratori
error-cannot-read-cert = Impossibile leggere il certificato client: {$path}
error-cannot-read-ca-cert = Impossibile leggere il certificato della CA: {$path}
error-no-ipv4 = Nessun indirizzo IPv4 per {$server}
error-sysctl-not-converged = Sysctl non converge: {$entry}
error-no-ipsec-session = Nessuna sessione IPsec
error-no-challenge = Nessuna sfida nel payload
error-endless-challenges = Loop infinito di sfide del nome utente
error-cannot-send-request = Impossibile inviare la richiesta al servizio
error-cannot-read-reply = Impossibile leggere la risposta dal servizio
error-invalid-transport-type = Tipo di trasporto non valido
error-invalid-ike-version = Versione IKE non valida
error-invalid-ike-cert-validation = Tipo di convalida del certificato IKE non valido
error-invalid-dns-resolver = Resolver DNS non valido
error-netns-shared-resolv-conf = systemd-resolved è in esecuzione in un altro namespace di rete che condivide /etc/resolv.conf con questo. Creare /etc/netns/<name>/resolv.conf per il namespace o impostare l'opzione dns-resolver.
error-invalid-tls-version-max = Versione TLS massima non valida
error-certificate-verify-failed = Validazione del certificato TLS fallita. Il certificato del server è non valido, scaduto o non attendibile.
error-invalid-gateway-info = Risposta informazioni gateway non valida
error-invalid-notification-level = Livello di notifica non valido
error-unsupported-login-type = Tipo di accesso non supportato

# Placeholder texts
placeholder-domains = Domini separati da virgole
placeholder-ip-addresses = Indirizzi IP separati da virgole
placeholder-routes = Route separate da virgole nel formato x.x.x.x/x
placeholder-certs = File PEM o DER separati da virgole

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (obsoleto)

# Certificate types
cert-type-none = Nessuno
cert-type-pfx = Archivio chiavi PFX (PKCS12)
cert-type-pem = File PEM con certificato e chiave privata
cert-type-hw = Dispositivo HSM
cert-type-system = Archivio certificati di sistema

# Transport types
transport-type-autodetect = Rilevamento automatico
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Rilevamento automatico
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Nessuna
ike-cert-validation-fingerprints = Impronte digitali della CA interna
ike-cert-validation-trusted-issuers = Certificati radice attendibili

# DNS resolvers
dns-resolver-autodetect = Rilevamento automatico
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Disattivato
notification-level-minimal = Minimo
notification-level-standard = Standard
notification-level-verbose = Dettagliato

# Icon themes
theme-autodetect = Rileva automaticamente
theme-dark = Scuro
theme-light = Chiaro

# Connection info
info-connected-since = Connesso da
info-server-name = Nome server
info-user-name = Nome utente
info-login-type = Tipo di accesso
info-tunnel-type = Tipo di tunnel
info-transport-type = Tipo di trasporto IPsec
info-ip-address = Indirizzo IP
info-dns-servers = Server DNS
info-search-domains = Domini di ricerca
info-interface = Interfaccia
info-dns-configured = DNS configurato
info-routing-configured = Routing configurato
info-default-route = Route predefinita
info-connection-profile = Profilo di connessione
info-rtt = RTT
info-bytes-received = Byte ricevuti
info-bytes-sent = Byte inviati
info-rate-received = Velocità in ricezione
info-rate-sent = Velocità in invio
info-packets-received = Pacchetti ricevuti
info-packets-sent = Pacchetti inviati
info-ike-version = Versione del protocollo IKE
info-ike-initiator-spi = SPI dell'iniziatore SA IKE
info-ike-responder-spi = SPI del risponditore SA IKE
info-ike-lifetime = Durata della SA IKE
info-ike-timestamp = Marca temporale della SA IKE
info-ike-expiration = Scadenza della SA IKE
info-esp-spi-in = SPI ESP in ingresso
info-esp-spi-out = SPI ESP in uscita
info-esp-encryption-in = Crittografia ESP in ingresso
info-esp-authentication-in = Autenticazione ESP in ingresso
info-esp-encryption-out = Crittografia ESP in uscita
info-esp-authentication-out = Autenticazione ESP in uscita
info-ipsec-sa = SA IPsec

# Application
app-title = Client VPN SNX-RS
app-connection-error = Errore di connessione
app-connection-success = Connessione riuscita

# About dialog
about-version = Versione
about-authors = Autori
about-license = Licenza

# Authentication
auth-dialog-title = Fattore di autenticazione VPN
auth-dialog-message = Inserisci il tuo fattore di autenticazione:
auth-save-credentials = Salva credenziali
auth-save-plain-text-warning = La password verrà salvata in chiaro
auth-saved-password-rejected-title = Password salvata rifiutata
auth-saved-password-rejected = Il gateway ha rifiutato la password salvata - la password è errata oppure la richiesta MFA è stata forse rifiutata. Inserire di nuovo la password.

# Status dialog
status-dialog-title = Informazioni di connessione
status-button-copy = Copia
status-show-stats = Mostra statistiche in tempo reale
status-button-settings = Impostazioni
status-button-connect = Connetti
status-button-disconnect = Disconnetti

# Tray menu
tray-menu-connect = Connetti
tray-menu-disconnect = Disconnetti
tray-menu-status = Stato connessione...
tray-menu-settings = Impostazioni...
tray-menu-about = Informazioni...
tray-menu-exit = Esci

# CLI Messages
cli-identity-provider-auth = Per l'autenticazione tramite il provider di identità, apri il seguente URL nel tuo browser:
cli-tunnel-connected = Tunnel connesso, premi Ctrl+C per uscire.
cli-tunnel-disconnected = Tunnel disconnesso
cli-another-instance-running = Un'altra istanza di snx-rs è già in esecuzione
cli-app-terminated = Applicazione terminata da un segnale
cli-mobile-access-auth = Per l'autenticazione dell'accesso mobile, accedi a { $url }, poi trova una password utente in formato esadecimale nel codice sorgente HTML della pagina e inseriscila qui.
cli-certificate-enrolled = Il certificato è stato registrato con successo.
cli-no-ike-state = Nessuno stato della SA IKE!
cli-rekey-state-pending = Lo stato della SA IKE non è ancora cambiato, viene mostrato lo stato precedente

# Connection Messages
connection-connected-to = Connesso a {$server}
connection-connecting-to = Connessione a {$server} in corso
connection-disconnected-from = Disconnesso da {$server}
connection-disconnecting-ike-expiry = Disconnessione imminente per scadenza della SA IKE
connection-rekeyed = Chiavi del tunnel IPsec rinnovate correttamente

# Languages
language-cs-CZ = Ceco
language-da-DK = Danese
language-de-DE = Tedesco
language-en-US = Inglese
language-es-ES = Spagnolo
language-fi-FI = Finlandese
language-fr-FR = Francese
language-hr-HR = Croato
language-it-IT = Italiano
language-nl-NL = Olandese
language-no-NO = Norvegese
language-pl-PL = Polacco
language-pt-PT = Portoghese
language-pt-BR = Portoghese Brasiliano
language-ru-RU = Russo
language-sk-SK = Slovacco
language-sv-SE = Svedese

# Connection status messages
connection-status-disconnected = Disconnesso
connection-status-connected = Connesso
connection-status-connecting = Connessione in corso
connection-status-connected-since = Connesso da: {$since}
connection-status-mfa-pending = In attesa di MFA: {$mfa_type}

# Login options
login-options-server-address = Indirizzo server
login-options-server-ip = IP server
login-options-client-enabled = Client abilitato
login-options-supported-protocols = Protocolli supportati
login-options-preferred-protocol = Protocollo preferito
login-options-tcpt-port = Porta TCPT
login-options-natt-port = Porta NATT
login-options-internal-ca-fingerprint = Impronta CA interna

# Connection profiles
profile-delete-prompt = Sei sicuro di voler eliminare il profilo selezionato?
profile-default-name = Predefinito
profile-new-title = Nuovo profilo di connessione
profile-rename-title = Rinomina profilo di connessione
profiles-header = Profili di connessione
