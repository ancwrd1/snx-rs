# Dialog and buttons
dialog-title = VPN-indstillinger
button-ok = OK
button-apply = Anvend
button-cancel = Annuller
button-close = Luk

# Labels
label-server-address = VPN-serveradresse
label-auth-method = Godkendelsesmetode
label-tunnel-type = Tunneltype
label-cert-source = Certifikatkilde
label-icon-theme = Ikon-tema
label-color-theme = Farvetema
label-username = Brugernavn
label-username-required = Brugernavn er påkrævet for godkendelse
label-password = Adgangskode
label-no-dns = Ændr ikke DNS-konfigurationen
label-no-split-dns = Deaktiver split-DNS for systemd-resolved
label-dns-resolver = DNS-resolver
label-dns-servers = Yderligere DNS-servere
label-ignored-dns-servers = Ignorerede DNS-servere
label-search-domains = Yderligere søgedomæner
label-ignored-domains = Ignorerede søgedomæner
label-routing-domains = Behandl modtagne søgedomæner som routingdomæner
label-ca-cert = Server CA-rodcertifikat
label-no-cert-check = Deaktiver alle TLS-certifikatkontroller
label-password-factor = Adgangskodefaktorindeks, 1..N
label-keychain = Gem brugeradgangskode i nøgleringen
label-ike-lifetime = IPsec IKE SA-levetid, sekunder
label-ike-persist = Gem IPsec IKE-session
label-ike-version = IKE-protokolversion
label-ike-cert-validation = Validering af IKE-gatewaycertifikat
label-no-keepalive = Deaktiver IPsec keepalive-pakker
label-port-knock = Aktiver NAT-T port knocking
label-no-routing = Ignorer alle modtagne ruter
label-default-routing = Angiv standardrute gennem tunnellen
label-add-routes = Yderligere statiske ruter
label-ignored-routes = Ruter der skal ignoreres
label-client-cert = Klientcertifikatfil
label-driver-file = PKCS11-driverfil
label-cert-password = PFX-adgangskode
label-pkcs11-pin = PKCS11-PIN
label-cert-id = PKCS11-certifikatets hexadecimale ID
label-cert-name = Certifikatets fællesnavn
label-language = Sprog
label-system-default = Systemstandard
label-username-password = Brugernavn og adgangskode
label-auto-connect = Forbind automatisk ved opstart
label-auto-disconnect = Afbryd forbindelsen automatisk ved afslutning
label-ip-lease-time = Brugerdefineret IP-leasetid, sekunder
label-disable-ipv6 = Standardrute deaktiverer IPv6
label-mtu = MTU
label-profile-name = Profilnavn
label-confirmation = Bekræft venligst
label-mobile-access = Mobiladgang
label-machine-cert-auth = Maskincertifikatgodkendelse
label-supported-files = Understøttede filtyper
label-all-files = Alle filer
label-cancel = Annuller
label-open = Åbn
label-select-file = Vælg en fil
label-ca-cert-files = X.509-certifikater
label-allow-forwarding = Tillad pakkeviderestilling
label-tls-version-max = Maksimal TLS-version
label-use-internal-gateway-ip = Brug gatewayens interne IP-adresse
label-pin-required = PIN er påkrævet for HSM-enhedsgodkendelse
label-pin = PIN
label-notification-level = Notifikationsniveau
label-profile = Profil
label-server = Server
label-credentials = Legitimationsoplysninger
label-enter-server-address = Indtast serveradressen for at hente login-mulighederne
label-fetching-login-options = Henter login-mulighederne fra serveren…
label-fetch-login-options = Tryk på Enter eller klik på opdateringsknappen for at hente login-mulighederne
label-refresh-login-options = Hent login-mulighederne fra serveren

# Tabs and expanders
tab-connection = Forbindelse
tab-advanced = Avanceret
tab-application = Program
expand-dns = DNS
expand-routing = Routing
expand-certificates = Certifikater
expand-ipsec = IPsec

# Error messages
error-no-server-name = Ingen serveradresse angivet
error-no-auth = Ingen godkendelsesmetode valgt
error-file-not-exist = Filen findes ikke: {$path}
error-invalid-cert-id = Certifikat-ID er ikke i hexadecimalt format: {$id}
error-ca-root-not-exist = CA-rodsti findes ikke: {$path}
error-validation = Valideringsfejl
error-profile-not-found = Profil ikke fundet: {$profile}
error-user-input-canceled = Brugerinput annulleret
error-connection-cancelled = Forbindelse annulleret
error-unknown-event = Ukendt begivenhed: {$event}
error-no-service-connection = Ingen forbindelse til tjenesten
error-empty-input = Input kan ikke være tomt
error-invalid-object = Ugyldigt objekt
error-no-connector = Ingen tunnelforbindelse
error-tunnel-disconnected = Tunnel afbrudt, sidste besked: {$message}
error-unexpected-reply = Uventet svar
error-auth-failed = Godkendelse mislykkedes
error-no-login-type = Manglende påkrævet parameter: login-type
error-connection-timeout = Forbindelsestimeout
error-invalid-response = Ugyldigt svar
error-cannot-acquire-access-cookie = Kan ikke hente adgangscookie!
error-cannot-send-request = Kan ikke sende anmodning til tjenesten
error-cannot-read-reply = Kan ikke læse svar fra tjenesten
error-no-ipv4 = Ingen IPv4-adresse for {$server}
error-sysctl-not-converged = Sysctl konvergerede ikke: {$entry}
error-not-challenge-state = Ikke en udfordringsstatus
error-no-challenge = Ingen udfordring i data
error-endless-challenges = Uendelig løkke af brugernavnudfordringer
error-no-pkcs12 = Ingen PKCS12-sti og adgangskode angivet
error-no-pkcs8 = Ingen PKCS8 PEM-sti angivet
error-no-pkcs11 = Ingen PKCS11 PIN angivet
error-untrusted-pkcs11-driver = PKCS11-driveren {$path} er ikke betroet: brug et biblioteksnavn eller en absolut sti, som kun administratorer kan ændre
error-cannot-read-cert = Kan ikke læse klientcertifikatet: {$path}
error-cannot-read-ca-cert = Kan ikke læse CA-certifikatet: {$path}
error-no-ipsec-session = Ingen IPsec-session
error-request-failed-error-code = Anmodning mislykkedes, feilkode: {$error_code}
error-no-root-privileges = Dette program skal køres som root-bruger!
error-no-net-admin-capability = Dette program kræver root-rettigheder eller CAP_NET_ADMIN-kapabiliteten!
error-missing-required-parameters = Manglende påkrævede parametre: servernavn og/eller adgangstype!
error-missing-server-name = Manglende påkrævet parameter: servernavn!
error-invalid-sexpr = Ugyldig sexpr: {$value}
error-invalid-value = Ugyldig værdi
error-udp-request-failed = Fejl ved afsendelse af UDP-anmodning
error-no-tty = Ingen TTY tilsluttet til brugerinput
error-invalid-auth-response = Ugyldigt godkendelsessvar
error-invalid-client-settings = Ugyldige klientindstillinger
error-invalid-cert-response = Ugyldigt certifikatsvar
error-certificate-enrollment-failed = Certifikatregistrering mislykkedes, fejlkode: {$code}
error-missing-cert-path = Manglende sti til PKCS12-certifikat!
error-missing-cert-password = Manglende PKCS12-adgangskode!
error-missing-reg-key = Manglende registreringsnøgle!
error-invalid-otp-reply = Ugyldigt OTP-svar
error-udp-encap-failed = Kan ikke indstille UDP_ENCAP socket-option, feilkode: {$code}
error-so-no-check-failed = Kan ikke indstille SO_NO_CHECK socket-option, feilkode: {$code}
error-keepalive-failed = Keepalive mislykkedes
error-receive-failed = Modtagelse mislykkedes
error-unknown-color-scheme = Ukendt farveskema-værdi
error-cannot-determine-ip = Kan ikke bestemme standard-IP
error-device-not-found = Enhed {$device} ikke fundet
error-invalid-command = Ugyldig kommando: {$command}
error-otp-browser-failed = Kan ikke få OTP fra browseren
error-invalid-operation-mode = Ugyldig driftsmåde
error-invalid-tunnel-type = Ugyldig tunneltype
error-invalid-cert-type = Ugyldig certifikattype
error-invalid-icon-theme = Ugyldigt ikon-tema
error-no-natt-reply = Intet NATT-svar
error-not-implemented = Ikke implementeret
error-unknown-packet-type = Ukendt pakketype
error-no-sender = Ingen afsender
error-empty-ccc-session = Tom CCC-session
error-no-om-session = Ingen session i svaret, VPN-serveren er muligvis løbet tør for OM-licenser
error-no-office-mode-kernel-transport = Gatewayen tildelte ingen Office Mode-adresse, hvilket kræver transporten tcpt eller udp
error-identity-timeout = Timeout ved venten på identitetssvar, er adgangstypen korrekt?
error-probing-failed = Sondering mislykkedes, serveren er ikke tilgængelig via NATT-port!
error-no-connector-for-challenge-code = Ingen connector til at sende challenge-koden til!
error-invalid-transport-type = Ugyldig transporttype
error-invalid-ike-version = Ugyldig IKE-version
error-invalid-ike-cert-validation = Ugyldig type af IKE-certifikatvalidering
error-invalid-dns-resolver = Ugyldig DNS-resolver
error-netns-shared-resolv-conf = systemd-resolved kører i et andet netværksnavnerum, som deler /etc/resolv.conf med dette. Opret /etc/netns/<name>/resolv.conf for navnerummet, eller angiv indstillingen dns-resolver.
error-invalid-tls-version-max = Ugyldig maksimal TLS-version
error-certificate-verify-failed = TLS-certifikatvalidering mislykkedes. Serverens certifikat er ugyldigt, udløbet eller ikke betroet.
error-invalid-gateway-info = Ugyldigt gateway-informationssvar
error-invalid-notification-level = Ugyldigt notifikationsniveau
error-unsupported-login-type = Logintypen understøttes ikke

# Placeholder texts
placeholder-domains = Domæner adskilt med komma
placeholder-ip-addresses = IP-adresser adskilt med komma
placeholder-routes = Ruter adskilt med komma i formatet x.x.x.x/x
placeholder-certs = PEM- eller DER-filer adskilt med komma

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (forældet)

# Certificate types
cert-type-none = Ingen
cert-type-pfx = PFX (PKCS12)-nøglelager
cert-type-pem = PEM-fil med certifikat og privat nøgle
cert-type-hw = HSM-enhed
cert-type-system = Systemets certifikatlager

# Transport types
transport-type-autodetect = Automatisk registrering
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Automatisk registrering
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Ingen
ike-cert-validation-fingerprints = Fingeraftryk for intern CA
ike-cert-validation-trusted-issuers = Betroede rodcertifikater

# DNS resolvers
dns-resolver-autodetect = Automatisk registrering
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Fra
notification-level-minimal = Minimalt
notification-level-standard = Standard
notification-level-verbose = Detaljeret

# Icon themes
theme-autodetect = Automatisk registrering
theme-dark = Mørk
theme-light = Lys

# Connection info
info-connected-since = Forbundet siden
info-server-name = Servernavn
info-user-name = Brugernavn
info-login-type = Logintype
info-tunnel-type = Tunneltype
info-transport-type = IPsec-transporttype
info-ip-address = IP-adresse
info-dns-servers = DNS-servere
info-search-domains = Søgedomæner
info-interface = Interface
info-dns-configured = DNS konfigureret
info-routing-configured = Routing konfigureret
info-default-route = Standardrute
info-connection-profile = Forbindelsesprofil
info-rtt = RTT
info-bytes-received = Modtagne bytes
info-bytes-sent = Sendte bytes
info-rate-received = Modtagelseshastighed
info-rate-sent = Sendehastighed
info-packets-received = Modtagne pakker
info-packets-sent = Sendte pakker
info-ike-version = IKE-protokolversion
info-ike-initiator-spi = IKE SA-initiator-SPI
info-ike-responder-spi = IKE SA-responder-SPI
info-ike-lifetime = IKE SA-levetid
info-ike-timestamp = IKE SA-tidsstempel
info-ike-expiration = IKE SA-udløb
info-esp-spi-in = Indgående ESP-SPI
info-esp-spi-out = Udgående ESP-SPI
info-esp-encryption-in = Indgående ESP-kryptering
info-esp-authentication-in = Indgående ESP-godkendelse
info-esp-encryption-out = Udgående ESP-kryptering
info-esp-authentication-out = Udgående ESP-godkendelse
info-ipsec-sa = IPsec SA

# Application
app-title = SNX-RS VPN-klient
app-connection-error = Forbindelsesfejl
app-connection-success = Forbindelse lykkedes

# About dialog
about-version = Version
about-authors = Forfattere
about-license = Licens

# Authentication
auth-dialog-title = VPN-godkendelsesfaktor
auth-dialog-message = Indtast din godkendelsesfaktor:
auth-save-credentials = Gem loginoplysninger
auth-save-plain-text-warning = Adgangskoden gemmes som almindelig tekst
auth-saved-password-rejected-title = Gemt adgangskode afvist
auth-saved-password-rejected = Gatewayen afviste den gemte adgangskode - adgangskoden er forkert, eller MFA-anmodningen blev måske afvist. Indtast adgangskoden igen.

# Status dialog
status-dialog-title = Forbindelsesinformation
status-button-copy = Kopiér
status-show-stats = Vis live statistik
status-button-settings = Indstillinger
status-button-connect = Forbind
status-button-disconnect = Afbryd

# Tray menu
tray-menu-connect = Forbind
tray-menu-disconnect = Afbryd
tray-menu-status = Forbindelsesstatus...
tray-menu-settings = Indstillinger...
tray-menu-about = Om...
tray-menu-exit = Afslut

# CLI Messages
cli-identity-provider-auth = For godkendelse via identitetsudbyder, åbn følgende URL i din browser:
cli-tunnel-connected = Tunnel forbundet, tryk Ctrl+C for at afslutte.
cli-tunnel-disconnected = Tunnel forbindelse afbrudt
cli-another-instance-running = En anden forekomst af snx-rs kører allerede
cli-app-terminated = Applikation afsluttet af signal
cli-mobile-access-auth = Til mobiladgangsautentificering skal du logge ind på { $url }, finde en brugeradgangskode i hex-formatet i sidens HTML-kilde og indtaste den her.
cli-certificate-enrolled = Certifikatet er blevet registreret.
cli-no-ike-state = Ingen IKE SA-tilstand!
cli-rekey-state-pending = IKE SA-tilstanden er endnu ikke ændret, viser den forrige tilstand

# Connection Messages
connection-connected-to = Forbundet til {$server}
connection-connecting-to = Opretter forbindelse til {$server}
connection-disconnected-from = Forbindelse til {$server} afbrudt
connection-disconnecting-ike-expiry = Forbindelsen afbrydes snart på grund af udløb af IKE SA
connection-rekeyed = IPsec-tunnelens nøgler blev fornyet

# Languages
language-cs-CZ = Tjekkisk
language-da-DK = Dansk
language-de-DE = Tysk
language-en-US = Engelsk
language-es-ES = Spansk
language-fi-FI = Finsk
language-fr-FR = Fransk
language-hr-HR = Kroatisk
language-it-IT = Italiensk
language-nl-NL = Hollandsk
language-no-NO = Norsk
language-pl-PL = Polsk
language-pt-PT = Portugisisk
language-pt-BR = Brasiliansk portugisisk
language-ru-RU = Russisk
language-sk-SK = Slovakisk
language-sv-SE = Svensk

# Connection status messages
connection-status-disconnected = Afbrudt
connection-status-connected = Forbundet
connection-status-connecting = Forbinder
connection-status-connected-since = Forbundet siden: {$since}
connection-status-mfa-pending = Afventer MFA: {$mfa_type}

# Login options
login-options-server-address = Serveradresse
login-options-server-ip = Server-IP
login-options-client-enabled = Klient aktiveret
login-options-supported-protocols = Understøttede protokoller
login-options-preferred-protocol = Foretrukken protokol
login-options-tcpt-port = TCPT-port
login-options-natt-port = NATT-port
login-options-internal-ca-fingerprint = Internt CA-fingeraftryk

# Connection profiles
profile-delete-prompt = Er du sikker på at slette den valgte profil?
profile-default-name = Standard
profile-new-title = Ny forbindelsesprofil
profile-rename-title = Omdøb forbindelsesprofil
profiles-header = Forbindelsesprofiler
