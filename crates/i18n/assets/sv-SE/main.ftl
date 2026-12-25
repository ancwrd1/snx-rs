# Dialog and buttons
dialog-title = VPN-inställningar
button-ok = OK
button-apply = Tillämpa
button-cancel = Avbryt
button-close = Stäng

# Labels
label-server-address = VPN-serveradress
label-auth-method = Autentiseringsmetod
label-tunnel-type = Tunneltyp
label-cert-source = Certifikatkälla
label-icon-theme = Ikon-tema
label-color-theme = Färgtema
label-username = Användarnamn
label-username-required = Användarnamn krävs för autentisering
label-password = Lösenord
label-no-dns = Ändra inte DNS-konfigurationen
label-no-split-dns = Inaktivera delad DNS för systemd-resolved
label-dns-resolver = DNS-resolver
label-dns-servers = Ytterligare DNS-servrar
label-ignored-dns-servers = Ignorerade DNS-servrar
label-search-domains = Ytterligare sökdomäner
label-ignored-domains = Ignorerade sökdomäner
label-routing-domains = Behandla mottagna sökdomäner som routningsdomäner
label-ca-cert = Server CA-rotcertifikat
label-no-cert-check = Inaktivera alla TLS-certifikatkontroller (OSÄKERT!)
label-password-factor = Lösenordsfaktorindex, 1..N
label-keychain = Spara användarlösenord i nyckelringen
label-ike-lifetime = IPsec IKE SA-livstid, sekunder
label-ike-persist = Spara IPsec IKE-session och återanslut automatiskt
label-ike-version = IKE-protokollversion
label-ike-cert-validation = Validering av IKE-gatewaycertifikat
label-no-keepalive = Inaktivera IPsec keepalive-paket
label-port-knock = Aktivera NAT-T port knocking
label-no-routing = Ignorera alla erhållna rutter
label-default-routing = Ange standardrutt genom tunneln
label-add-routes = Ytterligare statiska rutter
label-ignored-routes = Rutter att ignorera
label-client-cert = Klientcertifikatfil
label-driver-file = PKCS11-drivrutinsfil
label-cert-password = PFX-lösenord
label-pkcs11-pin = PKCS11-PIN
label-cert-id = PKCS11-certifikatets hexadecimella ID
label-cert-name = Certifikatets allmänna namn
label-language = Språk
label-system-default = Systemstandard
label-username-password = Användarnamn och lösenord
label-auto-connect = Anslut automatiskt vid start
label-auto-disconnect = Koppla från automatiskt vid avslut
label-ip-lease-time = Anpassad IP-leasetid, sekunder
label-disable-ipv6 = Inaktivera IPv6 när standardrutt är aktiverad
label-mtu = MTU
label-profile-name = Profilnamn
label-confirmation = Vänligen bekräfta
label-mobile-access = Mobilåtkomst
label-machine-cert-auth = Maskinscertifikatautentisering
label-supported-files = Filtyper som stöds
label-all-files = Alla filer
label-cancel = Avbryt
label-open = Öppna
label-select-file = Välj en fil
label-ca-cert-files = X.509-certifikat
label-allow-forwarding = Tillåt paketvidarebefordran för tunnelgränssnittet
label-tls-version-max = Högsta TLS-version
label-use-internal-gateway-ip = Använd gatewayens interna IP-adress
label-pin-required = PIN krävs för HSM-enhetsautentisering
label-pin = PIN
label-notification-level = Aviseringsnivå
label-profile = Profil
label-server = Server
label-credentials = Inloggningsuppgifter
label-enter-server-address = Ange serveradressen för att hämta inloggningsalternativen
label-fetching-login-options = Hämtar inloggningsalternativen från servern…
label-fetch-login-options = Tryck på Enter eller klicka på uppdateringsknappen för att hämta inloggningsalternativen
label-refresh-login-options = Hämta inloggningsalternativen från servern

# Tabs and expanders
tab-connection = Anslutning
tab-advanced = Avancerat
tab-application = Program
expand-dns = DNS
expand-routing = Routning
expand-certificates = Certifikat
expand-ipsec = IPsec

# Error messages
error-no-server-name = Ingen serveradress angiven
error-no-auth = Ingen autentiseringsmetod vald
error-file-not-exist = Filen finns inte: {$path}
error-invalid-cert-id = Certifikat-ID är inte i hexadecimalt format: {$id}
error-ca-root-not-exist = CA-rotpath finns inte: {$path}
error-validation = Valideringsfel
error-profile-not-found = Profil hittades inte: {$profile}
error-user-input-canceled = Användarinput avbruten
error-connection-cancelled = Anslutning avbruten
error-unknown-event = Okänd händelse: {$event}
error-no-service-connection = Ingen anslutning till tjänsten
error-empty-input = Input kan inte vara tom
error-invalid-object = Ogiltigt objekt
error-no-connector = Ingen tunnelanslutning
error-tunnel-disconnected = Tunnel frånkopplad, sista meddelande: {$message}
error-unexpected-reply = Oväntat svar
error-auth-failed = Autentisering misslyckades
error-no-login-type = Saknad obligatorisk parameter: login-type
error-connection-timeout = Anslutningstimeout
error-invalid-response = Ogiltigt svar!
error-cannot-acquire-access-cookie = Kan inte hämta åtkomstcookie!
error-cannot-send-request = Kan inte skicka förfrågan till tjänsten
error-cannot-read-reply = Kan inte läsa svar från tjänsten
error-no-ipv4 = Ingen IPv4-adress för {$server}
error-sysctl-not-converged = Sysctl konvergerade inte: {$entry}
error-not-challenge-state = Inte ett utmaningstillstånd
error-no-challenge = Ingen utmaning i data
error-endless-challenges = Oändlig loop av användarnamnsutmaningar
error-no-pkcs12 = Ingen PKCS12-sökväg och lösenord angivna
error-no-pkcs8 = Ingen PKCS8 PEM-sökväg angiven
error-no-pkcs11 = Ingen PKCS11 PIN angiven
error-untrusted-pkcs11-driver = PKCS11-drivrutinen {$path} är inte betrodd: använd ett biblioteksnamn eller en absolut sökväg som endast administratörer kan ändra
error-cannot-read-cert = Kan inte läsa klientcertifikatet: {$path}
error-cannot-read-ca-cert = Det går inte att läsa CA-certifikatet: {$path}
error-no-ipsec-session = Ingen IPsec-session
error-request-failed-error-code = Förfrågan misslyckades, felkod: {$error_code}
error-no-root-privileges = Detta program måste köras som root-användare!
error-no-net-admin-capability = Det här programmet kräver root-behörighet eller CAP_NET_ADMIN-förmågan!
error-missing-required-parameters = Saknade obligatoriska parametrar: servernamn och/eller åtkomsttyp!
error-missing-server-name = Saknad obligatorisk parameter: servernamn!
error-no-connector-for-challenge-code = Ingen anslutning för att skicka utmaningskod!
error-probing-failed = Sondering misslyckades, servern är inte tillgänglig via NATT-porten!
error-invalid-sexpr = Ogiltig sexpr: {$value}
error-invalid-value = Ogiltigt värde
error-udp-request-failed = Fel vid sändning av UDP-förfrågan
error-no-tty = Ingen TTY ansluten för användarinput
error-invalid-auth-response = Ogiltigt autentiseringssvar
error-invalid-client-settings = Ogiltiga klientinställningar
error-invalid-cert-response = Ogiltigt certifikatsvar
error-certificate-enrollment-failed = Certifikatregistrering misslyckades, felkod: {$code}
error-missing-cert-path = Sökväg till PKCS12-fil saknas!
error-missing-cert-password = PKCS12-lösenord saknas!
error-missing-reg-key = Registreringsnyckel saknas!
error-invalid-otp-reply = Ogiltigt OTP-svar
error-udp-encap-failed = Kan inte ställa in UDP_ENCAP socket-option, felkod: {$code}
error-so-no-check-failed = Kan inte ställa in SO_NO_CHECK socket-option, felkod: {$code}
error-keepalive-failed = Keepalive misslyckades
error-receive-failed = Mottagning misslyckades
error-unknown-color-scheme = Okänt färgschema-värde
error-cannot-determine-ip = Kan inte bestämma standard-IP
error-device-not-found = Enhet {$device} hittades inte
error-invalid-command = Ogiltigt kommando: {$command}
error-otp-browser-failed = Kan inte få OTP från webbläsaren
error-invalid-operation-mode = Ogiltigt driftläge
error-invalid-tunnel-type = Ogiltig tunneltyp
error-invalid-cert-type = Ogiltig certifikattyp
error-invalid-icon-theme = Ogiltigt ikon-tema
error-no-natt-reply = Inget NATT-svar
error-not-implemented = Inte implementerat
error-unknown-packet-type = Okänd pakettyp
error-no-sender = Ingen avsändare
error-empty-ccc-session = Tom CCC-session
error-no-om-session = Ingen session i svaret, VPN-servern kan ha slut på OM-licenser
error-no-office-mode-kernel-transport = Gatewayen tilldelade ingen Office Mode-adress, vilket kräver transporten tcpt eller udp
error-identity-timeout = Timeout vid väntan på identitetssvar, är åtkomsttypen korrekt?
error-invalid-transport-type = Ogiltig transporttyp
error-invalid-ike-version = Ogiltig IKE-version
error-invalid-ike-cert-validation = Ogiltig typ av IKE-certifikatvalidering
error-invalid-dns-resolver = Ogiltig DNS-resolver
error-netns-shared-resolv-conf = systemd-resolved körs i ett annat nätverksnamnområde som delar /etc/resolv.conf med detta. Skapa /etc/netns/<name>/resolv.conf för namnområdet eller ange alternativet dns-resolver.
error-invalid-tls-version-max = Ogiltig maximal TLS-version
error-certificate-verify-failed = TLS-certifikatvalidering misslyckades. Serverns certifikat är ogiltigt, utgånget eller inte betrott.
error-invalid-gateway-info = Ogiltigt gateway-informationssvar
error-invalid-notification-level = Ogiltig aviseringsnivå
error-unsupported-login-type = Inloggningstypen stöds inte

# Placeholder texts
placeholder-domains = Domäner separerade med kommatecken
placeholder-ip-addresses = IP-adresser separerade med kommatecken
placeholder-routes = Rutter separerade med kommatecken i formatet x.x.x.x/x
placeholder-certs = PEM- eller DER-filer separerade med kommatecken

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (föråldrat)

# Certificate types
cert-type-none = Ingen
cert-type-pfx = PFX (PKCS12)-nyckelarkiv
cert-type-pem = PEM-fil med certifikat och privat nyckel
cert-type-hw = HSM-enhet
cert-type-system = Systemets certifikatarkiv

# Transport types
transport-type-autodetect = Automatisk identifiering
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Automatisk identifiering
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Ingen
ike-cert-validation-fingerprints = Fingeravtryck för intern CA
ike-cert-validation-trusted-issuers = Betrodda rotcertifikat

# DNS resolvers
dns-resolver-autodetect = Automatisk identifiering
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Av
notification-level-minimal = Minimal
notification-level-standard = Standard
notification-level-verbose = Utförlig

# Icon themes
theme-autodetect = Automatisk identifiering
theme-dark = Mörkt
theme-light = Ljust

# Connection info
info-connected-since = Ansluten sedan
info-server-name = Servernamn
info-user-name = Användarnamn
info-login-type = Inloggningstyp
info-tunnel-type = Tunneltyp
info-transport-type = IPsec-transporttyp
info-ip-address = IP-adress
info-dns-servers = DNS-servrar
info-search-domains = Sökdomäner
info-interface = Gränssnitt
info-dns-configured = DNS konfigurerad
info-routing-configured = Routning konfigurerad
info-default-route = Standardrutt
info-connection-profile = Anslutningsprofil
info-rtt = RTT
info-bytes-received = Mottagna byte
info-bytes-sent = Skickade byte
info-rate-received = Mottagningshastighet
info-rate-sent = Sändningshastighet
info-packets-received = Mottagna paket
info-packets-sent = Skickade paket
info-ike-version = IKE-protokollversion
info-ike-initiator-spi = IKE SA-initierar-SPI
info-ike-responder-spi = IKE SA-svarar-SPI
info-ike-lifetime = IKE SA-livslängd
info-ike-timestamp = IKE SA-tidsstämpel
info-ike-expiration = IKE SA-utgång
info-esp-spi-in = Inkommande ESP-SPI
info-esp-spi-out = Utgående ESP-SPI
info-esp-encryption-in = Inkommande ESP-kryptering
info-esp-authentication-in = Inkommande ESP-autentisering
info-esp-encryption-out = Utgående ESP-kryptering
info-esp-authentication-out = Utgående ESP-autentisering
info-ipsec-sa = IPsec SA

# Application
app-title = SNX-RS VPN-klient
app-connection-error = Anslutningsfel
app-connection-success = Anslutning lyckades

# About dialog
about-version = Version
about-authors = Författare
about-license = Licens

# Authentication
auth-dialog-title = VPN-autentiseringsfaktor
auth-dialog-message = Ange din autentiseringsfaktor:
auth-save-credentials = Spara inloggningsuppgifter
auth-save-plain-text-warning = Lösenordet sparas i klartext
auth-saved-password-rejected-title = Sparat lösenord avvisades
auth-saved-password-rejected = Gatewayen avvisade det sparade lösenordet - lösenordet är fel, eller så nekades kanske MFA-begäran. Ange lösenordet igen.

# Status dialog
status-dialog-title = Anslutningsinformation
status-button-copy = Kopiera
status-show-stats = Visa livestatistik
status-button-settings = Inställningar
status-button-connect = Anslut
status-button-disconnect = Koppla från

# Tray menu
tray-menu-connect = Anslut
tray-menu-disconnect = Koppla från
tray-menu-status = Anslutningsstatus...
tray-menu-settings = Inställningar...
tray-menu-about = Om...
tray-menu-exit = Avsluta

# CLI Messages
cli-identity-provider-auth = För autentisering via identitetsleverantören, öppna följande URL i din webbläsare:
cli-tunnel-connected = Tunnel ansluten, tryck Ctrl+C för att avsluta.
cli-tunnel-disconnected = Tunnel frånkopplad
cli-another-instance-running = En annan instans av snx-rs körs redan
cli-app-terminated = Applikation avslutad av signal
cli-mobile-access-auth = För autentisering av mobil åtkomst, logga in på { $url }, leta sedan upp ett användarlösenord i hex-format i sidans HTML-källkod och skriv in det här.
cli-certificate-enrolled = Certifikatet har registrerats.
cli-no-ike-state = Ingen IKE SA-status!
cli-rekey-state-pending = IKE SA-statusen har inte ändrats ännu, visar föregående status

# Connection Messages
connection-connected-to = Ansluten till {$server}
connection-connecting-to = Ansluter till {$server}
connection-disconnected-from = Frånkopplad från {$server}
connection-disconnecting-ike-expiry = Kopplas snart från eftersom IKE SA går ut
connection-rekeyed = IPsec-tunnelns nycklar har förnyats

# Languages
language-cs-CZ = Tjeckiska
language-da-DK = Danska
language-de-DE = Tyska
language-en-US = Engelska
language-es-ES = Spanska
language-fi-FI = Finska
language-fr-FR = Franska
language-hr-HR = Kroatiska
language-it-IT = Italienska
language-nl-NL = Nederländska
language-no-NO = Norska
language-pl-PL = Polska
language-pt-PT = Portugisiska
language-pt-BR = Brasiliansk Portugisiska
language-ru-RU = Ryska
language-sk-SK = Slovakiska
language-sv-SE = Svenska

# Connection status messages
connection-status-disconnected = Frånkopplad
connection-status-connected = Ansluten
connection-status-connecting = Ansluter
connection-status-connected-since = Ansluten sedan: {$since}
connection-status-mfa-pending = Väntar på MFA: {$mfa_type}

# Login options
login-options-server-address = Serveradress
login-options-server-ip = Server-IP
login-options-client-enabled = Klient aktiverad
login-options-supported-protocols = Protokoll som stöds
login-options-preferred-protocol = Föredragen protokoll
login-options-tcpt-port = TCPT-port
login-options-natt-port = NATT-port
login-options-internal-ca-fingerprint = Internt CA-fingeravtryck

# Connection profiles
profile-delete-prompt = Är du säker på att du vill ta bort den valda profilen?
profile-default-name = Standard
profile-new-title = Ny anslutningsprofil
profile-rename-title = Byt namn på anslutningsprofil
profiles-header = Anslutningsprofiler
