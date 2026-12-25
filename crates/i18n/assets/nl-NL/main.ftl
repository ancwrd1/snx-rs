# Dialog and buttons
dialog-title = VPN-instellingen
button-ok = OK
button-apply = Toepassen
button-cancel = Annuleren
button-close = Sluiten

# Labels
label-server-address = VPN-serveradres
label-auth-method = Authenticatiemethode
label-tunnel-type = Tunneltype
label-cert-source = Certificaatbron
label-icon-theme = Pictogramthema
label-color-theme = Kleurthema
label-username = Gebruikersnaam
label-username-required = Gebruikersnaam is vereist voor authenticatie
label-password = Wachtwoord
label-no-dns = DNS-resolverconfiguratie niet wijzigen
label-no-split-dns = Schakel split-DNS uit voor systemd-resolved
label-dns-resolver = DNS-resolver
label-dns-servers = Extra DNS-servers
label-ignored-dns-servers = Genegeerde DNS-servers
label-search-domains = Extra zoekdomeinen
label-ignored-domains = Genegeerde zoekdomeinen
label-routing-domains = Ontvangen zoekdomeinen als routeringsdomeinen behandelen
label-ca-cert = Server CA-basiscertificaten
label-no-cert-check = Alle TLS-certificaatcontroles uitschakelen
label-password-factor = Index van wachtwoordfactor, 1..N
label-keychain = Gebruikerswachtwoord opslaan in de sleutelhanger
label-ike-lifetime = IPsec IKE SA-levensduur, seconden
label-ike-persist = IPsec IKE-sessie opslaan
label-ike-version = IKE-protocolversie
label-ike-cert-validation = Validatie van het IKE-gatewaycertificaat
label-no-keepalive = IPsec keepalive-pakketten uitschakelen
label-port-knock = NAT-T port knocking inschakelen
label-no-routing = Alle verkregen routes negeren
label-default-routing = Standaardroute via tunnel instellen
label-add-routes = Extra statische routes
label-ignored-routes = Te negeren routes
label-client-cert = Clientcertificaatbestand
label-driver-file = PKCS11-stuurprogrammabestand
label-cert-password = PFX-wachtwoord
label-pkcs11-pin = PKCS11-pin
label-cert-id = Hexadecimale ID van PKCS11-certificaat
label-cert-name = Algemene naam van certificaat
label-language = Taal
label-system-default = Systeemstandaard
label-username-password = Gebruikersnaam en wachtwoord
label-auto-connect = Automatisch verbinden bij opstarten
label-auto-disconnect = Automatisch verbinding verbreken bij afsluiten
label-ip-lease-time = Aangepaste IP-leasetijd, seconden
label-disable-ipv6 = Standaardroute schakelt IPv6 uit
label-mtu = MTU
label-profile-name = Profielnaam
label-confirmation = Bevestig alstublieft
label-mobile-access = Mobiele toegang
label-machine-cert-auth = Computercertificaat-authenticatie
label-supported-files = Ondersteunde bestandstypen
label-all-files = Alle bestanden
label-cancel = Annuleren
label-open = Openen
label-select-file = Selecteer een bestand
label-ca-cert-files = X.509-certificaten
label-allow-forwarding = Pakketdoorsturen toestaan
label-tls-version-max = Maximale TLS-versie
label-use-internal-gateway-ip = Intern IP-adres van de gateway gebruiken
label-pin-required = PIN is vereist voor HSM-apparaatverificatie
label-pin = PIN
label-notification-level = Meldingsniveau
label-profile = Profiel
label-server = Server
label-credentials = Inloggegevens
label-enter-server-address = Voer het serveradres in om de aanmeldopties op te halen
label-fetching-login-options = Aanmeldopties worden opgehaald van de server…
label-fetch-login-options = Druk op Enter of klik op de vernieuwknop om de aanmeldopties op te halen
label-refresh-login-options = Aanmeldopties ophalen van de server

# Tabs and expanders
tab-connection = Verbinding
tab-advanced = Geavanceerd
tab-application = Applicatie
expand-dns = DNS
expand-routing = Routering
expand-certificates = Certificaten
expand-ipsec = IPsec

# Error messages
error-no-server-name = Geen serveradres opgegeven
error-no-auth = Geen authenticatiemethode geselecteerd
error-file-not-exist = Bestand bestaat niet: {$path}
error-invalid-cert-id = Certificaat-ID niet in hexadecimaal formaat: {$id}
error-ca-root-not-exist = CA-rootpad bestaat niet: {$path}
error-validation = Validatiefout
error-profile-not-found = Profiel niet gevonden: {$profile}
error-user-input-canceled = Gebruikersinvoer geannuleerd
error-connection-cancelled = Verbinding geannuleerd
error-unknown-event = Onbekende gebeurtenis: {$event}
error-no-service-connection = Geen verbinding met de service
error-empty-input = Invoer mag niet leeg zijn
error-invalid-object = Ongeldig object
error-no-connector = Geen tunnelconnector
error-tunnel-disconnected = Tunnel verbroken, laatste bericht: {$message}
error-unexpected-reply = Onverwachte reactie
error-auth-failed = Authenticatie mislukt
error-no-login-type = Verplichte parameter ontbreekt: login-type
error-connection-timeout = Verbindingstimeout
error-invalid-response = Ongeldige reactie!
error-cannot-acquire-access-cookie = Toegangscookie kan niet worden verkregen!
error-request-failed-error-code = Verzoek mislukt, foutcode: {$error_code}
error-no-root-privileges = Dit programma moet als root-gebruiker worden uitgevoerd!
error-no-net-admin-capability = Dit programma vereist rootrechten of de CAP_NET_ADMIN-capability!
error-missing-required-parameters = Verplichte parameters ontbreken: servernaam en/of toegangstype!
error-missing-server-name = Verplichte parameter ontbreekt: servernaam!
error-no-connector-for-challenge-code = Geen connector voor het verzenden van de uitdagingscode!
error-probing-failed = Sondering mislukt, de server is niet bereikbaar via de NATT-poort!
error-invalid-sexpr = Ongeldige sexpr: {$value}
error-invalid-value = Ongeldige waarde
error-udp-request-failed = Fout bij het verzenden van UDP-verzoek
error-no-tty = Geen TTY aangesloten voor gebruikersinvoer
error-invalid-auth-response = Ongeldige authenticatierespons
error-invalid-client-settings = Ongeldige clientinstellingen
error-invalid-cert-response = Ongeldige certificaatreactie
error-certificate-enrollment-failed = Certificaatregistratie mislukt, foutcode: {$code}
error-missing-cert-path = Pad naar PKCS12-bestand ontbreekt!
error-missing-cert-password = PKCS12-wachtwoord ontbreekt!
error-missing-reg-key = Registratiesleutel ontbreekt!
error-invalid-otp-reply = Ongeldige OTP-reactie
error-udp-encap-failed = Kan UDP_ENCAP socketoptie niet instellen, foutcode: {$code}
error-so-no-check-failed = Kan SO_NO_CHECK socketoptie niet instellen, foutcode: {$code}
error-keepalive-failed = Keepalive mislukt
error-receive-failed = Ontvangst mislukt
error-unknown-color-scheme = Onbekende kleurenschema-waarde
error-cannot-determine-ip = Kan standaard-IP niet bepalen
error-device-not-found = Apparaat {$device} niet gevonden
error-invalid-command = Ongeldig commando: {$command}
error-otp-browser-failed = Kan OTP niet van browser krijgen
error-invalid-operation-mode = Ongeldige bedrijfsmodus
error-invalid-tunnel-type = Ongeldig tunneltype
error-invalid-cert-type = Ongeldig certificaattype
error-invalid-icon-theme = Ongeldig pictogramthema
error-no-natt-reply = Geen NATT-reactie
error-not-implemented = Niet geïmplementeerd
error-unknown-packet-type = Onbekend pakkettype
error-no-sender = Geen afzender
error-empty-ccc-session = Lege CCC-sessie
error-no-om-session = Geen sessie in het antwoord, de VPN-server heeft mogelijk geen OM-licenties meer
error-no-office-mode-kernel-transport = De gateway heeft geen Office Mode-adres toegewezen, daarvoor is het transport tcpt of udp vereist
error-identity-timeout = Timeout tijdens wachten op identiteitsreactie, is het toegangstype correct?
error-cannot-send-request = Kan verzoek niet naar service sturen
error-cannot-read-reply = Kan antwoord van service niet lezen
error-no-ipv4 = Geen IPv4-adres voor {$server}
error-sysctl-not-converged = Sysctl is niet geconvergeerd: {$entry}
error-not-challenge-state = Geen uitdagingsstatus
error-no-challenge = Geen uitdaging in gegevens
error-endless-challenges = Oneindige lus van gebruikersnaamuitdagingen
error-no-pkcs12 = Geen PKCS12-pad en wachtwoord opgegeven
error-no-pkcs8 = Geen PKCS8 PEM-pad opgegeven
error-no-pkcs11 = Geen PKCS11 PIN opgegeven
error-untrusted-pkcs11-driver = Het PKCS11-stuurprogramma {$path} wordt niet vertrouwd: gebruik een bibliotheeknaam of een absoluut pad dat alleen beheerders kunnen wijzigen
error-cannot-read-cert = Kan het clientcertificaat niet lezen: {$path}
error-cannot-read-ca-cert = Kan het CA-certificaat niet lezen: {$path}
error-no-ipsec-session = Geen IPsec-sessie
error-invalid-transport-type = Ongeldig transporttype
error-invalid-ike-version = Ongeldige IKE-versie
error-invalid-ike-cert-validation = Ongeldig type IKE-certificaatvalidatie
error-invalid-dns-resolver = Ongeldige DNS-resolver
error-netns-shared-resolv-conf = systemd-resolved draait in een andere netwerknaamruimte die /etc/resolv.conf met deze deelt. Maak /etc/netns/<name>/resolv.conf aan voor de naamruimte of stel de optie dns-resolver in.
error-invalid-tls-version-max = Ongeldige maximale TLS-versie
error-certificate-verify-failed = TLS-certificaatvalidatie mislukt. Het certificaat van de server is ongeldig, verlopen of niet vertrouwd.
error-invalid-gateway-info = Ongeldig gateway-informatieantwoord
error-invalid-notification-level = Ongeldig meldingsniveau
error-unsupported-login-type = Niet-ondersteund inlogtype

# Placeholder texts
placeholder-domains = Door komma's gescheiden domeinen
placeholder-ip-addresses = Door komma's gescheiden IP-adressen
placeholder-routes = Door komma's gescheiden x.x.x.x/x
placeholder-certs = Door komma's gescheiden PEM- of DER-bestanden

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (verouderd)

# Certificate types
cert-type-none = Geen
cert-type-pfx = PFX (PKCS12)-sleutelarchief
cert-type-pem = PEM-bestand met certificaat en privésleutel
cert-type-hw = HSM-apparaat
cert-type-system = Systeemcertificaatarchief

# Transport types
transport-type-autodetect = Automatisch detecteren
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Automatisch detecteren
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Geen
ike-cert-validation-fingerprints = Vingerafdrukken van interne CA
ike-cert-validation-trusted-issuers = Vertrouwde basiscertificaten

# DNS resolvers
dns-resolver-autodetect = Automatisch detecteren
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Uit
notification-level-minimal = Minimaal
notification-level-standard = Standaard
notification-level-verbose = Uitgebreid

# Icon themes
theme-autodetect = Automatisch detecteren
theme-dark = Donker
theme-light = Licht

# Connection info
info-connected-since = Verbonden sinds
info-server-name = Servernaam
info-user-name = Gebruikersnaam
info-login-type = Inlogtype
info-tunnel-type = Tunneltype
info-transport-type = IPsec-transporttype
info-ip-address = IP-adres
info-dns-servers = DNS-servers
info-search-domains = Zoekdomeinen
info-interface = Interface
info-dns-configured = DNS geconfigureerd
info-routing-configured = Routering geconfigureerd
info-default-route = Standaardroute
info-connection-profile = Verbindingsprofiel
info-rtt = RTT
info-bytes-received = Ontvangen bytes
info-bytes-sent = Verzonden bytes
info-rate-received = Ontvangstsnelheid
info-rate-sent = Verzendsnelheid
info-packets-received = Ontvangen pakketten
info-packets-sent = Verzonden pakketten
info-ike-version = IKE-protocolversie
info-ike-initiator-spi = SPI van IKE SA-initiator
info-ike-responder-spi = SPI van IKE SA-responder
info-ike-lifetime = Levensduur van IKE SA
info-ike-timestamp = Tijdstempel van IKE SA
info-ike-expiration = Verloop van IKE SA
info-esp-spi-in = Inkomende ESP-SPI
info-esp-spi-out = Uitgaande ESP-SPI
info-esp-encryption-in = Inkomende ESP-versleuteling
info-esp-authentication-in = Inkomende ESP-authenticatie
info-esp-encryption-out = Uitgaande ESP-versleuteling
info-esp-authentication-out = Uitgaande ESP-authenticatie
info-ipsec-sa = IPsec SA

# Application
app-title = SNX-RS VPN-client
app-connection-error = Verbindingsfout
app-connection-success = Verbinding geslaagd

# About dialog
about-version = Versie
about-authors = Auteurs
about-license = Licentie

# Authentication
auth-dialog-title = VPN-authenticatiefactor
auth-dialog-message = Voer uw authenticatiefactor in:
auth-save-credentials = Inloggegevens opslaan
auth-save-plain-text-warning = Het wachtwoord wordt als platte tekst opgeslagen
auth-saved-password-rejected-title = Opgeslagen wachtwoord geweigerd
auth-saved-password-rejected = De gateway heeft het opgeslagen wachtwoord geweigerd - het wachtwoord is onjuist, of het MFA-verzoek is mogelijk geweigerd. Voer het wachtwoord opnieuw in.

# Status dialog
status-dialog-title = Verbindingsinformatie
status-button-copy = Kopiëren
status-show-stats = Live statistieken tonen
status-button-settings = Instellingen
status-button-connect = Verbinden
status-button-disconnect = Verbreken

# Tray menu
tray-menu-connect = Verbinden
tray-menu-disconnect = Verbreken
tray-menu-status = Verbindingsstatus...
tray-menu-settings = Instellingen...
tray-menu-about = Over...
tray-menu-exit = Afsluiten

# CLI Messages
cli-identity-provider-auth = Voor authenticatie via de identiteitsprovider, open de volgende URL in uw browser:
cli-tunnel-connected = Tunnel verbonden, druk op Ctrl+C om af te sluiten.
cli-tunnel-disconnected = Tunnel verbroken
cli-another-instance-running = Er draait al een andere instantie van snx-rs
cli-app-terminated = Applicatie beëindigd door signaal
cli-mobile-access-auth = Voor mobiele toegangsauthenticatie: log in op { $url }, zoek vervolgens een gebruikerswachtwoord in hexvorm in de HTML-broncode van de pagina en voer het hier in.
cli-certificate-enrolled = Certificaat is succesvol geregistreerd.
cli-no-ike-state = Geen IKE SA-status!
cli-rekey-state-pending = De IKE SA-status is nog niet gewijzigd, de vorige status wordt weergegeven

# Connection Messages
connection-connected-to = Verbonden met {$server}
connection-connecting-to = Verbinden met {$server}
connection-disconnected-from = Verbinding met {$server} verbroken
connection-disconnecting-ike-expiry = Verbinding wordt binnenkort verbroken wegens verlopen van IKE SA
connection-rekeyed = Sleutels van de IPsec-tunnel zijn vernieuwd

# Languages
language-cs-CZ = Tsjechisch
language-da-DK = Deens
language-de-DE = Duits
language-en-US = Engels
language-es-ES = Spaans
language-fi-FI = Fins
language-fr-FR = Frans
language-hr-HR = Kroatisch
language-it-IT = Italiaans
language-nl-NL = Nederlands
language-no-NO = Noors
language-pl-PL = Pools
language-pt-PT = Portugees
language-pt-BR = Braziliaans-Portugees
language-ru-RU = Russisch
language-sk-SK = Slowaaks
language-sv-SE = Zweeds

# Connection status messages
connection-status-disconnected = Verbinding verbroken
connection-status-connected = Verbonden
connection-status-connecting = Verbinding maken
connection-status-connected-since = Verbonden sinds: {$since}
connection-status-mfa-pending = Wachten op MFA: {$mfa_type}

# Login options
login-options-server-address = Serveradres
login-options-server-ip = Server-IP
login-options-client-enabled = Client ingeschakeld
login-options-supported-protocols = Ondersteunde protocollen
login-options-preferred-protocol = Voorkeursprotocol
login-options-tcpt-port = TCPT-poort
login-options-natt-port = NATT-poort
login-options-internal-ca-fingerprint = Interne CA-vingerafdruk

# Connection profiles
profile-delete-prompt = Weet u zeker dat u het geselecteerde profiel wilt verwijderen?
profile-default-name = Standaard
profile-new-title = Nieuw verbindingsprofiel
profile-rename-title = Verbindingsprofiel hernoemen
profiles-header = Verbindingsprofielen
