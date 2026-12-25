# Dialog and buttons
dialog-title = VPN-asetukset
button-ok = OK
button-apply = Käytä
button-cancel = Peruuta
button-close = Sulje

# Labels
label-server-address = VPN-palvelimen osoite
label-auth-method = Tunnistusmenetelmä
label-tunnel-type = Tunnelityyppi
label-cert-source = Varmenteen lähde
label-icon-theme = Kuvaketeema
label-color-theme = Väriteema
label-username = Käyttäjätunnus
label-username-required = Käyttäjätunnus vaaditaan todennukseen
label-password = Salasana
label-no-dns = Älä muuta DNS-konfiguraatiota
label-no-split-dns = Poista jaettu DNS käytöstä systemd-resolvedille
label-dns-resolver = DNS-selvitin
label-dns-servers = Lisä-DNS-palvelimet
label-ignored-dns-servers = Ohitettavat DNS-palvelimet
label-search-domains = Lisähakualueet
label-ignored-domains = Ohitettavat hakualueet
label-routing-domains = Käsittele vastaanotetut hakualueet reititysalueina
label-ca-cert = Palvelimen CA-juurivarmenne
label-no-cert-check = Poista kaikki TLS-varmennetarkistukset käytöstä
label-password-factor = Salasanatekijäindeksi, 1..N
label-keychain = Tallenna käyttäjän salasana avainketjuun
label-ike-lifetime = IPsec IKE SA -elinaika, sekuntia
label-ike-persist = Tallenna IPsec IKE -istunto
label-ike-version = IKE-protokollan versio
label-ike-cert-validation = IKE-yhdyskäytävän varmenteen tarkistus
label-no-keepalive = Poista IPsec keepalive-paketit käytöstä
label-port-knock = Ota NAT-T port knocking käyttöön
label-no-routing = Ohita kaikki vastaanotetut reitit
label-default-routing = Aseta oletusreitti tunnelin kautta
label-add-routes = Lisästaattiset reitit
label-ignored-routes = Ohitettavat reitit
label-client-cert = Asiakasvarmenne tiedosto
label-driver-file = PKCS11-ajuritiedosto
label-cert-password = PFX-salasana
label-pkcs11-pin = PKCS11-PIN
label-cert-id = PKCS11-varmennuksen heksadesimaalinen tunniste
label-cert-name = Varmenteen yleinen nimi
label-language = Kieli
label-system-default = Järjestelmän oletus
label-username-password = Käyttäjätunnus ja salasana
label-auto-connect = Yhdistä automaattisesti käynnistyksessä
label-auto-disconnect = Katkaise yhteys automaattisesti suljettaessa
label-ip-lease-time = Mukautettu IP-vuokra-aika, sekuntia
label-disable-ipv6 = Oletusreitti poistaa IPv6:n käytöstä
label-mtu = MTU
label-profile-name = Profiilin nimi
label-confirmation = Vahvista
label-mobile-access = Mobiilikäyttö
label-machine-cert-auth = Koneen varmenteen todennus
label-supported-files = Tuetut tiedostotyypit
label-all-files = Kaikki tiedostot
label-cancel = Peruuta
label-open = Avaa
label-select-file = Valitse tiedosto
label-ca-cert-files = X.509-varmenteet
label-allow-forwarding = Salli pakettien edelleenlähetys
label-tls-version-max = TLS:n enimmäisversio
label-use-internal-gateway-ip = Käytä yhdyskäytävän sisäistä IP-osoitetta
label-pin-required = HSM-laitteen todennukseen vaaditaan PIN-koodi
label-pin = PIN-koodi
label-notification-level = Ilmoitustaso
label-profile = Profiili
label-server = Palvelin
label-credentials = Tunnistetiedot
label-enter-server-address = Anna palvelimen osoite kirjautumisvaihtoehtojen hakemiseksi
label-fetching-login-options = Haetaan kirjautumisvaihtoehtoja palvelimelta…
label-fetch-login-options = Paina Enter tai napsauta päivityspainiketta hakeaksesi kirjautumisvaihtoehdot
label-refresh-login-options = Hae kirjautumisvaihtoehdot palvelimelta

# Tabs and expanders
tab-connection = Yhteys
tab-advanced = Lisäasetukset
tab-application = Sovellus
expand-dns = DNS
expand-routing = Reititys
expand-certificates = Varmenne
expand-ipsec = IPsec

# Error messages
error-no-server-name = Palvelimen osoitetta ei ole määritetty
error-no-auth = Tunnistusmenetelmää ei ole valittu
error-file-not-exist = Tiedostoa ei löydy: {$path}
error-invalid-cert-id = Varmennetunniste ei ole heksadesimaalimuodossa: {$id}
error-ca-root-not-exist = CA-juuripolkua ei löydy: {$path}
error-validation = Validoinnin virhe
error-profile-not-found = Profiilia ei löytynyt: {$profile}
error-user-input-canceled = Käyttäjän syöte peruttu
error-connection-cancelled = Yhteys peruttu
error-unknown-event = Tuntematon tapahtuma: {$event}
error-no-service-connection = Ei yhteyttä palveluun
error-empty-input = Syöte ei voi olla tyhjä
error-invalid-response = Virheellinen vastaus!
error-cannot-acquire-access-cookie = Käyttöevästeen hankkiminen epäonnistui!
error-invalid-object = Virheellinen objekti
error-no-connector = Ei tunneliyhteyttä
error-tunnel-disconnected = Tunneli katkaistu, viimeisin viesti: {$message}
error-unexpected-reply = Odottamaton vastaus
error-auth-failed = Tunnistus epäonnistui
error-no-login-type = Pakollinen parametri puuttuu: login-type
error-connection-timeout = Yhteyden aikakatkaisu
error-cannot-send-request = Pyyntöä ei voi lähettää palveluun
error-cannot-read-reply = Vastausta ei voi lukea palvelusta
error-no-ipv4 = Ei IPv4-osoitetta kohteelle {$server}
error-sysctl-not-converged = Sysctl ei konvergoitunut: {$entry}
error-not-challenge-state = Ei haasteiden tilaa
error-no-challenge = Ei haastetta tiedoissa
error-endless-challenges = Loputon silmukka käyttäjätunnushaasteita
error-no-pkcs12 = Ei PKCS12-polku ja salasana annettu
error-no-pkcs8 = Ei PKCS8 PEM-polku annettu
error-no-pkcs11 = Ei PKCS11 PIN-koodia annettu
error-untrusted-pkcs11-driver = PKCS11-ajuri {$path} ei ole luotettu: käytä kirjaston nimeä tai absoluuttista polkua, jota vain järjestelmänvalvojat voivat muokata
error-cannot-read-cert = Asiakasvarmennetta ei voi lukea: {$path}
error-cannot-read-ca-cert = CA-varmennetta ei voi lukea: {$path}
error-no-ipsec-session = Ei IPsec-istuntoa
error-request-failed-error-code = Pyyntö epäonnistui, virhekoodi: {$error_code}
error-no-root-privileges = Tämä ohjelma pitää ajaa root-käyttäjänä!
error-no-net-admin-capability = Tämä ohjelma vaatii root-oikeudet tai CAP_NET_ADMIN-kyvykkyyden!
error-missing-required-parameters = Pakolliset parametrit puuttuvat: palvelimen nimi ja/tai kirjautumistyyppi!
error-missing-server-name = Pakollinen parametri puuttuu: palvelimen nimi!
error-no-connector-for-challenge-code = Ei konektoria haastekoodin lähettämiseen!
error-probing-failed = Tarkistus epäonnistui, palvelimeen ei pääse NATT-portin kautta!
error-invalid-sexpr = Virheellinen sexpr: {$value}
error-invalid-value = Virheellinen arvo
error-udp-request-failed = Virhe UDP-pyynnön lähetyksessä
error-no-tty = Ei TTY-yhteyttä käyttäjän syötteeseen
error-invalid-auth-response = Virheellinen tunnistusvastaus
error-invalid-client-settings = Virheelliset asiakasasetukset
error-invalid-cert-response = Virheellinen varmennevastaus
error-certificate-enrollment-failed = Varmenteen rekisteröinti epäonnistui, virhekoodi: {$code}
error-missing-cert-path = PKCS12-varmenteen polku puuttuu!
error-missing-cert-password = PKCS12-salasana puuttuu!
error-missing-reg-key = Rekisteröintiavain puuttuu!
error-invalid-otp-reply = Virheellinen OTP-vastaus
error-udp-encap-failed = UDP_ENCAP-soketin asetusta ei voi asettaa, virhekoodi: {$code}
error-so-no-check-failed = SO_NO_CHECK-soketin asetusta ei voi asettaa, virhekoodi: {$code}
error-keepalive-failed = Keepalive epäonnistui
error-receive-failed = Vastaanotto epäonnistui
error-unknown-color-scheme = Tuntematon väriteeman arvo
error-cannot-determine-ip = Oletus-IP-osoitetta ei voi määrittää
error-device-not-found = Laitetta {$device} ei löydy
error-invalid-command = Virheellinen komento: {$command}
error-otp-browser-failed = OTP:ta ei voi hakea selaimesta
error-invalid-operation-mode = Virheellinen toimintatila
error-invalid-tunnel-type = Virheellinen tunnelityyppi
error-invalid-cert-type = Virheellinen varmennetyyppi
error-invalid-icon-theme = Virheellinen kuvaketeema
error-no-natt-reply = Ei NATT-vastausta
error-not-implemented = Ei toteutettu
error-unknown-packet-type = Tuntematon pakettityyppi
error-no-sender = Ei lähettäjää
error-empty-ccc-session = Tyhjä CCC-istunto
error-no-om-session = Vastauksessa ei ole istuntoa, VPN-palvelimen OM-lisenssit voivat olla lopussa
error-no-office-mode-kernel-transport = Yhdyskäytävä ei määrittänyt Office Mode -osoitetta, mikä edellyttää tcpt- tai udp-siirtoa
error-identity-timeout = Aikakatkaisu odottaessa identiteettivastausta, onko kirjautumistyyppi oikea?
error-invalid-transport-type = Virheellinen kuljetustyyppi
error-invalid-ike-version = Virheellinen IKE-versio
error-invalid-ike-cert-validation = Virheellinen IKE-varmenteen tarkistustapa
error-invalid-dns-resolver = Virheellinen DNS-selvitin
error-netns-shared-resolv-conf = systemd-resolved toimii toisessa verkkonimiavaruudessa, joka jakaa tiedoston /etc/resolv.conf tämän kanssa. Luo nimiavaruudelle /etc/netns/<name>/resolv.conf tai aseta dns-resolver-asetus.
error-invalid-tls-version-max = Virheellinen TLS-enimmäisversio
error-certificate-verify-failed = TLS-varmenteen vahvistus epäonnistui. Palvelimen varmenne on virheellinen, vanhentunut tai ei luotettu.
error-invalid-gateway-info = Virheellinen yhdyskäytävän tietovastaus
error-invalid-notification-level = Virheellinen ilmoitustaso
error-unsupported-login-type = Kirjautumistyyppiä ei tueta

# Placeholder texts
placeholder-domains = Pilkulla erotetut verkkotunnukset
placeholder-ip-addresses = Pilkulla erotetut IP-osoitteet
placeholder-routes = Pilkulla erotetut reitit muodossa x.x.x.x/x
placeholder-certs = Pilkulla erotetut PEM- tai DER-tiedostot

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (vanhentunut)

# Certificate types
cert-type-none = Ei mitään
cert-type-pfx = PFX (PKCS12) -avainvarasto
cert-type-pem = PEM-tiedosto, jossa varmenne ja yksityinen avain
cert-type-hw = HSM-laite
cert-type-system = Järjestelmän varmennevarasto

# Transport types
transport-type-autodetect = Automaattinen tunnistus
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Automaattinen tunnistus
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Ei mitään
ike-cert-validation-fingerprints = Sisäisen CA:n sormenjäljet
ike-cert-validation-trusted-issuers = Luotetut juurivarmenteet

# DNS resolvers
dns-resolver-autodetect = Automaattinen tunnistus
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Pois
notification-level-minimal = Vähäinen
notification-level-standard = Vakio
notification-level-verbose = Yksityiskohtainen

# Icon themes
theme-autodetect = Automaattinen tunnistus
theme-dark = Tumma
theme-light = Vaalea

# Connection info
info-connected-since = Yhdistetty alkaen
info-server-name = Palvelimen nimi
info-user-name = Käyttäjänimi
info-login-type = Kirjautumistyyppi
info-tunnel-type = Tunnelityyppi
info-transport-type = IPsec-kuljetustyyppi
info-ip-address = IP-osoite
info-dns-servers = DNS-palvelimet
info-search-domains = Hakualueet
info-interface = Käyttöliittymä
info-dns-configured = DNS määritetty
info-routing-configured = Reititys määritetty
info-default-route = Oletusreitti
info-connection-profile = Yhteysprofiili
info-rtt = RTT
info-bytes-received = Vastaanotetut tavut
info-bytes-sent = Lähetetyt tavut
info-rate-received = Vastaanottonopeus
info-rate-sent = Lähetysnopeus
info-packets-received = Vastaanotetut paketit
info-packets-sent = Lähetetyt paketit
info-ike-version = IKE-protokollan versio
info-ike-initiator-spi = IKE SA -aloittajan SPI
info-ike-responder-spi = IKE SA -vastaajan SPI
info-ike-lifetime = IKE SA:n elinaika
info-ike-timestamp = IKE SA:n aikaleima
info-ike-expiration = IKE SA:n vanheneminen
info-esp-spi-in = Saapuva ESP-SPI
info-esp-spi-out = Lähtevä ESP-SPI
info-esp-encryption-in = Saapuva ESP-salaus
info-esp-authentication-in = Saapuva ESP-todennus
info-esp-encryption-out = Lähtevä ESP-salaus
info-esp-authentication-out = Lähtevä ESP-todennus
info-ipsec-sa = IPsec SA

# Application
app-title = SNX-RS VPN-asiakasohjelma
app-connection-error = Yhteysvirhe
app-connection-success = Yhteys onnistui

# About dialog
about-version = Versio
about-authors = Tekijät
about-license = Lisenssi

# Authentication
auth-dialog-title = VPN-todennustekijä
auth-dialog-message = Syötä todennustekijäsi:
auth-save-credentials = Tallenna kirjautumistiedot
auth-save-plain-text-warning = Salasana tallennetaan selväkielisenä
auth-saved-password-rejected-title = Tallennettu salasana hylättiin
auth-saved-password-rejected = Yhdyskäytävä hylkäsi tallennetun salasanan - salasana on väärä, tai MFA-pyyntö ehkä hylättiin. Anna salasana uudelleen.

# Status dialog
status-dialog-title = Yhteystiedot
status-button-copy = Kopioi
status-show-stats = Näytä reaaliaikaiset tilastot
status-button-settings = Asetukset
status-button-connect = Yhdistä
status-button-disconnect = Katkaise yhteys

# Tray menu
tray-menu-connect = Yhdistä
tray-menu-disconnect = Katkaise yhteys
tray-menu-status = Yhteyden tila...
tray-menu-settings = Asetukset...
tray-menu-about = Tietoja...
tray-menu-exit = Lopeta

# CLI Messages
cli-identity-provider-auth = Tunnistautumista varten tunnistepalvelun kautta, avaa seuraava URL-selaimessasi:
cli-tunnel-connected = Tunneli yhdistetty, paina Ctrl+C lopettaaksesi.
cli-tunnel-disconnected = Tunneli katkaistu
cli-another-instance-running = Toinen snx-rs-esiintymä on jo käynnissä
cli-app-terminated = Sovellus päättyi signaalin vuoksi
cli-mobile-access-auth = Mobiilikäyttöön kirjautumista varten kirjaudu osoitteeseen { $url }, etsi sivun HTML-lähdekoodista heksamuotoinen käyttäjän salasana ja syötä se tähän.
cli-certificate-enrolled = Varmenne on rekisteröity onnistuneesti.
cli-no-ike-state = Ei IKE SA -tilaa!
cli-rekey-state-pending = IKE SA:n tila ei ole vielä muuttunut, näytetään edellinen tila

# Connection Messages
connection-connected-to = Yhdistetty palvelimeen {$server}
connection-connecting-to = Yhdistetään palvelimeen {$server}
connection-disconnected-from = Yhteys palvelimeen {$server} katkaistu
connection-disconnecting-ike-expiry = Yhteys katkaistaan pian IKE SA:n vanhenemisen vuoksi
connection-rekeyed = IPsec-tunnelin avaimet uusittiin onnistuneesti

# Languages
language-cs-CZ = Tšekki
language-da-DK = Tanska
language-de-DE = Saksa
language-en-US = Englanti
language-es-ES = Espanja
language-fi-FI = Suomi
language-fr-FR = Ranska
language-hr-HR = Kroaatti
language-it-IT = Italia
language-nl-NL = Hollanti
language-no-NO = Norja
language-pl-PL = Puola
language-pt-PT = Portugali
language-pt-BR = Brasilianportugali
language-ru-RU = Venäjä
language-sk-SK = Slovakia
language-sv-SE = Ruotsi

# Connection status messages
connection-status-disconnected = Yhteys katkaistu
connection-status-connected = Yhdistetty
connection-status-connecting = Yhdistetään
connection-status-connected-since = Yhdistetty: {$since}
connection-status-mfa-pending = Odotetaan MFA: {$mfa_type}

# Login options
login-options-server-address = Palvelimen osoite
login-options-server-ip = Palvelimen IP
login-options-client-enabled = Asiakasohjelma käytössä
login-options-supported-protocols = Tuetut protokollat
login-options-preferred-protocol = Suositeltu protokolla
login-options-tcpt-port = TCPT-portti
login-options-natt-port = NATT-portti
login-options-internal-ca-fingerprint = Sisäisen CA:n sormenjälki

# Connection profiles
profile-delete-prompt = Haluatko varmasti poistaa valitun profiilin?
profile-default-name = Oletus
profile-new-title = Uusi yhteysprofiili
profile-rename-title = Nimeä yhteysprofiili uudelleen
profiles-header = Yhteysprofiilit
