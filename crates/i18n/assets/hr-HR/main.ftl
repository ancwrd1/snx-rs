# Dialog and buttons
dialog-title = VPN postavke
button-ok = U redu
button-apply = Primijeni
button-cancel = Odustani
button-close = Zatvori

# Labels
label-server-address = Adresa VPN poslužitelja
label-auth-method = Metoda autentifikacije
label-tunnel-type = Vrsta tunela
label-cert-source = Izvor certifikata
label-icon-theme = Tema ikona
label-color-theme = Tema boja
label-username = Korisničko ime
label-username-required = Korisničko ime je potrebno za autentifikaciju
label-password = Lozinka
label-no-dns = Ne mijenjaj konfiguraciju DNS razrješitelja
label-no-split-dns = Onemogući podijeljeni DNS za systemd-resolved
label-dns-resolver = DNS razrješivač
label-dns-servers = Dodatni DNS poslužitelji
label-ignored-dns-servers = Zanemareni DNS poslužitelji
label-search-domains = Dodatne domene za pretraživanje
label-ignored-domains = Zanemarene domene za pretraživanje
label-routing-domains = Tretiraj primljene domene za pretraživanje kao domene za usmjeravanje
label-ca-cert = Korijenski CA certifikati poslužitelja
label-no-cert-check = Onemogući sve provjere TLS certifikata
label-password-factor = Indeks faktora lozinke, 1..N
label-keychain = Spremi korisničku lozinku u privjesak za ključeve
label-ike-lifetime = Životni vijek IPsec IKE SA, sekunde
label-ike-persist = Spremi IPsec IKE sesiju
label-ike-version = Verzija IKE protokola
label-ike-cert-validation = Provjera certifikata IKE pristupnika
label-no-keepalive = Onemogući IPsec keepalive pakete
label-port-knock = Omogući NAT-T port knocking
label-no-routing = Zanemari sve dobivene rute
label-default-routing = Postavi zadanu rutu kroz tunel
label-add-routes = Dodatne statičke rute
label-ignored-routes = Rute za zanemariti
label-client-cert = Datoteka klijentskog certifikata
label-driver-file = Datoteka PKCS11 upravljačkog programa
label-cert-password = PFX lozinka
label-pkcs11-pin = PKCS11 pin
label-cert-id = Hex ID PKCS11 certifikata
label-cert-name = Uobičajeno ime certifikata
label-language = Jezik
label-system-default = Zadano sustava
label-username-password = Korisničko ime i lozinka
label-auto-connect = Automatski se poveži pri pokretanju
label-auto-disconnect = Automatski prekini vezu pri izlasku
label-ip-lease-time = Prilagođeno vrijeme zakupa IP adrese, sekunde
label-disable-ipv6 = Zadana ruta onemogućuje IPv6
label-mtu = MTU
label-profile-name = Naziv profila
label-confirmation = Molimo potvrdite
label-mobile-access = Mobilni pristup
label-machine-cert-auth = Provjera autentičnosti strojnim certifikatom
label-supported-files = Podržane vrste datoteka
label-all-files = Sve datoteke
label-cancel = Odustani
label-open = Otvori
label-select-file = Odaberi datoteku
label-ca-cert-files = X.509 certifikati
label-allow-forwarding = Dopusti prosljeđivanje paketa
label-tls-version-max = Najveća verzija TLS-a
label-use-internal-gateway-ip = Koristi internu IP adresu pristupnika
label-pin-required = PIN je potreban za autentifikaciju HSM uređaja
label-pin = PIN
label-notification-level = Razina obavijesti
label-profile = Profil
label-server = Poslužitelj
label-credentials = Vjerodajnice
label-enter-server-address = Unesite adresu poslužitelja za dohvaćanje mogućnosti prijave
label-fetching-login-options = Dohvaćanje mogućnosti prijave s poslužitelja…
label-fetch-login-options = Pritisnite Enter ili kliknite gumb za osvježavanje za dohvaćanje mogućnosti prijave
label-refresh-login-options = Dohvati mogućnosti prijave s poslužitelja

# Tabs and expanders
tab-connection = Veza
tab-advanced = Napredno
tab-application = Aplikacija
expand-dns = DNS
expand-routing = Usmjeravanje
expand-certificates = Certifikati
expand-ipsec = IPsec

# Error messages
error-no-server-name = Nije navedena adresa poslužitelja
error-no-auth = Nije odabrana metoda autentifikacije
error-file-not-exist = Datoteka ne postoji: {$path}
error-invalid-cert-id = ID certifikata nije u hex formatu: {$id}
error-ca-root-not-exist = CA korijenski put ne postoji: {$path}
error-validation = Greška validacije
error-profile-not-found = Profil nije pronađen: {$profile}
error-user-input-canceled = Korisnički unos otkazan
error-connection-cancelled = Veza otkazana
error-unknown-event = Nepoznat događaj: {$event}
error-no-service-connection = Nema veze s uslugom
error-empty-input = Unos ne može biti prazan
error-invalid-response = Nevažeći odgovor!
error-cannot-acquire-access-cookie = Nije moguće dobiti pristupni kolačić!
error-invalid-object = Nevažeći objekt
error-no-connector = Nema konektora tunela
error-tunnel-disconnected = Tunel prekinut, zadnja poruka: {$message}
error-unexpected-reply = Neočekivani odgovor
error-auth-failed = Autentifikacija nije uspjela
error-no-login-type = Nedostaje obavezni parametar: login-type
error-connection-timeout = Istek vremena veze
error-cannot-send-request = Nije moguće poslati zahtjev usluzi
error-cannot-read-reply = Nije moguće pročitati odgovor od usluge
error-no-ipv4 = Nema IPv4 adrese za {$server}
error-sysctl-not-converged = Sysctl nije konvergirao: {$entry}
error-not-challenge-state = Nije stanje izazova
error-no-challenge = Nema izazova u sadržaju
error-endless-challenges = Beskonačna petlja izazova korisničkog imena
error-no-pkcs12 = Nije navedena PKCS12 putanja i lozinka
error-no-pkcs8 = Nije navedena PKCS8 PEM putanja
error-no-pkcs11 = Nije naveden PKCS11 pin
error-untrusted-pkcs11-driver = Upravljački program PKCS11 {$path} nije pouzdan: koristite naziv biblioteke ili apsolutnu putanju koju mogu mijenjati samo administratori
error-cannot-read-cert = Nije moguće pročitati klijentski certifikat: {$path}
error-cannot-read-ca-cert = Nije moguće pročitati CA certifikat: {$path}
error-no-ipsec-session = Nema IPsec sesije
error-request-failed-error-code = Zahtjev nije uspio, kod greške: {$error_code}
error-no-root-privileges = Ovaj program treba pokrenuti kao root korisnik!
error-no-net-admin-capability = Ovaj program zahtijeva root ovlasti ili sposobnost CAP_NET_ADMIN!
error-missing-required-parameters = Nedostaju obavezni parametri: naziv poslužitelja i/ili tip prijave!
error-missing-server-name = Nedostaje obavezni parametar: naziv poslužitelja!
error-no-connector-for-challenge-code = Nema konektora za slanje koda izazova!
error-probing-failed = Ispitivanje nije uspjelo, poslužitelj nije dostupan putem NATT porta!
error-invalid-sexpr = Nevažeći sexpr: {$value}
error-invalid-value = Nevažeća vrijednost
error-udp-request-failed = Greška pri slanju UDP zahtjeva
error-no-tty = Nema priključenog TTY-a za korisnički unos
error-invalid-auth-response = Nevažeći odgovor autentifikacije
error-invalid-client-settings = Nevažeći odgovor postavki klijenta
error-invalid-cert-response = Nevažeći odgovor certifikata
error-certificate-enrollment-failed = Registracija certifikata nije uspjela, kod greške: {$code}
error-missing-cert-path = Nedostaje putanja certifikata do PKCS12 datoteke!
error-missing-cert-password = Nedostaje PKCS12 lozinka!
error-missing-reg-key = Nedostaje ključ za registraciju!
error-invalid-otp-reply = Nevažeći OTP odgovor
error-udp-encap-failed = Nije moguće postaviti UDP_ENCAP opciju socketa, kod greške: {$code}
error-so-no-check-failed = Nije moguće postaviti SO_NO_CHECK opciju socketa, kod greške: {$code}
error-keepalive-failed = Keepalive nije uspio
error-receive-failed = Primanje nije uspjelo
error-unknown-color-scheme = Nepoznata vrijednost color-scheme
error-cannot-determine-ip = Nije moguće odrediti zadanu IP adresu
error-device-not-found = Uređaj {$device} nije pronađen
error-invalid-command = Nevažeća naredba: {$command}
error-otp-browser-failed = Nije moguće dobiti OTP iz preglednika
error-invalid-operation-mode = Nevažeći način rada
error-invalid-tunnel-type = Nevažeća vrsta tunela
error-invalid-cert-type = Nevažeća vrsta certifikata
error-invalid-icon-theme = Nevažeća tema ikona
error-no-natt-reply = Nema NAT-T odgovora
error-not-implemented = Nije implementirano
error-unknown-packet-type = Nepoznata vrsta paketa
error-no-sender = Nema pošiljatelja
error-empty-ccc-session = Prazna CCC sesija
error-no-om-session = Nema sesije u odgovoru, VPN poslužitelju možda ponestaje OM licenci
error-no-office-mode-kernel-transport = Pristupnik nije dodijelio Office Mode adresu, što zahtijeva prijenos tcpt ili udp
error-identity-timeout = Istek vremena čekanja na odgovor identiteta, je li tip prijave ispravan?
error-invalid-transport-type = Nevažeća vrsta prijenosa
error-invalid-ike-version = Nevažeća verzija IKE-a
error-invalid-ike-cert-validation = Nevažeća vrsta provjere IKE certifikata
error-invalid-dns-resolver = Nevažeći DNS razrješivač
error-netns-shared-resolv-conf = systemd-resolved radi u drugom mrežnom imenskom prostoru koji s ovim dijeli /etc/resolv.conf. Stvorite /etc/netns/<name>/resolv.conf za imenski prostor ili postavite opciju dns-resolver.
error-invalid-tls-version-max = Nevažeća maksimalna TLS verzija
error-certificate-verify-failed = TLS validacija certifikata nije uspjela. Certifikat poslužitelja je nevažeći, istekao ili nije pouzdan.
error-invalid-gateway-info = Nevažeći odgovor s informacijama pristupnika
error-invalid-notification-level = Nevažeća razina obavijesti
error-unsupported-login-type = Nepodržani tip prijave

# Placeholder texts
placeholder-domains = Domene odvojene zarezom
placeholder-ip-addresses = IP adrese odvojene zarezom
placeholder-routes = Odvojeno zarezom x.x.x.x/x
placeholder-certs = PEM ili DER datoteke odvojene zarezom

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL

# Certificate types
cert-type-none = Ništa
cert-type-pfx = PFX (PKCS12) spremište ključeva
cert-type-pem = PEM datoteka s certifikatom i privatnim ključem
cert-type-hw = HSM uređaj
cert-type-system = Sistemska pohrana certifikata

# Transport types
transport-type-autodetect = Automatsko otkrivanje
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Automatsko otkrivanje
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Nema
ike-cert-validation-fingerprints = Otisci interne CA
ike-cert-validation-trusted-issuers = Pouzdani korijenski certifikati

# DNS resolvers
dns-resolver-autodetect = Automatsko otkrivanje
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Isključeno
notification-level-minimal = Minimalno
notification-level-standard = Standardno
notification-level-verbose = Opširno

# Icon themes
theme-autodetect = Automatsko otkrivanje
theme-dark = Tamna
theme-light = Svijetla

# Application
app-title = SNX-RS VPN klijent
app-connection-error = Greška veze
app-connection-success = Veza uspješna

# About dialog
about-version = Verzija
about-authors = Autori
about-license = Licenca

# Authentication
auth-dialog-title = VPN faktor autentifikacije
auth-dialog-message = Molimo unesite vaš faktor autentifikacije:
auth-save-credentials = Spremi vjerodajnice
auth-save-plain-text-warning = Lozinka će biti spremljena kao običan tekst
auth-saved-password-rejected-title = Spremljena lozinka odbijena
auth-saved-password-rejected = Pristupnik je odbio spremljenu lozinku - lozinka je pogrešna ili je MFA zahtjev možda odbijen. Ponovno unesite lozinku.

# Status dialog
status-dialog-title = Informacije o vezi
status-button-copy = Kopiraj
status-show-stats = Prikaži statistiku uživo
status-button-settings = Postavke
status-button-connect = Poveži
status-button-disconnect = Prekini vezu

# Tray menu
tray-menu-connect = Poveži
tray-menu-disconnect = Prekini vezu
tray-menu-status = Status veze...
tray-menu-settings = Postavke...
tray-menu-about = O programu...
tray-menu-exit = Izlaz

# Connection info
info-connected-since = Povezano od
info-server-name = Naziv poslužitelja
info-user-name = Korisničko ime
info-login-type = Tip prijave
info-tunnel-type = Vrsta tunela
info-transport-type = Vrsta IPsec prijenosa
info-ip-address = IP adresa
info-dns-servers = DNS poslužitelji
info-search-domains = Domene za pretraživanje
info-interface = Sučelje
info-dns-configured = DNS konfiguriran
info-routing-configured = Usmjeravanje konfigurirano
info-default-route = Zadana ruta
info-connection-profile = Profil veze
info-rtt = RTT
info-bytes-received = Primljeno bajtova
info-bytes-sent = Poslano bajtova
info-rate-received = Brzina primanja
info-rate-sent = Brzina slanja
info-packets-received = Primljeno paketa
info-packets-sent = Poslano paketa
info-ike-version = Verzija IKE protokola
info-ike-initiator-spi = SPI inicijatora IKE SA
info-ike-responder-spi = SPI odgovaratelja IKE SA
info-ike-lifetime = Životni vijek IKE SA
info-ike-timestamp = Vremenska oznaka IKE SA
info-ike-expiration = Istek IKE SA
info-esp-spi-in = Ulazni ESP SPI
info-esp-spi-out = Izlazni ESP SPI
info-esp-encryption-in = Ulazna ESP enkripcija
info-esp-authentication-in = Ulazna ESP autentifikacija
info-esp-encryption-out = Izlazna ESP enkripcija
info-esp-authentication-out = Izlazna ESP autentifikacija
info-ipsec-sa = IPsec SA

# CLI Messages
cli-identity-provider-auth = Za autentifikaciju putem pružatelja identiteta, otvorite sljedeću URL adresu u pregledniku:
cli-tunnel-connected = Tunel povezan, pritisnite Ctrl-C za izlaz.
cli-tunnel-disconnected = Tunel prekinut
cli-another-instance-running = Druga instanca snx-rs već je pokrenuta
cli-app-terminated = Aplikacija prekinuta zbog signala
cli-mobile-access-auth = Za autentifikaciju mobilnog pristupa, prijavite se na { $url }, zatim pronađite korisničku lozinku u hex obliku u HTML izvoru stranice i unesite je ovdje.
cli-certificate-enrolled = Certifikat je uspješno registriran.
cli-no-ike-state = Nema stanja IKE SA!
cli-rekey-state-pending = Stanje IKE SA još nije promijenjeno, prikazuje se prethodno stanje

# Connection Messages
connection-connected-to = Povezano na {$server}
connection-connecting-to = Povezivanje s {$server}
connection-disconnected-from = Veza s {$server} prekinuta
connection-disconnecting-ike-expiry = Veza će uskoro biti prekinuta zbog isteka IKE SA
connection-rekeyed = Ključevi IPsec tunela uspješno obnovljeni

# Languages
language-cs-CZ = Češki
language-da-DK = Danski
language-de-DE = Njemački
language-en-US = Engleski
language-es-ES = Španjolski
language-fi-FI = Finski
language-fr-FR = Francuski
language-hr-HR = Hrvatski
language-it-IT = Talijanski
language-nl-NL = Nizozemski
language-no-NO = Norveški
language-pl-PL = Poljski
language-pt-PT = Portugalski
language-pt-BR = Brazilski portugalski
language-ru-RU = Ruski
language-sk-SK = Slovački
language-sv-SE = Švedski

# Connection status messages
connection-status-disconnected = Prekinuta veza
connection-status-connected = Povezano
connection-status-connecting = Povezivanje u tijeku
connection-status-connected-since = Povezano od: {$since}
connection-status-mfa-pending = MFA na čekanju: {$mfa_type}

# Login options
login-options-server-address = Adresa poslužitelja
login-options-server-ip = IP poslužitelja
login-options-client-enabled = Klijent omogućen
login-options-supported-protocols = Podržani protokoli
login-options-preferred-protocol = Preferirani protokol
login-options-tcpt-port = TCPT port
login-options-natt-port = NATT port
login-options-internal-ca-fingerprint = Otisak internog CA

# Connection profiles
profile-delete-prompt = Jeste li sigurni da želite obrisati odabrani profil?
profile-default-name = Zadano
profile-new-title = Novi profil veze
profile-rename-title = Preimenuj profil veze
profiles-header = Profili veze
