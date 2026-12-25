# Dialog and buttons
dialog-title = Nastavení VPN
button-ok = OK
button-apply = Použít
button-cancel = Zrušit
button-close = Zavřít

# Labels
label-server-address = Adresa VPN serveru
label-auth-method = Metoda ověřování
label-tunnel-type = Typ tunelu
label-cert-source = Zdroj certifikátu
label-icon-theme = Motiv ikon
label-color-theme = Barevný motiv
label-username = Uživatelské jméno
label-username-required = Uživatelské jméno je vyžadováno pro ověření
label-password = Heslo
label-no-dns = Neměnit konfiguraci DNS resolveru
label-no-split-dns = Zakázat rozdělené DNS pro systemd-resolved
label-dns-resolver = Překladač DNS
label-dns-servers = Další DNS servery
label-ignored-dns-servers = Ignorované DNS servery
label-search-domains = Další vyhledávací domény
label-ignored-domains = Ignorované vyhledávací domény
label-routing-domains = Považovat přijaté vyhledávací domény za směrovací domény
label-ca-cert = Kořenové certifikáty CA serveru
label-no-cert-check = Zakázat všechny kontroly TLS certifikátů
label-password-factor = Index hesla, 1..N
label-keychain = Uložit heslo uživatele do úložiště klíčů
label-ike-lifetime = Životnost IPsec IKE SA, sekundy
label-ike-persist = Uložit IPsec IKE relaci
label-ike-version = Verze protokolu IKE
label-ike-cert-validation = Ověření certifikátu brány IKE
label-no-keepalive = Zakázat pakety keepalive IPsec
label-port-knock = Povolit NAT-T port knocking
label-no-routing = Ignorovat všechny získané trasy
label-default-routing = Nastavit výchozí trasu přes tunel
label-add-routes = Další statické trasy
label-ignored-routes = Trasy k ignorování
label-client-cert = Soubor klientského certifikátu
label-driver-file = Soubor ovladače PKCS11
label-cert-password = Heslo PFX
label-pkcs11-pin = PIN PKCS11
label-cert-id = Hexadecimální ID certifikátu PKCS11
label-cert-name = Společný název certifikátu
label-language = Jazyk
label-system-default = Systémové výchozí
label-username-password = Uživatelské jméno a heslo
label-auto-connect = Automaticky se připojit při spuštění
label-auto-disconnect = Automaticky se odpojit při ukončení
label-ip-lease-time = Vlastní doba pronájmu IP, sekundy
label-disable-ipv6 = Výchozí trasa zakáže IPv6
label-mtu = MTU
label-profile-name = Název profilu
label-confirmation = Potvrďte prosím
label-mobile-access = Mobilní přístup
label-machine-cert-auth = Ověřování strojovým certifikátem
label-supported-files = Podporované typy souborů
label-all-files = Všechny soubory
label-cancel = Zrušit
label-open = Otevřít
label-select-file = Vyberte soubor
label-ca-cert-files = Certifikáty X.509
label-allow-forwarding = Povolit přeposílání paketů
label-tls-version-max = Maximální verze TLS
label-use-internal-gateway-ip = Použít interní IP adresu brány
label-pin-required = PIN je vyžadován pro ověření zařízení HSM
label-pin = PIN
label-notification-level = Úroveň oznámení
label-profile = Profil
label-server = Server
label-credentials = Přihlašovací údaje
label-enter-server-address = Zadejte adresu serveru pro načtení možností přihlášení
label-fetching-login-options = Načítání možností přihlášení ze serveru…
label-fetch-login-options = Stiskněte Enter nebo klikněte na tlačítko obnovení pro načtení možností přihlášení
label-refresh-login-options = Načíst možnosti přihlášení ze serveru

# Tabs and expanders
tab-connection = Připojení
tab-advanced = Rozšířené
tab-application = Aplikace
expand-dns = DNS
expand-routing = Směrování
expand-certificates = Certifikáty
expand-ipsec = IPsec

# Error messages
error-no-server-name = Není zadána adresa serveru
error-no-auth = Není vybrána metoda ověřování
error-file-not-exist = Soubor neexistuje: {$path}
error-invalid-cert-id = ID certifikátu není v hexadecimálním formátu: {$id}
error-ca-root-not-exist = Cesta ke kořenovému certifikátu CA neexistuje: {$path}
error-validation = Chyba ověření
error-profile-not-found = Profil nebyl nalezen: {$profile}
error-user-input-canceled = Vstup uživatele zrušen
error-connection-cancelled = Připojení zrušeno
error-unknown-event = Neznámá událost: {$event}
error-no-service-connection = Žádné připojení ke službě
error-empty-input = Vstup nemůže být prázdný
error-invalid-object = Neplatný objekt
error-no-connector = Žádný konektor tunelu
error-tunnel-disconnected = Tunel odpojen, poslední zpráva: {$message}
error-unexpected-reply = Neočekávaná odpověď
error-auth-failed = Ověření selhalo
error-no-login-type = Chybí povinný parametr: login-type
error-connection-timeout = Časový limit připojení
error-invalid-response = Neplatná odpověď
error-cannot-acquire-access-cookie = Nelze získat přístupový cookie!
error-cannot-send-request = Nelze odeslat požadavek na službu
error-cannot-read-reply = Nelze přečíst odpověď ze služby
error-no-ipv4 = Žádná IPv4 adresa pro {$server}
error-sysctl-not-converged = Sysctl nekonvergoval: {$entry}
error-not-challenge-state = Není stav výzvy
error-no-challenge = Žádná výzva v datech
error-endless-challenges = Nekonečná smyčka výzev uživatelského jména
error-no-pkcs12 = Žádná cesta PKCS12 a heslo nejsou poskytnuty
error-no-pkcs8 = Žádná cesta PKCS8 PEM není poskytnuta
error-no-pkcs11 = Žádný PIN PKCS11 není poskytnut
error-untrusted-pkcs11-driver = Ovladač PKCS11 {$path} není důvěryhodný: použijte název knihovny nebo absolutní cestu, kterou mohou měnit pouze správci
error-cannot-read-cert = Nelze přečíst klientský certifikát: {$path}
error-cannot-read-ca-cert = Nelze načíst certifikát CA: {$path}
error-no-ipsec-session = Žádná IPsec relace
error-request-failed-error-code = Požadavek selhal, kód chyby: {$error_code}
error-no-root-privileges = Tento program musí být spuštěn jako root uživatel!
error-no-net-admin-capability = Tento program vyžaduje oprávnění uživatele root nebo schopnost CAP_NET_ADMIN!
error-missing-required-parameters = Chybí povinné parametry: název serveru a/nebo typ přístupu!
error-missing-server-name = Chybí povinný parametr: název serveru!
error-no-connector-for-challenge-code = Žádný konektor pro odeslání kódu výzvy!
error-probing-failed = Sondování selhalo, server není dostupný přes port NATT!
error-invalid-sexpr = Neplatný sexpr: {$value}
error-invalid-value = Neplatná hodnota
error-udp-request-failed = Chyba při odesílání UDP požadavku
error-no-tty = Žádný TTY připojen pro vstup uživatele
error-invalid-auth-response = Neplatná odpověď ověření
error-invalid-client-settings = Neplatná nastavení klienta
error-invalid-cert-response = Neplatná odpověď certifikátu
error-certificate-enrollment-failed = Registrace certifikátu selhala, kód chyby: {$code}
error-missing-cert-path = Chybí cesta k certifikátu PKCS12!
error-missing-cert-password = Chybí heslo PKCS12!
error-missing-reg-key = Chybí registrační klíč!
error-invalid-otp-reply = Neplatná odpověď OTP
error-udp-encap-failed = Nelze nastavit možnost soketu UDP_ENCAP, kód chyby: {$code}
error-so-no-check-failed = Nelze nastavit možnost soketu SO_NO_CHECK, kód chyby: {$code}
error-keepalive-failed = Keepalive selhal
error-receive-failed = Příjem selhal
error-unknown-color-scheme = Neznámá hodnota barevného schématu
error-cannot-determine-ip = Nelze určit výchozí IP
error-device-not-found = Zařízení {$device} nebylo nalezeno
error-invalid-command = Neplatný příkaz: {$command}
error-otp-browser-failed = Nelze získat OTP z prohlížeče
error-invalid-operation-mode = Neplatný provozní režim
error-invalid-tunnel-type = Neplatný typ tunelu
error-invalid-cert-type = Neplatný typ certifikátu
error-invalid-icon-theme = Neplatný motiv ikon
error-no-natt-reply = Žádná odpověď NATT
error-not-implemented = Neimplementováno
error-unknown-packet-type = Neznámý typ paketu
error-no-sender = Žádný odesílatel
error-empty-ccc-session = Prázdná CCC relace
error-no-om-session = Odpověď neobsahuje relaci, na VPN serveru možná došly licence OM
error-no-office-mode-kernel-transport = Brána nepřidělila adresu Office Mode, což vyžaduje transport tcpt nebo udp
error-identity-timeout = Časový limit při čekání na odpověď identity, je typ přístupu správný?
error-invalid-transport-type = Neplatný typ přenosu
error-invalid-ike-version = Neplatná verze IKE
error-invalid-ike-cert-validation = Neplatný typ ověření certifikátu IKE
error-invalid-dns-resolver = Neplatný překladač DNS
error-netns-shared-resolv-conf = systemd-resolved běží v jiném síťovém jmenném prostoru, který sdílí /etc/resolv.conf s tímto. Vytvořte pro jmenný prostor /etc/netns/<name>/resolv.conf nebo nastavte volbu dns-resolver.
error-invalid-tls-version-max = Neplatná maximální verze TLS
error-certificate-verify-failed = Ověření TLS certifikátu selhalo. Certifikát serveru je neplatný, vypršel nebo není důvěryhodný.
error-invalid-gateway-info = Neplatná odpověď s informacemi o bráně
error-invalid-notification-level = Neplatná úroveň oznámení
error-unsupported-login-type = Nepodporovaný typ přihlášení

# Placeholder texts
placeholder-domains = Domény oddělené čárkami
placeholder-ip-addresses = IP adresy oddělené čárkami
placeholder-routes = Trasy oddělené čárkami ve formátu x.x.x.x/x
placeholder-certs = Soubory PEM nebo DER oddělené čárkami

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (zastaralé)

# Certificate types
cert-type-none = Žádný
cert-type-pfx = Úložiště PFX (PKCS12)
cert-type-pem = Soubor PEM s certifikátem a soukromým klíčem
cert-type-hw = Zařízení HSM
cert-type-system = Systémové úložiště certifikátů

# Transport types
transport-type-autodetect = Automatická detekce
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Automatická detekce
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Žádné
ike-cert-validation-fingerprints = Otisky interní CA
ike-cert-validation-trusted-issuers = Důvěryhodné kořenové certifikáty

# DNS resolvers
dns-resolver-autodetect = Automatická detekce
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Vypnuto
notification-level-minimal = Minimální
notification-level-standard = Standardní
notification-level-verbose = Podrobná

# Icon themes
theme-autodetect = Automatická detekce
theme-dark = Tmavý
theme-light = Světlý

# Connection info
info-connected-since = Připojeno od
info-server-name = Název serveru
info-user-name = Uživatelské jméno
info-login-type = Typ přihlášení
info-tunnel-type = Typ tunelu
info-transport-type = Typ transportu IPsec
info-ip-address = IP adresa
info-dns-servers = DNS servery
info-search-domains = Vyhledávací domény
info-interface = Rozhraní
info-dns-configured = DNS nakonfigurováno
info-routing-configured = Směrování nakonfigurováno
info-default-route = Výchozí trasa
info-connection-profile = Profil připojení
info-rtt = RTT
info-bytes-received = Přijaté bajty
info-bytes-sent = Odeslané bajty
info-rate-received = Rychlost příjmu
info-rate-sent = Rychlost odesílání
info-packets-received = Přijaté pakety
info-packets-sent = Odeslané pakety
info-ike-version = Verze protokolu IKE
info-ike-initiator-spi = SPI iniciátora IKE SA
info-ike-responder-spi = SPI odpovídače IKE SA
info-ike-lifetime = Životnost IKE SA
info-ike-timestamp = Časové razítko IKE SA
info-ike-expiration = Vypršení IKE SA
info-esp-spi-in = Příchozí SPI ESP
info-esp-spi-out = Odchozí SPI ESP
info-esp-encryption-in = Příchozí šifrování ESP
info-esp-authentication-in = Příchozí autentizace ESP
info-esp-encryption-out = Odchozí šifrování ESP
info-esp-authentication-out = Odchozí autentizace ESP
info-ipsec-sa = IPsec SA

# Application
app-title = SNX-RS VPN klient
app-connection-error = Chyba připojení
app-connection-success = Připojení úspěšné

# About dialog
about-version = Verze
about-authors = Autoři
about-license = Licence

# Authentication
auth-dialog-title = VPN autentizační faktor
auth-dialog-message = Zadejte váš autentizační faktor:
auth-save-credentials = Uložit přihlašovací údaje
auth-save-plain-text-warning = Heslo bude uloženo jako prostý text
auth-saved-password-rejected-title = Uložené heslo odmítnuto
auth-saved-password-rejected = Brána odmítla uložené heslo - heslo je chybné, nebo byl možná odmítnut požadavek MFA. Zadejte heslo znovu.

# Status dialog
status-dialog-title = Informace o připojení
status-button-copy = Kopírovat
status-show-stats = Zobrazit živé statistiky
status-button-settings = Nastavení
status-button-connect = Připojit
status-button-disconnect = Odpojit

# Tray menu
tray-menu-connect = Připojit
tray-menu-disconnect = Odpojit
tray-menu-status = Stav připojení...
tray-menu-settings = Nastavení...
tray-menu-about = O aplikaci...
tray-menu-exit = Ukončit

# CLI Messages
cli-identity-provider-auth = Pro ověření přes poskytovatele identity otevřete následující URL ve vašem prohlížeči:
cli-tunnel-connected = Tunel připojen, stiskněte Ctrl+C pro ukončení.
cli-tunnel-disconnected = Tunel odpojen
cli-another-instance-running = Jiná instance snx-rs již běží
cli-app-terminated = Aplikace ukončena signálem
cli-mobile-access-auth = Pro ověření mobilního přístupu se přihlaste na { $url }, poté najděte heslo uživatele v hexadecimálním tvaru ve zdrojovém kódu stránky a zadejte ho sem.
cli-certificate-enrolled = Certifikát byl úspěšně zaregistrován.
cli-no-ike-state = Žádný stav IKE SA!
cli-rekey-state-pending = Stav IKE SA se zatím nezměnil, zobrazuje se předchozí stav

# Connection Messages
connection-connected-to = Připojeno k {$server}
connection-connecting-to = Připojování k {$server}
connection-disconnected-from = Odpojeno od {$server}
connection-disconnecting-ike-expiry = Brzy dojde k odpojení kvůli vypršení IKE SA
connection-rekeyed = Klíče tunelu IPsec byly úspěšně obnoveny

# Languages
language-cs-CZ = Čeština
language-da-DK = Dánština
language-de-DE = Němčina
language-en-US = Angličtina
language-es-ES = Španělština
language-fi-FI = Finština
language-fr-FR = Francouzština
language-hr-HR = Chorvatština
language-it-IT = Italština
language-nl-NL = Nizozemština
language-no-NO = Norština
language-pl-PL = Polština
language-pt-PT = Portugalština
language-pt-BR = Brazilská portugalština
language-ru-RU = Ruština
language-sk-SK = Slovenština
language-sv-SE = Švédština

# Connection status messages
connection-status-disconnected = Odpojeno
connection-status-connected = Připojeno
connection-status-connecting = Probíhá připojování
connection-status-connected-since = Připojeno od: {$since}
connection-status-mfa-pending = Čeká se na MFA: {$mfa_type}

# Login options
login-options-server-address = Adresa serveru
login-options-server-ip = IP serveru
login-options-client-enabled = Klient povolen
login-options-supported-protocols = Podporované protokoly
login-options-preferred-protocol = Preferovaný protokol
login-options-tcpt-port = Port TCPT
login-options-natt-port = Port NATT
login-options-internal-ca-fingerprint = Otisk interního CA

# Connection profiles
profile-delete-prompt = Opravdu chcete smazat vybraný profil?
profile-default-name = Výchozí
profile-new-title = Nový profil připojení
profile-rename-title = Přejmenovat profil připojení
profiles-header = Profily připojení
