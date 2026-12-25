# Dialog and buttons
dialog-title = Paramètres VPN
button-ok = OK
button-apply = Appliquer
button-cancel = Annuler
button-close = Fermer

# Labels
label-server-address = Adresse du serveur VPN
label-auth-method = Méthode d'authentification
label-tunnel-type = Type de tunnel
label-cert-source = Source du certificat
label-icon-theme = Thème d'icônes
label-color-theme = Thème de couleur
label-username = Nom d'utilisateur
label-username-required = Le nom d'utilisateur est requis pour l'authentification
label-password = Mot de passe
label-no-dns = Ne pas modifier la configuration du résolveur DNS
label-no-split-dns = Désactiver le DNS partagé pour systemd-resolved
label-dns-resolver = Résolveur DNS
label-dns-servers = Serveurs DNS supplémentaires
label-ignored-dns-servers = Serveurs DNS ignorés
label-search-domains = Domaines de recherche supplémentaires
label-ignored-domains = Domaines de recherche ignorés
label-routing-domains = Traiter les domaines de recherche reçus comme domaines de routage
label-ca-cert = Certificats racine CA du serveur
label-no-cert-check = Désactiver toutes les vérifications de certificats TLS
label-password-factor = Index du facteur de mot de passe, 1..N
label-keychain = Stocker le mot de passe utilisateur dans le trousseau
label-ike-lifetime = Durée de vie IPsec IKE SA, secondes
label-ike-persist = Stocker la session IPsec IKE
label-ike-version = Version du protocole IKE
label-ike-cert-validation = Validation du certificat de la passerelle IKE
label-no-keepalive = Désactiver les paquets keepalive IPsec
label-port-knock = Activer le port knocking NAT-T
label-no-routing = Ignorer toutes les routes acquises
label-default-routing = Définir la route par défaut via le tunnel
label-add-routes = Routes statiques supplémentaires
label-ignored-routes = Routes à ignorer
label-client-cert = Fichier de certificat client
label-driver-file = Fichier de pilote PKCS11
label-cert-password = Mot de passe PFX
label-pkcs11-pin = Code PIN PKCS11
label-cert-id = ID hexadécimal du certificat PKCS11
label-cert-name = Nom commun du certificat
label-language = Langue
label-system-default = Par défaut du système
label-username-password = Nom d'utilisateur et mot de passe
label-auto-connect = Se connecter automatiquement au démarrage
label-auto-disconnect = Se déconnecter automatiquement à la fermeture
label-ip-lease-time = Durée de bail IP personnalisée, secondes
label-disable-ipv6 = La route par défaut désactive IPv6
label-mtu = MTU
label-profile-name = Nom du profil
label-confirmation = Veuillez confirmer
label-mobile-access = Accès mobile
label-machine-cert-auth = Authentification par certificat machine
label-supported-files = Types de fichiers pris en charge
label-all-files = Tous les fichiers
label-cancel = Annuler
label-open = Ouvrir
label-select-file = Sélectionner un fichier
label-ca-cert-files = Certificats X.509
label-allow-forwarding = Autoriser le transfert de paquets
label-tls-version-max = Version maximale de TLS
label-use-internal-gateway-ip = Utiliser l'adresse IP interne de la passerelle
label-pin-required = Le code PIN est requis pour l'authentification du périphérique HSM
label-pin = Code PIN
label-notification-level = Niveau de notification
label-profile = Profil
label-server = Serveur
label-credentials = Identifiants
label-enter-server-address = Saisissez l'adresse du serveur pour récupérer les options de connexion
label-fetching-login-options = Récupération des options de connexion depuis le serveur…
label-fetch-login-options = Appuyez sur Entrée ou cliquez sur le bouton d'actualisation pour récupérer les options de connexion
label-refresh-login-options = Récupérer les options de connexion depuis le serveur

# Tabs and expanders
tab-connection = Connexion
tab-advanced = Avancé
tab-application = Application
expand-dns = DNS
expand-routing = Routage
expand-certificates = Certificats
expand-ipsec = IPsec

# Error messages
error-no-server-name = Aucune adresse de serveur spécifiée
error-no-auth = Aucune méthode d'authentification sélectionnée
error-file-not-exist = Le fichier n'existe pas : {$path}
error-invalid-cert-id = ID de certificat non au format hexadécimal : {$id}
error-ca-root-not-exist = Le chemin racine CA n'existe pas : {$path}
error-validation = Erreur de validation
error-profile-not-found = Profil introuvable : {$profile}
error-user-input-canceled = Saisie utilisateur annulée
error-connection-cancelled = Connexion annulée
error-unknown-event = Événement inconnu : {$event}
error-no-service-connection = Pas de connexion au service
error-empty-input = La saisie ne peut pas être vide
error-invalid-object = Objet invalide
error-no-connector = Pas de connecteur de tunnel
error-tunnel-disconnected = Tunnel déconnecté, dernier message : {$message}
error-unexpected-reply = Réponse inattendue
error-auth-failed = Échec de l'authentification
error-no-login-type = Paramètre obligatoire manquant : login-type
error-connection-timeout = Délai de connexion dépassé
error-invalid-response = Réponse invalide !
error-cannot-acquire-access-cookie = Impossible d’obtenir le cookie d’accès !
error-cannot-send-request = Impossible d'envoyer la requête au service
error-cannot-read-reply = Impossible de lire la réponse du service
error-no-ipv4 = Pas d'adresse IPv4 pour {$server}
error-sysctl-not-converged = Le sysctl n'a pas convergé : {$entry}
error-not-challenge-state = Pas un état de défi
error-no-challenge = Pas de défi dans les données
error-endless-challenges = Boucle infinie de défis de nom d'utilisateur
error-no-pkcs12 = Pas de chemin PKCS12 et mot de passe fournis
error-no-pkcs8 = Pas de chemin PKCS8 PEM fourni
error-no-pkcs11 = Pas de code PIN PKCS11 fourni
error-untrusted-pkcs11-driver = Le pilote PKCS11 {$path} n'est pas fiable : utilisez un nom de bibliothèque ou un chemin absolu que seuls les administrateurs peuvent modifier
error-cannot-read-cert = Impossible de lire le certificat client : {$path}
error-cannot-read-ca-cert = Impossible de lire le certificat de l’autorité de certification : {$path}
error-no-ipsec-session = Pas de session IPsec
error-request-failed-error-code = Échec de la requête, code d'erreur : {$error_code}
error-no-root-privileges = Ce programme doit être exécuté en tant qu'utilisateur root !
error-no-net-admin-capability = Ce programme nécessite les privilèges root ou la capacité CAP_NET_ADMIN !
error-missing-required-parameters = Paramètres obligatoires manquants : nom du serveur et/ou type de connexion !
error-missing-server-name = Paramètre obligatoire manquant : nom du serveur !
error-no-connector-for-challenge-code = Pas de connecteur pour envoyer le code de défi !
error-probing-failed = Échec de la sonde, le serveur n'est pas accessible via le port NATT !
error-invalid-sexpr = sexpr invalide : {$value}
error-invalid-value = Valeur invalide
error-udp-request-failed = Erreur lors de l'envoi de la requête UDP
error-no-tty = Pas de TTY attaché pour obtenir la saisie utilisateur
error-invalid-auth-response = Réponse d'authentification invalide
error-invalid-client-settings = Réponse des paramètres client invalide
error-invalid-cert-response = Réponse de certificat invalide
error-certificate-enrollment-failed = L'inscription du certificat a échoué, code d'erreur : {$code}
error-missing-cert-path = Chemin vers le fichier PKCS12 manquant !
error-missing-cert-password = Mot de passe PKCS12 manquant !
error-missing-reg-key = Clé d'inscription manquante !
error-invalid-otp-reply = Réponse OTP invalide
error-udp-encap-failed = Impossible de définir l'option de socket UDP_ENCAP, code d'erreur : {$code}
error-so-no-check-failed = Impossible de définir l'option de socket SO_NO_CHECK, code d'erreur : {$code}
error-keepalive-failed = Échec du keepalive
error-receive-failed = Échec de la réception
error-unknown-color-scheme = Valeur de schéma de couleur inconnue
error-cannot-determine-ip = Impossible de déterminer l'IP par défaut
error-device-not-found = Périphérique {$device} introuvable
error-invalid-command = Commande invalide : {$command}
error-otp-browser-failed = Impossible d'obtenir l'OTP depuis le navigateur
error-invalid-operation-mode = Mode d'opération invalide
error-invalid-tunnel-type = Type de tunnel invalide
error-invalid-cert-type = Type de certificat invalide
error-invalid-icon-theme = Thème d'icônes invalide
error-no-natt-reply = Pas de réponse NATT
error-not-implemented = Non implémenté
error-unknown-packet-type = Type de paquet inconnu
error-no-sender = Pas d'expéditeur
error-empty-ccc-session = Session CCC vide
error-no-om-session = Aucune session dans la réponse, le serveur VPN manque peut-être de licences OM
error-no-office-mode-kernel-transport = La passerelle n'a attribué aucune adresse Office Mode, ce qui nécessite le transport tcpt ou udp
error-identity-timeout = Délai d'attente lors de l'attente de la réponse d'identité, le type de connexion est-il correct ?
error-invalid-transport-type = Type de transport invalide
error-invalid-ike-version = Version IKE invalide
error-invalid-ike-cert-validation = Type de validation du certificat IKE non valide
error-invalid-dns-resolver = Résolveur DNS invalide
error-netns-shared-resolv-conf = systemd-resolved s'exécute dans un autre espace de noms réseau qui partage /etc/resolv.conf avec celui-ci. Créez /etc/netns/<name>/resolv.conf pour l'espace de noms ou définissez l'option dns-resolver.
error-invalid-tls-version-max = Version TLS maximale invalide
error-certificate-verify-failed = La validation du certificat TLS a échoué. Le certificat du serveur est invalide, expiré ou non fiable.
error-invalid-gateway-info = Réponse d'informations de passerelle invalide
error-invalid-notification-level = Niveau de notification invalide
error-unsupported-login-type = Type de connexion non pris en charge

# Placeholder texts
placeholder-domains = Domaines séparés par des virgules
placeholder-ip-addresses = Adresses IP séparées par des virgules
placeholder-routes = Routes séparées par des virgules au format x.x.x.x/x
placeholder-certs = Fichiers PEM ou DER séparés par des virgules

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (obsolète)

# Certificate types
cert-type-none = Aucun
cert-type-pfx = Magasin de clés PFX (PKCS12)
cert-type-pem = Fichier PEM avec certificat et clé privée
cert-type-hw = Périphérique HSM
cert-type-system = Magasin de certificats système

# Transport types
transport-type-autodetect = Détection automatique
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Détection automatique
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Aucune
ike-cert-validation-fingerprints = Empreintes de l’autorité de certification interne
ike-cert-validation-trusted-issuers = Certificats racine de confiance

# DNS resolvers
dns-resolver-autodetect = Détection automatique
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Désactivé
notification-level-minimal = Minimal
notification-level-standard = Standard
notification-level-verbose = Détaillé

# Icon themes
theme-autodetect = Détection automatique
theme-dark = Sombre
theme-light = Clair

# Application
app-title = Client VPN SNX-RS
app-connection-error = Erreur de connexion
app-connection-success = Connexion réussie

# About dialog
about-version = Version
about-authors = Auteurs
about-license = Licence

# Authentication
auth-dialog-title = Facteur d'authentification VPN
auth-dialog-message = Veuillez saisir votre facteur d'authentification :
auth-save-credentials = Enregistrer les identifiants
auth-save-plain-text-warning = Le mot de passe sera enregistré en clair
auth-saved-password-rejected-title = Mot de passe enregistré refusé
auth-saved-password-rejected = La passerelle a refusé le mot de passe enregistré - le mot de passe est incorrect, ou la demande MFA a peut-être été refusée. Saisissez à nouveau le mot de passe.

# Status dialog
status-dialog-title = Informations de connexion
status-button-copy = Copier
status-show-stats = Afficher les statistiques en direct
status-button-settings = Paramètres
status-button-connect = Se connecter
status-button-disconnect = Se déconnecter

# Tray menu
tray-menu-connect = Se connecter
tray-menu-disconnect = Se déconnecter
tray-menu-status = État de la connexion...
tray-menu-settings = Paramètres...
tray-menu-about = À propos...
tray-menu-exit = Quitter

# Connection info
info-connected-since = Connecté depuis
info-server-name = Nom du serveur
info-user-name = Nom d'utilisateur
info-login-type = Type de connexion
info-tunnel-type = Type de tunnel
info-transport-type = Type de transport IPsec
info-ip-address = Adresse IP
info-dns-servers = Serveurs DNS
info-search-domains = Domaines de recherche
info-interface = Interface
info-dns-configured = DNS configuré
info-routing-configured = Routage configuré
info-default-route = Route par défaut
info-connection-profile = Profil de connexion
info-rtt = RTT
info-bytes-received = Octets reçus
info-bytes-sent = Octets envoyés
info-rate-received = Débit en réception
info-rate-sent = Débit en émission
info-packets-received = Paquets reçus
info-packets-sent = Paquets envoyés
info-ike-version = Version du protocole IKE
info-ike-initiator-spi = SPI de l'initiateur SA IKE
info-ike-responder-spi = SPI du répondeur SA IKE
info-ike-lifetime = Durée de vie de la SA IKE
info-ike-timestamp = Horodatage de la SA IKE
info-ike-expiration = Expiration de la SA IKE
info-esp-spi-in = SPI ESP entrant
info-esp-spi-out = SPI ESP sortant
info-esp-encryption-in = Chiffrement ESP entrant
info-esp-authentication-in = Authentification ESP entrante
info-esp-encryption-out = Chiffrement ESP sortant
info-esp-authentication-out = Authentification ESP sortante
info-ipsec-sa = SA IPsec

# CLI Messages
cli-identity-provider-auth = Pour l'authentification via le fournisseur d'identité, ouvrez l'URL suivante dans votre navigateur :
cli-tunnel-connected = Tunnel connecté, appuyez sur Ctrl+C pour quitter.
cli-tunnel-disconnected = Tunnel déconnecté
cli-another-instance-running = Une autre instance de snx-rs est déjà en cours d'exécution
cli-app-terminated = Application terminée par un signal
cli-mobile-access-auth = Pour l'authentification de l'accès mobile, connectez-vous à { $url }, puis trouvez un mot de passe utilisateur en format hexadécimal dans le code source HTML de la page et saisissez-le ici.
cli-certificate-enrolled = Le certificat a été inscrit avec succès.
cli-no-ike-state = Aucun état de SA IKE !
cli-rekey-state-pending = L'état de la SA IKE n'a pas encore changé, affichage de l'état précédent

# Connection Messages
connection-connected-to = Connecté à {$server}
connection-connecting-to = Connexion à {$server}
connection-disconnected-from = Déconnecté de {$server}
connection-disconnecting-ike-expiry = Déconnexion imminente en raison de l'expiration de la SA IKE
connection-rekeyed = Clés du tunnel IPsec renouvelées avec succès

# Languages
language-cs-CZ = Tchèque
language-da-DK = Danois
language-de-DE = Allemand
language-en-US = Anglais
language-es-ES = Espagnol
language-fi-FI = Finnois
language-fr-FR = Français
language-hr-HR = Croate
language-it-IT = Italien
language-nl-NL = Néerlandais
language-no-NO = Norvégien
language-pl-PL = Polonais
language-pt-PT = Portugais
language-pt-BR = Portugais brésilien
language-ru-RU = Russe
language-sk-SK = Slovaque
language-sv-SE = Suédois

# Connection status messages
connection-status-disconnected = Déconnecté
connection-status-connected = Connecté
connection-status-connecting = Connexion en cours
connection-status-connected-since = Connecté depuis: {$since}
connection-status-mfa-pending = En attente de MFA: {$mfa_type}

# Login options
login-options-server-address = Adresse du serveur
login-options-server-ip = IP du serveur
login-options-client-enabled = Client activé
login-options-supported-protocols = Protocoles pris en charge
login-options-preferred-protocol = Protocole préféré
login-options-tcpt-port = Port TCPT
login-options-natt-port = Port NATT
login-options-internal-ca-fingerprint = Empreinte CA interne

# Connection profiles
profile-delete-prompt = Êtes-vous sûr de vouloir supprimer le profil sélectionné ?
profile-default-name = Par défaut
profile-new-title = Nouveau profil de connexion
profile-rename-title = Renommer le profil de connexion
profiles-header = Profils de connexion
