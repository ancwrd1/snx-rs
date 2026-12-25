# Dialog and buttons
dialog-title = Configuración de VPN
button-ok = OK
button-apply = Aplicar
button-cancel = Cancelar
button-close = Cerrar

# Labels
label-server-address = Dirección del servidor VPN
label-auth-method = Método de autenticación
label-tunnel-type = Tipo de túnel
label-cert-source = Origen del certificado
label-icon-theme = Tema de iconos
label-color-theme = Tema de color
label-username = Nombre de usuario
label-username-required = Se requiere nombre de usuario para la autenticación
label-password = Contraseña
label-no-dns = No modificar la configuración del resolvedor DNS
label-no-split-dns = Desactivar DNS dividido para systemd-resolved
label-dns-resolver = Resolvedor DNS
label-dns-servers = Servidores DNS adicionales
label-ignored-dns-servers = Servidores DNS ignorados
label-search-domains = Dominios de búsqueda adicionales
label-ignored-domains = Dominios de búsqueda ignorados
label-routing-domains = Tratar los dominios de búsqueda recibidos como dominios de enrutamiento
label-ca-cert = Certificados raíz CA del servidor
label-no-cert-check = Desactivar todas las comprobaciones de certificados TLS
label-password-factor = Índice del factor de contraseña, 1..N
label-keychain = Almacenar la contraseña del usuario en el llavero
label-ike-lifetime = Tiempo de vida de IPsec IKE SA, segundos
label-ike-persist = Guardar sesión IPsec IKE
label-ike-version = Versión del protocolo IKE
label-ike-cert-validation = Validación del certificado de la puerta de enlace IKE
label-no-keepalive = Desactivar paquetes keepalive IPsec
label-port-knock = Activar port knocking NAT-T
label-no-routing = Ignorar todas las rutas adquiridas
label-default-routing = Establecer ruta predeterminada a través del túnel
label-add-routes = Rutas estáticas adicionales
label-ignored-routes = Rutas a ignorar
label-client-cert = Archivo de certificado de cliente
label-driver-file = Archivo de controlador PKCS11
label-cert-password = Contraseña PFX
label-pkcs11-pin = PIN PKCS11
label-cert-id = ID hexadecimal del certificado PKCS11
label-cert-name = Nombre común del certificado
label-language = Idioma
label-system-default = Predeterminado del sistema
label-username-password = Nombre de usuario y contraseña
label-auto-connect = Conectar automáticamente al inicio
label-auto-disconnect = Desconectar automáticamente al salir
label-ip-lease-time = Tiempo de concesión IP personalizado, segundos
label-disable-ipv6 = La ruta predeterminada desactiva IPv6
label-mtu = MTU
label-profile-name = Nombre del perfil
label-confirmation = Por favor confirme
label-mobile-access = Acceso móvil
label-machine-cert-auth = Autenticación con certificado de máquina
label-supported-files = Tipos de archivo admitidos
label-all-files = Todos los archivos
label-cancel = Cancelar
label-open = Abrir
label-select-file = Seleccionar un archivo
label-ca-cert-files = Certificados X.509
label-allow-forwarding = Permitir reenvío de paquetes
label-tls-version-max = Versión máxima de TLS
label-use-internal-gateway-ip = Usar la dirección IP interna de la puerta de enlace
label-pin-required = Se requiere PIN para la autenticación del dispositivo HSM
label-pin = PIN
label-notification-level = Nivel de notificaciones
label-profile = Perfil
label-server = Servidor
label-credentials = Credenciales
label-enter-server-address = Introduzca la dirección del servidor para obtener las opciones de inicio de sesión
label-fetching-login-options = Obteniendo las opciones de inicio de sesión del servidor…
label-fetch-login-options = Pulse Intro o haga clic en el botón de actualizar para obtener las opciones de inicio de sesión
label-refresh-login-options = Obtener las opciones de inicio de sesión del servidor

# Tabs and expanders
tab-connection = Conexión
tab-advanced = Avanzado
tab-application = Aplicación
expand-dns = DNS
expand-routing = Enrutamiento
expand-certificates = Certificados
expand-ipsec = IPsec

# Error messages
error-no-server-name = No se ha especificado dirección de servidor
error-no-auth = No se ha seleccionado método de autenticación
error-file-not-exist = El archivo no existe: {$path}
error-invalid-cert-id = ID de certificado no en formato hexadecimal: {$id}
error-ca-root-not-exist = La ruta raíz CA no existe: {$path}
error-validation = Error de validación
error-profile-not-found = Perfil no encontrado: {$profile}
error-user-input-canceled = Entrada de usuario cancelada
error-connection-cancelled = Conexión cancelada
error-unknown-event = Evento desconocido: {$event}
error-no-service-connection = No hay conexión al servicio
error-empty-input = La entrada no puede estar vacía
error-invalid-response = ¡Respuesta inválida!
error-cannot-acquire-access-cookie = ¡No se puede obtener la cookie de acceso!
error-invalid-object = Objeto inválido
error-no-connector = No hay conector de túnel
error-tunnel-disconnected = Túnel desconectado, último mensaje: {$message}
error-unexpected-reply = Respuesta inesperada
error-auth-failed = Error de autenticación
error-no-login-type = Falta el parámetro obligatorio: login-type
error-connection-timeout = Tiempo de conexión agotado
error-request-failed-error-code = Error en la solicitud, código de error: {$error_code}
error-no-root-privileges = ¡Este programa debe ejecutarse como usuario root!
error-no-net-admin-capability = ¡Este programa requiere privilegios de root o la capacidad CAP_NET_ADMIN!
error-missing-required-parameters = ¡Faltan parámetros obligatorios: nombre del servidor y/o tipo de inicio de sesión!
error-missing-server-name = ¡Falta el parámetro obligatorio: nombre del servidor!
error-no-connector-for-challenge-code = ¡No hay conector para enviar el código de desafío!
error-probing-failed = ¡Error en la prueba, el servidor no es accesible a través del puerto NATT!
error-invalid-sexpr = sexpr inválido: {$value}
error-invalid-value = Valor inválido
error-udp-request-failed = Error al enviar la solicitud UDP
error-no-tty = No hay TTY conectado para obtener la entrada del usuario
error-invalid-auth-response = Respuesta de autenticación inválida
error-invalid-client-settings = Respuesta de configuración del cliente inválida
error-invalid-cert-response = Respuesta de certificado inválida
error-certificate-enrollment-failed = La inscripción del certificado falló, código de error: {$code}
error-missing-cert-path = ¡Falta la ruta al archivo PKCS12!
error-missing-cert-password = ¡Falta la contraseña PKCS12!
error-missing-reg-key = ¡Falta la clave de registro!
error-invalid-otp-reply = Respuesta OTP inválida
error-udp-encap-failed = No se pudo establecer la opción de socket UDP_ENCAP, código de error: {$code}
error-so-no-check-failed = No se pudo establecer la opción de socket SO_NO_CHECK, código de error: {$code}
error-keepalive-failed = Error en keepalive
error-receive-failed = Error en la recepción
error-unknown-color-scheme = Valor de esquema de color desconocido
error-cannot-determine-ip = No se puede determinar la IP predeterminada
error-device-not-found = Dispositivo {$device} no encontrado
error-invalid-command = Comando inválido: {$command}
error-otp-browser-failed = No se pudo obtener el OTP desde el navegador
error-invalid-operation-mode = Modo de operación inválido
error-invalid-tunnel-type = Tipo de túnel inválido
error-invalid-cert-type = Tipo de certificado inválido
error-invalid-icon-theme = Tema de iconos inválido
error-no-natt-reply = No hay respuesta NATT
error-not-implemented = No implementado
error-unknown-packet-type = Tipo de paquete desconocido
error-no-sender = No hay remitente
error-empty-ccc-session = Sesión CCC vacía
error-no-om-session = No hay sesión en la respuesta, puede que el servidor VPN se haya quedado sin licencias OM
error-no-office-mode-kernel-transport = La puerta de enlace no asignó ninguna dirección de Office Mode, lo que requiere el transporte tcpt o udp
error-identity-timeout = Tiempo de espera al esperar la respuesta de identidad, ¿es correcto el tipo de inicio de sesión?
error-not-challenge-state = No es un estado de desafío
error-no-pkcs8 = No se ha proporcionado la ruta PEM PKCS8
error-no-pkcs12 = No se ha proporcionado la ruta y contraseña PKCS12
error-no-pkcs11 = No se ha proporcionado el PIN PKCS11
error-untrusted-pkcs11-driver = El controlador PKCS11 {$path} no es de confianza: utilice un nombre de biblioteca o una ruta absoluta que solo los administradores puedan modificar
error-cannot-read-cert = No se puede leer el certificado de cliente: {$path}
error-cannot-read-ca-cert = No se puede leer el certificado de la CA: {$path}
error-no-ipv4 = No hay dirección IPv4 para {$server}
error-sysctl-not-converged = Sysctl no convergió: {$entry}
error-no-ipsec-session = No hay sesión IPsec
error-no-challenge = No hay desafío en la carga útil
error-endless-challenges = Bucle infinito de desafíos de nombre de usuario
error-cannot-send-request = No se puede enviar la solicitud al servicio
error-cannot-read-reply = No se puede leer la respuesta del servicio
error-invalid-transport-type = Tipo de transporte no válido
error-invalid-ike-version = Versión de IKE no válida
error-invalid-ike-cert-validation = Tipo de validación de certificado IKE no válido
error-invalid-dns-resolver = Resolvedor DNS no válido
error-netns-shared-resolv-conf = systemd-resolved se ejecuta en otro espacio de nombres de red que comparte /etc/resolv.conf con este. Cree /etc/netns/<name>/resolv.conf para el espacio de nombres o establezca la opción dns-resolver.
error-invalid-tls-version-max = Versión máxima de TLS no válida
error-certificate-verify-failed = Falló la validación del certificado TLS. El certificado del servidor es inválido, ha expirado o no es de confianza.
error-invalid-gateway-info = Respuesta de información de gateway no válida
error-invalid-notification-level = Nivel de notificaciones no válido
error-unsupported-login-type = Tipo de inicio de sesión no compatible

# Placeholder texts
placeholder-domains = Dominios separados por comas
placeholder-ip-addresses = Direcciones IP separadas por comas
placeholder-routes = Rutas separadas por comas en formato x.x.x.x/x
placeholder-certs = Archivos PEM o DER separados por comas

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (obsoleto)

# Certificate types
cert-type-none = Ninguno
cert-type-pfx = Almacén de claves PFX (PKCS12)
cert-type-pem = Archivo PEM con certificado y clave privada
cert-type-hw = Dispositivo HSM
cert-type-system = Almacén de certificados del sistema

# Transport types
transport-type-autodetect = Detección automática
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Detección automática
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Ninguna
ike-cert-validation-fingerprints = Huellas digitales de la CA interna
ike-cert-validation-trusted-issuers = Certificados raíz de confianza

# DNS resolvers
dns-resolver-autodetect = Detección automática
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Desactivado
notification-level-minimal = Mínimo
notification-level-standard = Estándar
notification-level-verbose = Detallado

# Icon themes
theme-autodetect = Autodetectar
theme-dark = Oscuro
theme-light = Claro

# Connection info
info-connected-since = Conectado desde
info-server-name = Nombre del servidor
info-user-name = Nombre de usuario
info-login-type = Tipo de inicio de sesión
info-tunnel-type = Tipo de túnel
info-transport-type = Tipo de transporte IPsec
info-ip-address = Dirección IP
info-dns-servers = Servidores DNS
info-search-domains = Dominios de búsqueda
info-interface = Interfaz
info-dns-configured = DNS configurado
info-routing-configured = Enrutamiento configurado
info-default-route = Ruta predeterminada
info-connection-profile = Perfil de conexión
info-rtt = RTT
info-bytes-received = Bytes recibidos
info-bytes-sent = Bytes enviados
info-rate-received = Tasa de recepción
info-rate-sent = Tasa de envío
info-packets-received = Paquetes recibidos
info-packets-sent = Paquetes enviados
info-ike-version = Versión del protocolo IKE
info-ike-initiator-spi = SPI del iniciador de la SA IKE
info-ike-responder-spi = SPI del respondedor de la SA IKE
info-ike-lifetime = Duración de la SA IKE
info-ike-timestamp = Marca de tiempo de la SA IKE
info-ike-expiration = Caducidad de la SA IKE
info-esp-spi-in = SPI ESP entrante
info-esp-spi-out = SPI ESP saliente
info-esp-encryption-in = Cifrado ESP entrante
info-esp-authentication-in = Autenticación ESP entrante
info-esp-encryption-out = Cifrado ESP saliente
info-esp-authentication-out = Autenticación ESP saliente
info-ipsec-sa = SA IPsec

# Application
app-title = Cliente VPN SNX-RS
app-connection-error = Error de conexión
app-connection-success = Conexión exitosa

# About dialog
about-version = Versión
about-authors = Autores
about-license = Licencia

# Authentication
auth-dialog-title = Factor de autenticación VPN
auth-dialog-message = Introduzca su factor de autenticación:
auth-save-credentials = Guardar credenciales
auth-save-plain-text-warning = La contraseña se guardará como texto sin cifrar
auth-saved-password-rejected-title = Contraseña guardada rechazada
auth-saved-password-rejected = La puerta de enlace rechazó la contraseña guardada - la contraseña es incorrecta o quizá se rechazó la solicitud MFA. Introduzca la contraseña de nuevo.

# Status dialog
status-dialog-title = Información de conexión
status-button-copy = Copiar
status-show-stats = Mostrar estadísticas en vivo
status-button-settings = Configuración
status-button-connect = Conectar
status-button-disconnect = Desconectar

# Tray menu
tray-menu-connect = Conectar
tray-menu-disconnect = Desconectar
tray-menu-status = Estado de conexión...
tray-menu-settings = Configuración...
tray-menu-about = Acerca de...
tray-menu-exit = Salir

# CLI Messages
cli-identity-provider-auth = Para la autenticación a través del proveedor de identidad, abra la siguiente URL en su navegador:
cli-tunnel-connected = Túnel conectado, presione Ctrl+C para salir.
cli-tunnel-disconnected = Túnel desconectado
cli-another-instance-running = Ya hay otra instancia de snx-rs en ejecución
cli-app-terminated = Aplicación terminada por señal
cli-mobile-access-auth = Para la autenticación de acceso móvil, inicie sesión en { $url }, luego busque una contraseña de usuario en formato hexadecimal en el código fuente HTML de la página e introdúzcala aquí.
cli-certificate-enrolled = El certificado se ha inscrito correctamente.
cli-no-ike-state = ¡No hay estado de la SA IKE!
cli-rekey-state-pending = El estado de la SA IKE aún no ha cambiado, se muestra el estado anterior

# Connection Messages
connection-connected-to = Conectado a {$server}
connection-connecting-to = Conectando a {$server}
connection-disconnected-from = Desconectado de {$server}
connection-disconnecting-ike-expiry = Se desconectará pronto por caducidad de la SA IKE
connection-rekeyed = Claves del túnel IPsec renovadas correctamente

# Languages
language-cs-CZ = Checo
language-da-DK = Danés
language-de-DE = Alemán
language-en-US = Inglés
language-es-ES = Español
language-fi-FI = Finés
language-fr-FR = Francés
language-hr-HR = Croata
language-it-IT = Italiano
language-nl-NL = Neerlandés
language-no-NO = Noruego
language-pl-PL = Polaco
language-pt-PT = Portugués
language-ru-RU = Ruso
language-sk-SK = Eslovaco
language-sv-SE = Sueco
language-pt-BR = Portugués brasileño

# Connection status messages
connection-status-disconnected = Desconectado
connection-status-connected = Conectado
connection-status-connecting = Conectando
connection-status-connected-since = Conectado desde: {$since}
connection-status-mfa-pending = Esperando MFA: {$mfa_type}

# Login options
login-options-server-address = Dirección del servidor
login-options-server-ip = IP del servidor
login-options-client-enabled = Cliente habilitado
login-options-supported-protocols = Protocolos soportados
login-options-preferred-protocol = Protocolo preferido
login-options-tcpt-port = Puerto TCPT
login-options-natt-port = Puerto NATT
login-options-internal-ca-fingerprint = Huella digital CA interna

# Connection profiles
profile-delete-prompt = ¿Está seguro de eliminar el perfil seleccionado?
profile-default-name = Predeterminado
profile-new-title = Nuevo perfil de conexión
profile-rename-title = Renombrar perfil de conexión
profiles-header = Perfiles de conexión
