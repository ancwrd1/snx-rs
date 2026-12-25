# Dialog and buttons
dialog-title = Definições VPN
button-ok = OK
button-apply = Aplicar
button-cancel = Cancelar
button-close = Fechar

# Labels
label-server-address = Endereço do servidor VPN
label-auth-method = Método de autenticação
label-tunnel-type = Tipo de túnel
label-cert-source = Origem do certificado
label-icon-theme = Tema de ícones
label-color-theme = Tema de cores
label-username = Nome de utilizador
label-username-required = O nome de utilizador é necessário para autenticação
label-password = Palavra-passe
label-no-dns = Não alterar a configuração do resolvedor DNS
label-no-split-dns = Desativar DNS dividido para systemd-resolved
label-dns-resolver = Resolvedor DNS
label-dns-servers = Servidores DNS adicionais
label-ignored-dns-servers = Servidores DNS ignorados
label-search-domains = Domínios de pesquisa adicionais
label-ignored-domains = Domínios de pesquisa ignorados
label-routing-domains = Tratar domínios de pesquisa recebidos como domínios de encaminhamento
label-ca-cert = Certificados raiz CA do servidor
label-no-cert-check = Desativar todas as verificações de certificados TLS
label-password-factor = Índice do fator de palavra-passe, 1..N
label-keychain = Armazenar a palavra-passe do utilizador no porta-chaves
label-ike-lifetime = Tempo de vida IPsec IKE SA, segundos
label-ike-persist = Guardar sessão IPsec IKE
label-ike-version = Versão do protocolo IKE
label-ike-cert-validation = Validação do certificado do gateway IKE
label-no-keepalive = Desativar pacotes keepalive IPsec
label-port-knock = Ativar port knocking NAT-T
label-no-routing = Ignorar todas as rotas adquiridas
label-default-routing = Definir rota predefinida através do túnel
label-add-routes = Rotas estáticas adicionais
label-ignored-routes = Rotas a ignorar
label-client-cert = Ficheiro de certificado do cliente
label-driver-file = Ficheiro do controlador PKCS11
label-cert-password = Palavra-passe PFX
label-pkcs11-pin = PIN PKCS11
label-cert-id = ID hexadecimal do certificado PKCS11
label-cert-name = Nome comum do certificado
label-language = Idioma
label-system-default = Predefinição do sistema
label-username-password = Nome de utilizador e palavra-passe
label-auto-connect = Ligar automaticamente ao iniciar
label-auto-disconnect = Desligar automaticamente ao sair
label-ip-lease-time = Tempo de concessão de IP personalizado, segundos
label-disable-ipv6 = Rota predefinida desativa IPv6
label-mtu = MTU
label-profile-name = Nome do perfil
label-confirmation = Por favor, confirme
label-mobile-access = Acesso móvel
label-machine-cert-auth = Autenticação com certificado de máquina
label-supported-files = Tipos de ficheiro suportados
label-all-files = Todos os ficheiros
label-cancel = Cancelar
label-open = Abrir
label-select-file = Selecionar um ficheiro
label-ca-cert-files = Certificados X.509
label-allow-forwarding = Permitir reencaminhamento de pacotes
label-tls-version-max = Versão máxima do TLS
label-use-internal-gateway-ip = Utilizar o endereço IP interno do gateway
label-pin-required = O PIN é necessário para a autenticação do dispositivo HSM
label-pin = PIN
label-notification-level = Nível de notificação
label-profile = Perfil
label-server = Servidor
label-credentials = Credenciais
label-enter-server-address = Introduza o endereço do servidor para obter as opções de início de sessão
label-fetching-login-options = A obter as opções de início de sessão do servidor…
label-fetch-login-options = Prima Enter ou clique no botão de atualizar para obter as opções de início de sessão
label-refresh-login-options = Obter as opções de início de sessão do servidor

# Tabs and expanders
tab-connection = Ligação
tab-advanced = Avançado
tab-application = Aplicação
expand-dns = DNS
expand-routing = Encaminhamento
expand-certificates = Certificados
expand-ipsec = IPsec

# Error messages
error-no-server-name = Nenhum endereço de servidor especificado
error-no-auth = Nenhum método de autenticação selecionado
error-file-not-exist = O ficheiro não existe: {$path}
error-invalid-cert-id = ID do certificado não está em formato hexadecimal: {$id}
error-ca-root-not-exist = O caminho raiz CA não existe: {$path}
error-validation = Erro de validação
error-profile-not-found = Perfil não encontrado: {$profile}
error-user-input-canceled = Entrada do utilizador cancelada
error-connection-cancelled = Ligação cancelada
error-unknown-event = Evento desconhecido: {$event}
error-no-service-connection = Sem ligação ao serviço
error-empty-input = A entrada não pode estar vazia
error-invalid-object = Objeto inválido
error-no-connector = Sem conector de túnel
error-tunnel-disconnected = Túnel desligado, última mensagem: {$message}
error-unexpected-reply = Resposta inesperada
error-auth-failed = Autenticação falhou
error-no-login-type = Parâmetro obrigatório em falta: login-type
error-connection-timeout = Tempo limite de ligação
error-invalid-response = Resposta inválida!
error-cannot-acquire-access-cookie = Não é possível obter a cookie de acesso!
error-cannot-send-request = Não é possível enviar pedido ao serviço
error-cannot-read-reply = Não é possível ler resposta do serviço
error-no-ipv4 = Sem endereço IPv4 para {$server}
error-sysctl-not-converged = Sysctl não convergiu: {$entry}
error-not-challenge-state = Não é um estado de desafio
error-no-challenge = Sem desafio nos dados
error-endless-challenges = Ciclo infinito de desafios de nome de utilizador
error-no-pkcs12 = Sem caminho PKCS12 e palavra-passe fornecidos
error-no-pkcs8 = Sem caminho PKCS8 PEM fornecido
error-no-pkcs11 = Sem PIN PKCS11 fornecido
error-untrusted-pkcs11-driver = O controlador PKCS11 {$path} não é fidedigno: utilize um nome de biblioteca ou um caminho absoluto que apenas os administradores possam modificar
error-cannot-read-cert = Não é possível ler o certificado de cliente: {$path}
error-cannot-read-ca-cert = Não é possível ler o certificado da CA: {$path}
error-no-ipsec-session = Sem sessão IPsec
error-request-failed-error-code = Pedido falhou, código de erro: {$error_code}
error-no-root-privileges = Este programa deve ser executado como utilizador root!
error-no-net-admin-capability = Este programa requer privilégios de root ou a capacidade CAP_NET_ADMIN!
error-missing-required-parameters = Parâmetros obrigatórios em falta: nome do servidor e/ou tipo de acesso!
error-missing-server-name = Parâmetro obrigatório em falta: nome do servidor!
error-no-connector-for-challenge-code = Sem conector para enviar o código de desafio!
error-probing-failed = Sondagem falhou, o servidor não está acessível através da porta NATT!
error-invalid-sexpr = sexpr inválido: {$value}
error-invalid-value = Valor inválido
error-udp-request-failed = Erro ao enviar pedido UDP
error-no-tty = Sem TTY ligado para entrada do utilizador
error-invalid-auth-response = Resposta de autenticação inválida
error-invalid-client-settings = Definições do cliente inválidas
error-invalid-cert-response = Resposta de certificado inválida
error-certificate-enrollment-failed = A inscrição do certificado falhou, código de erro: {$code}
error-missing-cert-path = Falta o caminho para o ficheiro PKCS12!
error-missing-cert-password = Falta a palavra-passe PKCS12!
error-missing-reg-key = Falta a chave de registo!
error-invalid-otp-reply = Resposta OTP inválida
error-udp-encap-failed = Não é possível definir a opção de socket UDP_ENCAP, código de erro: {$code}
error-so-no-check-failed = Não é possível definir a opção de socket SO_NO_CHECK, código de erro: {$code}
error-keepalive-failed = Keepalive falhou
error-receive-failed = Receção falhou
error-unknown-color-scheme = Valor de esquema de cores desconhecido
error-cannot-determine-ip = Não é possível determinar o IP predefinido
error-device-not-found = Dispositivo {$device} não encontrado
error-invalid-command = Comando inválido: {$command}
error-otp-browser-failed = Não é possível obter o OTP do navegador
error-invalid-operation-mode = Modo de operação inválido
error-invalid-tunnel-type = Tipo de túnel inválido
error-invalid-cert-type = Tipo de certificado inválido
error-invalid-icon-theme = Tema de ícones inválido
error-no-natt-reply = Sem resposta NATT
error-not-implemented = Não implementado
error-unknown-packet-type = Tipo de pacote desconhecido
error-no-sender = Sem remetente
error-empty-ccc-session = Sessão CCC vazia
error-no-om-session = Nenhuma sessão na resposta, o servidor VPN pode estar sem licenças OM
error-no-office-mode-kernel-transport = O gateway não atribuiu nenhum endereço de Office Mode, o que requer o transporte tcpt ou udp
error-identity-timeout = Tempo limite ao aguardar resposta de identidade, o tipo de acesso está correto?
error-invalid-transport-type = Tipo de transporte inválido
error-invalid-ike-version = Versão de IKE inválida
error-invalid-ike-cert-validation = Tipo de validação de certificado IKE inválido
error-invalid-dns-resolver = Resolvedor DNS inválido
error-netns-shared-resolv-conf = O systemd-resolved é executado noutro namespace de rede que partilha /etc/resolv.conf com este. Crie /etc/netns/<name>/resolv.conf para o namespace ou defina a opção dns-resolver.
error-invalid-tls-version-max = Versão TLS máxima inválida
error-certificate-verify-failed = Validação do certificado TLS falhou. O certificado do servidor é inválido, expirou ou não é de confiança.
error-invalid-gateway-info = Resposta de informações do gateway inválida
error-invalid-notification-level = Nível de notificação inválido
error-unsupported-login-type = Tipo de início de sessão não suportado

# Placeholder texts
placeholder-domains = Domínios separados por vírgulas
placeholder-ip-addresses = Endereços IP separados por vírgulas
placeholder-routes = Rotas separadas por vírgulas no formato x.x.x.x/x
placeholder-certs = Ficheiros PEM ou DER separados por vírgulas

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (obsoleto)

# Certificate types
cert-type-none = Nenhum
cert-type-pfx = Arquivo de chaves PFX (PKCS12)
cert-type-pem = Ficheiro PEM com certificado e chave privada
cert-type-hw = Dispositivo HSM
cert-type-system = Arquivo de certificados do sistema

# Transport types
transport-type-autodetect = Deteção automática
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Deteção automática
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Nenhuma
ike-cert-validation-fingerprints = Impressões digitais da CA interna
ike-cert-validation-trusted-issuers = Certificados raiz fidedignos

# DNS resolvers
dns-resolver-autodetect = Deteção automática
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Desligado
notification-level-minimal = Mínimo
notification-level-standard = Padrão
notification-level-verbose = Detalhado

# Icon themes
theme-autodetect = Deteção automática
theme-dark = Escuro
theme-light = Claro

# Connection info
info-connected-since = Conectado desde
info-server-name = Nome do servidor
info-user-name = Nome de utilizador
info-login-type = Tipo de início de sessão
info-tunnel-type = Tipo de túnel
info-transport-type = Tipo de transporte IPsec
info-ip-address = Endereço IP
info-dns-servers = Servidores DNS
info-search-domains = Domínios de pesquisa
info-interface = Interface
info-dns-configured = DNS configurado
info-routing-configured = Encaminhamento configurado
info-default-route = Rota predefinida
info-connection-profile = Perfil de ligação
info-rtt = RTT
info-bytes-received = Bytes recebidos
info-bytes-sent = Bytes enviados
info-rate-received = Taxa de receção
info-rate-sent = Taxa de envio
info-packets-received = Pacotes recebidos
info-packets-sent = Pacotes enviados
info-ike-version = Versão do protocolo IKE
info-ike-initiator-spi = SPI do iniciador da SA IKE
info-ike-responder-spi = SPI do respondedor da SA IKE
info-ike-lifetime = Tempo de vida da SA IKE
info-ike-timestamp = Marca temporal da SA IKE
info-ike-expiration = Expiração da SA IKE
info-esp-spi-in = SPI ESP de entrada
info-esp-spi-out = SPI ESP de saída
info-esp-encryption-in = Cifragem ESP de entrada
info-esp-authentication-in = Autenticação ESP de entrada
info-esp-encryption-out = Cifragem ESP de saída
info-esp-authentication-out = Autenticação ESP de saída
info-ipsec-sa = SA IPsec

# Application
app-title = Cliente VPN SNX-RS
app-connection-error = Erro de ligação
app-connection-success = Ligação bem-sucedida

# About dialog
about-version = Versão
about-authors = Autores
about-license = Licença

# Authentication
auth-dialog-title = Fator de autenticação VPN
auth-dialog-message = Introduza o seu fator de autenticação:
auth-save-credentials = Guardar credenciais
auth-save-plain-text-warning = A palavra-passe será guardada em texto simples
auth-saved-password-rejected-title = Palavra-passe guardada rejeitada
auth-saved-password-rejected = O gateway rejeitou a palavra-passe guardada - a palavra-passe está incorreta ou talvez o pedido de MFA tenha sido recusado. Introduza a palavra-passe novamente.

# Status dialog
status-dialog-title = Informação de ligação
status-button-copy = Copiar
status-show-stats = Mostrar estatísticas em direto
status-button-settings = Definições
status-button-connect = Ligar
status-button-disconnect = Desligar

# Tray menu
tray-menu-connect = Ligar
tray-menu-disconnect = Desligar
tray-menu-status = Estado da ligação...
tray-menu-settings = Definições...
tray-menu-about = Acerca de...
tray-menu-exit = Sair

# CLI Messages
cli-identity-provider-auth = Para autenticação através do fornecedor de identidade, abra o seguinte URL no seu navegador:
cli-tunnel-connected = Túnel conectado, prima Ctrl+C para sair.
cli-tunnel-disconnected = Túnel desconectado
cli-another-instance-running = Outra instância do snx-rs já está em execução
cli-app-terminated = Aplicação terminada por sinal
cli-mobile-access-auth = Para autenticação de acesso móvel, inicie sessão em { $url }, depois procure uma palavra-passe de utilizador em formato hexadecimal no código-fonte HTML da página e introduza-a aqui.
cli-certificate-enrolled = O certificado foi inscrito com sucesso.
cli-no-ike-state = Sem estado da SA IKE!
cli-rekey-state-pending = O estado da SA IKE ainda não mudou, a apresentar o estado anterior

# Connection Messages
connection-connected-to = Ligado a {$server}
connection-connecting-to = A ligar a {$server}
connection-disconnected-from = Desligado de {$server}
connection-disconnecting-ike-expiry = A ligação será terminada em breve devido à expiração da SA IKE
connection-rekeyed = Chaves do túnel IPsec renovadas com sucesso

# Languages
language-cs-CZ = Checo
language-da-DK = Dinamarquês
language-de-DE = Alemão
language-en-US = Inglês
language-es-ES = Espanhol
language-fi-FI = Finlandês
language-fr-FR = Francês
language-hr-HR = Croata
language-it-IT = Italiano
language-nl-NL = Holandês
language-no-NO = Norueguês
language-pl-PL = Polaco
language-pt-PT = Português
language-pt-BR = Português Brasileiro
language-ru-RU = Russo
language-sk-SK = Eslovaco
language-sv-SE = Sueco

# Connection status messages
connection-status-disconnected = Desligado
connection-status-connected = Ligado
connection-status-connecting = A ligar
connection-status-connected-since = Ligado desde: {$since}
connection-status-mfa-pending = À espera de MFA: {$mfa_type}

# Login options
login-options-server-address = Endereço do servidor
login-options-server-ip = IP do servidor
login-options-client-enabled = Cliente ativado
login-options-supported-protocols = Protocolos suportados
login-options-preferred-protocol = Protocolo preferido
login-options-tcpt-port = Porta TCPT
login-options-natt-port = Porta NATT
login-options-internal-ca-fingerprint = Impressão digital CA interna

# Connection profiles
profile-delete-prompt = Tem a certeza de que deseja eliminar o perfil selecionado?
profile-default-name = Predefinição
profile-new-title = Novo perfil de ligação
profile-rename-title = Mudar nome do perfil de ligação
profiles-header = Perfis de ligação
