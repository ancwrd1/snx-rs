# Dialog and buttons
dialog-title = Configurações da VPN
button-ok = OK
button-apply = Aplicar
button-cancel = Cancelar
button-close = Fechar

# Labels
label-server-address = Endereço do servidor de VPN
label-auth-method = Método de autenticação
label-tunnel-type = Tipo de túnel
label-cert-source = Origem do certificado
label-icon-theme = Tema dos ícones
label-color-theme = Tema de cores
label-username = Usuário
label-username-required = Nome de usuário é necessário para autenticação
label-password = Senha
label-no-dns = Não modificar a configuração de DNS
label-no-split-dns = Desativar DNS dividido para systemd-resolved
label-dns-resolver = Resolvedor DNS
label-dns-servers = Servidores DNS adicionais
label-ignored-dns-servers = Servidores DNS ignorados
label-search-domains = Domínios adicionais para busca
label-ignored-domains = Domínios adicionais ignorados
label-routing-domains = Trate os domínios recebidos como domínios de roteamento
label-ca-cert = Certificados raiz do servidor
label-no-cert-check = Desabilitar todos as verificações de certificados TLS
label-password-factor = Índice do fator de senha, 1..N
label-keychain = Armazenar a senha do usuário no chaveiro
label-ike-lifetime = Tempo de vida da IPsec IKE SA - em segundos
label-ike-persist = Armazenar sessão IPsec IKE
label-ike-version = Versão do protocolo IKE
label-ike-cert-validation = Validação do certificado do gateway IKE
label-no-keepalive = Desabilitar pacotes keepalive IPsec
label-port-knock = Habilitar port knocking no NAT-T
label-no-routing = Ignorar todas as rotas recebidas
label-default-routing = Habilitar rota padrão via túnel
label-add-routes = Rotas estáticas adicionais
label-ignored-routes = Rotas para ignorar
label-client-cert = Arquivo de certificado de cliente
label-driver-file = Arquivo de driver PKCS11
label-cert-password = Senha do PFX
label-pkcs11-pin = PIN PKCS11
label-cert-id = ID hexadecimal do certificado PKCS11
label-cert-name = Nome comum do certificado
label-language = Idioma
label-system-default = Padrão do sistema
label-username-password = Nome de usuário e senha
label-auto-connect = Conectar automaticamente ao iniciar
label-auto-disconnect = Desconectar automaticamente ao sair
label-ip-lease-time = Tempo de concessão de IP personalizado, segundos
label-disable-ipv6 = Rota padrão desabilita IPv6
label-mtu = MTU
label-profile-name = Nome do perfil
label-confirmation = Por favor, confirme
label-mobile-access = Acesso móvel
label-machine-cert-auth = Autenticação com certificado de máquina
label-supported-files = Tipos de arquivo suportados
label-all-files = Todos os arquivos
label-cancel = Cancelar
label-open = Abrir
label-select-file = Selecionar um arquivo
label-ca-cert-files = Certificados X.509
label-allow-forwarding = Permitir encaminhamento de pacotes
label-tls-version-max = Versão máxima do TLS
label-use-internal-gateway-ip = Usar o endereço IP interno do gateway
label-pin-required = O PIN é necessário para autenticação do dispositivo HSM
label-pin = PIN
label-notification-level = Nível de notificação
label-profile = Perfil
label-server = Servidor
label-credentials = Credenciais
label-enter-server-address = Digite o endereço do servidor para obter as opções de login
label-fetching-login-options = Obtendo as opções de login do servidor…
label-fetch-login-options = Pressione Enter ou clique no botão de atualizar para obter as opções de login
label-refresh-login-options = Obter as opções de login do servidor

# Tabs and expanders
tab-connection = Conexão
tab-advanced = Avançado
tab-application = Aplicativo
expand-dns = DNS
expand-routing = Roteamento
expand-certificates = Certificados
expand-ipsec = IPsec

# Error messages
error-no-server-name = Nenhum endereço de servidor especificado
error-no-auth = Nenhum método de autenticação selecionado
error-file-not-exist = O arquivo não existe: {$path}
error-invalid-cert-id = ID do certificado não está em formato hexadecimal: {$id}
error-ca-root-not-exist = O caminho do certificado raiz não existe: {$path}
error-validation = Erro de validação
error-profile-not-found = Perfil não encontrado: {$profile}
error-user-input-canceled = Entrada de usuário cancelada
error-connection-cancelled = Conexão cancelada
error-unknown-event = Evento desconhecido: {$event}
error-no-service-connection = Sem conexão ao serviço
error-empty-input = O campo não pode estar vazio
error-invalid-object = Objeto inválido
error-no-connector = Sem conector de túnel
error-tunnel-disconnected = Túnel desconectado, última mensagem: {$message}
error-unexpected-reply = Resposta inesperada
error-auth-failed = A autenticação falhou
error-no-login-type = Falta um parâmetro obrigatório: login-type
error-connection-timeout = Tempo limite da conexão
error-invalid-response = Resposta inválida!
error-cannot-acquire-access-cookie = Não é possível obter o cookie de acesso!
error-cannot-send-request = Impossível enviar pedido ao serviço
error-cannot-read-reply = Impossível ler a resposta do serviço
error-no-ipv4 = Sem endereço IPv4 para o servidor {$server}
error-sysctl-not-converged = Sysctl não convergiu: {$entry}
error-not-challenge-state = Não é um estado de negociação
error-no-challenge = Sem negociação no payload
error-endless-challenges = Loop infinito na negociação do nome de usuário
error-no-pkcs12 = Não foram informados o caminho PKCS12 e a senha do certificado
error-no-pkcs8 = Não foi informado um caminho para o certificado PEM PKCS8
error-no-pkcs11 = Não foi informado um PIN PKCS11
error-untrusted-pkcs11-driver = O driver PKCS11 {$path} não é confiável: use um nome de biblioteca ou um caminho absoluto que somente administradores possam modificar
error-cannot-read-cert = Não foi possível ler o certificado do cliente: {$path}
error-cannot-read-ca-cert = Não foi possível ler o certificado da CA: {$path}
error-no-ipsec-session = Sem sessão IPsec
error-request-failed-error-code = Falha na requisição, código de erro: {$error_code}
error-no-root-privileges = Este programa deve ser executado como usuário root!
error-no-net-admin-capability = Este programa requer privilégios de root ou a capacidade CAP_NET_ADMIN!
error-missing-required-parameters = Parâmetros obrigatórios ausentes: nome do servidor e/ou tipo de acesso!
error-missing-server-name = Parâmetro obrigatório ausente: nome do servidor!
error-no-connector-for-challenge-code = Sem conector para enviar o código de desafio!
error-probing-failed = Sondagem falhou, o servidor não está acessível através da porta NATT!
error-invalid-sexpr = sexpr inválido: {$value}
error-invalid-value = Valor inválido
error-udp-request-failed = Erro ao enviar requisição UDP
error-no-tty = Sem TTY conectado para entrada do usuário
error-invalid-auth-response = Resposta de autenticação inválida
error-invalid-client-settings = Configurações do cliente inválidas
error-invalid-cert-response = Resposta de certificado inválida
error-certificate-enrollment-failed = A inscrição do certificado falhou, código de erro: {$code}
error-missing-cert-path = Falta o caminho para o arquivo PKCS12!
error-missing-cert-password = Falta a senha PKCS12!
error-missing-reg-key = Falta a chave de registro!
error-invalid-otp-reply = Resposta OTP inválida
error-udp-encap-failed = Não foi possível definir a opção de socket UDP_ENCAP, código de erro: {$code}
error-so-no-check-failed = Não foi possível definir a opção de socket SO_NO_CHECK, código de erro: {$code}
error-keepalive-failed = Keepalive falhou
error-receive-failed = Recebimento falhou
error-unknown-color-scheme = Valor de esquema de cores desconhecido
error-cannot-determine-ip = Não foi possível determinar o IP padrão
error-device-not-found = Dispositivo {$device} não encontrado
error-invalid-command = Comando inválido: {$command}
error-otp-browser-failed = Não foi possível obter o OTP do navegador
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
error-no-office-mode-kernel-transport = O gateway não atribuiu nenhum endereço de Office Mode, o que exige o transporte tcpt ou udp
error-identity-timeout = Timeout ao aguardar resposta de identidade, o tipo de acesso está correto?
error-invalid-transport-type = Tipo de transporte inválido
error-invalid-ike-version = Versão de IKE inválida
error-invalid-ike-cert-validation = Tipo de validação de certificado IKE inválido
error-invalid-dns-resolver = Resolvedor DNS inválido
error-netns-shared-resolv-conf = O systemd-resolved é executado em outro namespace de rede que compartilha /etc/resolv.conf com este. Crie /etc/netns/<name>/resolv.conf para o namespace ou defina a opção dns-resolver.
error-invalid-tls-version-max = Versão TLS máxima inválida
error-certificate-verify-failed = Validação do certificado TLS falhou. O certificado do servidor é inválido, expirou ou não é confiável.
error-invalid-gateway-info = Resposta de informações do gateway inválida
error-invalid-notification-level = Nível de notificação inválido
error-unsupported-login-type = Tipo de login não suportado

# Placeholder texts
placeholder-domains = Domínios separados por vírgulas
placeholder-ip-addresses = Endereços IP separados por vírgulas
placeholder-routes = Rotas separadas por vírgulas no formato x.x.x.x/x
placeholder-certs = Arquivos PEM ou DER separados por vírgulas

# Tunnel types
tunnel-type-ipsec = IPsec
tunnel-type-ssl = SSL (obsoleto)

# Certificate types
cert-type-none = Nenhum
cert-type-pfx = Repositório de chaves PFX (PKCS12)
cert-type-pem = Arquivo PEM com certificado e chave privada
cert-type-hw = Dispositivo HSM
cert-type-system = Repositório de certificados do sistema

# Transport types
transport-type-autodetect = Detecção automática
transport-type-kernel = UDP XFRM
transport-type-tcpt = TCPT TUN
transport-type-udp = UDP TUN

# IKE versions
ike-version-autodetect = Detecção automática
ike-version-1 = IKEv1
ike-version-2 = IKEv2

# IKE certificate validation
ike-cert-validation-none = Nenhuma
ike-cert-validation-fingerprints = Impressões digitais da CA interna
ike-cert-validation-trusted-issuers = Certificados raiz confiáveis

# DNS resolvers
dns-resolver-autodetect = Detecção automática
dns-resolver-systemd-resolved = systemd-resolved
dns-resolver-resolv-conf = /etc/resolv.conf

# Notification levels
notification-level-off = Desligado
notification-level-minimal = Mínimo
notification-level-standard = Padrão
notification-level-verbose = Detalhado

# Icon themes
theme-autodetect = Detecção automática
theme-dark = Escuro
theme-light = Claro

# Application
app-title = Cliente VPN SNX-RS
app-connection-error = Erro de conexã́o
app-connection-success = Conexão estabelecida com sucesso

# About dialog
about-version = Versão
about-authors = Autores
about-license = Licença

# Authentication
auth-dialog-title = Fator de autenticação da VPN
auth-dialog-message = Por gentileza, entre com seu fator de autenticação:
auth-save-credentials = Salvar credenciais
auth-save-plain-text-warning = A senha será salva em texto simples
auth-saved-password-rejected-title = Senha salva rejeitada
auth-saved-password-rejected = O gateway rejeitou a senha salva - a senha está incorreta ou talvez a solicitação de MFA tenha sido negada. Digite a senha novamente.

# Status dialog
status-dialog-title = Informação da conexão
status-button-copy = Copiar
status-show-stats = Mostrar estatísticas em tempo real
status-button-settings = Configurações
status-button-connect = Conectar
status-button-disconnect = Desconectar

# Tray menu
tray-menu-connect = Conectar
tray-menu-disconnect = Desconectar
tray-menu-status = Estado da conexão...
tray-menu-settings = Configurações...
tray-menu-about = Sobre...
tray-menu-exit = Sair

# Connection info
info-connected-since = Conectado desde
info-server-name = Nome do servidor
info-user-name = Usuário
info-login-type = Tipo de login
info-tunnel-type = Tipo de túnel
info-transport-type = Tipo de transporte IPsec
info-ip-address = Endereço IP
info-dns-servers = Servidores DNS
info-search-domains = Domínios para busca
info-interface = Interface
info-dns-configured = DNS configurado
info-routing-configured = Roteamento configurado
info-default-route = Rota padrão
info-connection-profile = Perfil de conexão
info-rtt = RTT
info-bytes-received = Bytes recebidos
info-bytes-sent = Bytes enviados
info-rate-received = Taxa de recebimento
info-rate-sent = Taxa de envio
info-packets-received = Pacotes recebidos
info-packets-sent = Pacotes enviados
info-ike-version = Versão do protocolo IKE
info-ike-initiator-spi = SPI do iniciador da SA IKE
info-ike-responder-spi = SPI do respondedor da SA IKE
info-ike-lifetime = Tempo de vida da SA IKE
info-ike-timestamp = Marca de tempo da SA IKE
info-ike-expiration = Expiração da SA IKE
info-esp-spi-in = SPI ESP de entrada
info-esp-spi-out = SPI ESP de saída
info-esp-encryption-in = Criptografia ESP de entrada
info-esp-authentication-in = Autenticação ESP de entrada
info-esp-encryption-out = Criptografia ESP de saída
info-esp-authentication-out = Autenticação ESP de saída
info-ipsec-sa = SA IPsec

# CLI Messages
cli-identity-provider-auth = Para autenticação com o provedor de identidade, abra a seguinte URL no seu navegador:
cli-tunnel-connected = Túnel conectado, pressione Control+c para sair.
cli-tunnel-disconnected = Túnel desconectado
cli-another-instance-running = Outra instância do SNX-RS está em execução
cli-app-terminated = A aplicação terminou devido a um sinal
cli-mobile-access-auth = Para autenticar o acesso móvel, faça login em { $url }, depois encontre uma senha de usuário em formato hexadecimal no código-fonte HTML da página e insira-a aqui.
cli-certificate-enrolled = O certificado foi inscrito com sucesso.
cli-no-ike-state = Sem estado da SA IKE!
cli-rekey-state-pending = O estado da SA IKE ainda não mudou, exibindo o estado anterior

# Connection Messages
connection-connected-to = Conectado à {$server}
connection-connecting-to = Conectando à {$server}
connection-disconnected-from = Desconectado de {$server}
connection-disconnecting-ike-expiry = Desconexão em breve devido à expiração da SA IKE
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
language-pl-PL = Polonês
language-pt-PT = Português de portugal
language-pt-BR = Português Brasileiro
language-ru-RU = Russo
language-sk-SK = Esloveno
language-sv-SE = Sueco

# Connection status messages
connection-status-disconnected = Desconectado
connection-status-connected = Conectado
connection-status-connecting = Conexão em progresso
connection-status-connected-since = Conectado desde: {$since}
connection-status-mfa-pending = Autenticação multifator pendente: {$mfa_type}

# Login options
login-options-server-address = Endereço do servidor
login-options-server-ip = IP do servidor
login-options-client-enabled = Cliente habilitado
login-options-supported-protocols = Protocolos suportados
login-options-preferred-protocol = Protocolos preferidos
login-options-tcpt-port = Porta TCPT
login-options-natt-port = Porta NAT-T
login-options-internal-ca-fingerprint = Impressão digital da CA interna

# Connection profiles
profile-delete-prompt = Tem certeza de que deseja excluir o perfil selecionado?
profile-default-name = Padrão
profile-new-title = Novo perfil de conexão
profile-rename-title = Renomear perfil de conexão
profiles-header = Perfis de conexão
