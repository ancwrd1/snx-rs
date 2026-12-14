## Configuration options

| Option                                               | Description                                                                                                                                              |
|------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------|
| `server-name=<ip_or_address>[:port]`                 | VPN server to connect to, this is a required parameter. Optional port can be specified if different from 443.                                            |
| `login-type=vpn_xxx`                                 | Authentication method, acquired from the server, this is a required parameter                                                                            |
| `user-name=<username>`                               | User name to authenticate, not used for SAML or certificate authentication                                                                               |
| `password=<pass>`                                    | Optional password in base64 encoding                                                                                                                     |
| `password-factor=<1..N>`                             | Index of the password authentication factor which is used for keychain storage and for reading the password from config file. Default is 1 (first).      |
| `cert-type=<cert_type>`                              | Enable certificate-based authentication using given type: pkcs8, pkcs11, pkcs12 (all platforms), system (Windows only)                                   |
| `cert-path=<cert_path>`                              | Path to PEM file for PKCS8, path to PFX file for PKCS12, path to driver file for PKCS11                                                                  |
| `cert-password=<cert_password>`                      | Password for PKCS12 or pin for PKCS11                                                                                                                    |
| `cert-id=<cert_id>`                                  | Hexadecimal ID of PKCS11 certificate, bytes could be optionally separated with colon, or certificate common name for cert-type=system.                   |
| `search-domains=<search_domains>`                    | Additional search domains for DNS resolver, comma-separated                                                                                              |
| `ignore-search-domains=<ignored_domains>`            | Acquired search domains to ignore                                                                                                                        |
| `dns-servers=<dns_servers>`                          | Additional DNS servers, comma-separated                                                                                                                  |
| `ignore-dns-servers=<ignored_dns>`                   | Acquired DNS servers to ignore, comma-separated                                                                                                          |
| `set-routing-domains=true\|false`                    | Treat received search domains as routing domains. This option prevents DNS requests for unqualified domains to be sent through the tunnel.               |
| `default-route=true\|false`                          | Set default route through the VPN tunnel, default is false                                                                                               |
| `no-routing=true\|false`                             | Ignore all routes acquired from the VPN server, default is false                                                                                         |
| `add-routes=<routes>`                                | Additional static routes, comma-separated, in the format of x.x.x.x/x                                                                                    |
| `ignore-routes=<routes>`                             | Ignore the specified routes acquired from the VPN server                                                                                                 |
| `no-dns=true\|false`                                 | Do not change DNS resolver configuration, default is false                                                                                               |
| `no-split-dns=true\|false`                           | Disable split DNS for systemd-resolved. This option is useful for container images. Default is false.                                                    |
| `dns-resolver=auto\|systemd-resolved\|resolv-conf`   | Linux only: DNS resolver backend. Default is auto. See [DNS Configuration](dns-configuration.md).                                                        |
| `ignore-server-cert=true\|false`                     | Disable all certificate checks, default is false                                                                                                         |
| `ca-cert=<ca_certs>`                                 | One or more comma-separated custom CA root certificates used to validate TLS connection.                                                                 |
| `tunnel-type=ipsec\|ssl`                             | Tunnel type, default is ipsec                                                                                                                            |
| `keychain=true\|false`                               | Store user password in the OS keychain and save the entered username in the profile, default is false                                                   |
| `ike-version=auto\|1\|2`                             | IKE protocol version to use for the IPsec tunnel. Default is auto. See [Tunnel Types](tunnel-types.md) for the IKEv2 limitations.                        |
| `ike-cert-validation=none\|fingerprints\|trusted-issuers` | IPsec gateway certificate validation during the IKE exchange. Default is fingerprints. See [Certificates](certificates.md).                              |
| `ike-lifetime=28800`                                 | IKE SA lifetime in seconds, default is 28800. Set to higher value to extend IPsec session duration. With IKEv2 the gateway's lifetime wins if it sends one                                                       |
| `ike-persist=true\|false`                            | Save IKE session to disk and try to reconnect automatically after application restart                                                                    |
| `log-level=<log_level>`                              | Logging level: error, warn, debug, info, trace. Default is info. Note: trace-level log includes request and response dumps with sensitive information    |
| `no-keepalive=true\|false`                           | Disable keepalive packets for IPsec. Some Check Point servers block the keepalive requests.                                                              |
| `port-knock=true\|false`                             | Enable port knock workaround to detect NAT-T port availability in some environments.                                                                     |
| `icon-theme=auto\|dark\|light`                       | Set taskbar icon theme for the GUI app.                                                                                                                  |
| `color-theme=auto\|dark\|light`                      | Set window color theme for the GUI app.                                                                                                                  |
| `locale=<locale>`                                    | Override system locale for i18n support.                                                                                                                 |
| `auto-connect=true\|false`                           | Automatically connect when the GUI frontend starts.                                                                                                      |
| `auto-disconnect=true\|false`                        | Automatically disconnect the tunnel when the GUI frontend exits.                                                                                         |
| `notification-level=off\|minimal\|standard\|verbose` | Verbosity of the GUI desktop notifications. Default is minimal.                                                                                          |
| `ip-lease-time=NN`                                   | Override IP lease time with a given value in seconds. The default is to use the lease time acquired from the VPN server.                                 |
| `disable-ipv6=true\|false`                           | Disable IPv6 in the kernel when default route is enabled, to prevent IPv6 leaks.                                                                         |
| `mtu=<MTU>`                                          | Set MTU for the tunnel interface. Default is 1350.                                                                                                       |
| `transport-type=<type>`                              | Set IPsec transport type. Possible values are: auto, kernel, udp, tcpt. Default is auto.                                                                 |
| `use-internal-gateway-ip=true\|false`                | Detect the internal IPv4 address of a gateway behind NAT. With the tcpt and udp transports, keepalive and SCV are sent to it; with tcpt, ESP as well.    |
| `allow-forwarding=true\|false`                       | Enable or disable packet forwarding for the tunnel interface. Default is false.                                                                          |
| `tls-version-max=1.2\|1.3\|default`                  | Maximum TLS version offered to the gateway. Default is `1.2` to work around gateways that hang on TLS 1.3 ClientHellos. Use `default` to remove the cap. |
| `client-logging-data=<path>`                         | A path to a json file which contains a custom client_logging_data structure (*). Used to impersonate the official Check Point client.                    |
| `mfa-code=<code>`                                    | MFA code to use in non-interactive scripts, typically a TOTP code. Never written back on save; add/remove it manually in the config file.                |
| `user-defined-factor=<factor>`                       | Authentication factor to use when the server advertises `user_defined`, e.g. `certificate` for certificate auth.                                         |


(*) client_logging_data structure, all fields are optional:

```json
{
    "device_id": "{A0FCE543-DB44-4EEF-803D-4F017361442A}",
    "client_name": "Endpoint Security VPN",
    "client_ver": "E88.30",
    "client_build_number": "986105506",
    "os_name": "Windows",
    "os_version": "11",
    "os_edition": "Professional",
    "os_build": "26200",
    "os_bits": "64bit",
    "device_type": "PC",
    "machine_domain": "mydomain.corp.local",
    "machine_name": "DESKTOP-XXXX",
    "mac_address": "01:02:03:04:05:06",
    "physical_ip": "192.168.1.100"
}

```

If client-logging-data is not specified, the following default values are used:
 
* `device_id` - UUID derived from /etc/machine-id file
* `os_name` - set to "Windows"
* `machine_name` - used together with machine certificate authentication and set to the CN of the certificate
