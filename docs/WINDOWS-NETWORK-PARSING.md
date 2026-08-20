# Windows network parsing

The toolkit normalizes Windows PowerShell/CIM network objects before they reach
the CLI renderer.

For a default route, the useful fields are:

- DestinationPrefix: 0.0.0.0/0
- NextHop: the real IPv4 gateway, e.g. 192.168.8.1
- InterfaceAlias: e.g. Wi-Fi
- InterfaceIndex

The full MSFT_NetRoute CIM object is never displayed as diagnostic evidence.

0.0.0.0 is rejected as an IPv4 gateway.

Internet reachability is not inferred from a TLS certificate test. TLS errors
are handled by the HTTPS/TLS diagnostics instead.
