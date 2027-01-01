# ray2sing

A library that converts proxy share links and [sing-box](https://github.com/hiddify/hiddify-sing-box) configs into each other, and Xray configs too. It is the parser of [Hiddify](https://github.com/hiddify/hiddify-app).

## Use

| From | To | Function |
|---|---|---|
| share links | sing-box | `Ray2SingboxOptions`, `Ray2SingboxOptionsReport` (also tells which lines were left out) |
| sing-box | share links | `SingboxLinks` |
| sing-box | Xray | `XrayConfig`, or `XrayOutbound` and `XrayEndpoint` for one proxy |
| Xray | share links | `XrayLinks`; the links then become sing-box like any others |

```go
options, err := ray2sing.Ray2SingboxOptions(ctx, "vless://…#name", false)
exported := ray2sing.SingboxLinks(options)
fmt.Println(exported.String())      // the links, one a line
fmt.Println(exported.Links[0].Lost) // options that links have no place for, such as tls.min_version
fmt.Println(exported.Skipped)       // proxies that have no link, and why
```

What can be relied on:

- A written link is read again before it is given out, and compared with the proxy it came from. An option that did not survive is named in `Lost`. When the link would connect to another server, or with another login, there is no link: the proxy is in `Skipped`.
- The names in `Lost` and the reasons in `Skipped` have no address, password or key in them.
- A proxy that is dialed through another one (`detour`) is written as a chain, `link -> hop`. Groups have no link.
- The Xray outbounds are in the form of Xray 26 (the server directly in `settings`). That version refuses a config with `allowInsecure` (told in `Lost` as `tls.insecure`), and VLESS or Trojan without encryption to a public address.

## Add a protocol or a parameter

Every protocol is one line in `ray2sing/protocols.go`, with its schemes, its reader and its writer. Both are in the protocol's own file. A new parameter goes into both; what protocols share (TLS, transports, multiplex, dialer) is read in `common.go` and written in `link_writer.go`.

`TestH_LinksBothWays` takes every link that any test has, and fails when one is not the same after a way there and back: a test for the reader is a test for the writer too.

## Acknowledgements

- [SingBox](https://github.com/sagernet/Sing-Box/)
- [SingBoxer](https://github.com/yebekhe/SingBoxer/)
- [v2box](https://github.com/SagerNet/v2box)
