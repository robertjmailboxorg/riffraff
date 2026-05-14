# Robert Forbids Riffraff

Riffraff is a lightweight WordPress hardening plugin. It targets the low-hanging fruit that attackers rely on: user enumeration, version disclosure, and other information leaks that make reconnaissance easy. Each protection can be toggled individually from the WordPress Settings screen.

## Protections included

- Block REST API user endpoint
- Remove REST user endpoints entirely
- Remove users from XML sitemap
- Block `?author=1` enumeration
- Vague login error messages
- Hide WordPress version number
- Restrict REST API index (`/wp-json/`)
- Hide comment author emails
- Remove author info from oEmbed
- Disable XML-RPC

Development happens on [Codeberg](https://codeberg.org/robertj/riffraff). The repository is mirrored to GitHub.

Bug reports, suggestions, and questions go in the [issue tracker](https://codeberg.org/robertj/riffraff/issues). Pull requests are welcome — please fork on Codeberg and open your PR there.
