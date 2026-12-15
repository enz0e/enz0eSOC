# Private deployment

Keep the HTTP listener on loopback. Use a private SSH tunnel from a trusted client. Do not publish the live service or forward it through a public proxy. The session cookie is used over local HTTP and is scoped to the host, not the port. Avoid other untrusted local web services on that host. This single-operator server is not a multi-user access-control system.

Keep ~/.local/share/enz0eSOC private. It holds both keys, databases, notes and local model reports. Restrict each key to its owner with mode 0600. To rotate a key, stop the dashboard, move that key to a secure location outside the project, restart, and store the newly generated key privately. Restarting clears sessions. Sessions otherwise expire after eight hours. Six failed login attempts in a minute temporarily throttle sign-in globally.

The console checks host and origin on writes. A review also requires a session, form token, review key and note. The CLI trusts the local user and can write case decisions directly. Treat command output, service journals and raw traffic as sensitive. The --reveal option prints network identifiers.

Share only synthetic reproductions or reviewed aggregates. Never attach packet captures, keys, raw EVE files, report directories or private unit overrides. Report security concerns privately to the maintainer. No external audit has been performed.
