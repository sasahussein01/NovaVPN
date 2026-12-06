# Nova VPN

A one-tap WireGuard VPN client for Android. Dark, minimal UI in the style of 1.1.1.1.

- One big button. It connects to the fastest location by itself.
- "Fastest" provisions its own free Cloudflare WARP tunnel on first run, so it always has a live server and never needs an account.
- Locations are verified before they ship. Anything that fails a handshake is dropped from `servers.json`.
- Live download/upload throughput, handshake age, session total, and your real public IP before and after connecting.
- Import any WireGuard `.conf` from the Settings sheet.
- Refresh the location list from `servers.json` in this repo, so dead servers can be replaced without a new APK.

## Install

Download the APK from the Releases page and allow install from unknown sources.

## Notes

Free public WireGuard servers are shared and often slow or dead. The app measures latency and prefers the closest working server, and it fails cleanly instead of hanging. It cannot make a saturated server fast.
