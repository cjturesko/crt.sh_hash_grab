# crt.sh_hash_grab
Reads domains from a .txt file, queries crt.sh JSON API for cert IDs,
then fetches each individual cert page to scrape the real SHA256,
issuance dates, and issuer info.

- Retries on timeout/503 with exponential backoff
- Cross-domain duplicate SHA256 detection (shared infrastructure signal)
- Issuance date & issuer clustering to fingerprint campaign timing
- Writes permanently failed lookups to crtsh_failed.txt
- Handles defanged URLs e.g. google[.]com or https://google[.]com
