# Subprocessors

| Processor | Purpose | Data | Location | Transfer mechanism |
|---|---|---|---|---|
| VPS provider (EU) | Hosting | All application data, encrypted fields at rest | EU | None needed |
| Cloudflare | Tunnel, WAF, CDN, R2 backups (EU jurisdiction), Turnstile | Traffic metadata, encrypted backups | Global edge, R2 in the EU | DPA, SCCs, EU-US DPF |
| Resend | Transactional email | Recipient address, message content | United States | DPA, SCCs, EU-US DPF |
| Paddle | Merchant of Record, payments, invoices, tax | Billing contact, payment data, invoices | United Kingdom / United States | DPA, UK adequacy, SCCs |
| Google (if enabled) | Sign in with Google | Account identifier and email returned by Google | United States | Google terms, EU-US DPF |

Update this list and notify customers before adding a processor.
