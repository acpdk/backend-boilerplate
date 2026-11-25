# Incident response

## Severity

| Level | Examples | First response |
|---|---|---|
| SEV1 | Data exposure, account takeover at scale, leaked master key | Immediately, all hands |
| SEV2 | Service down, backups failing, payment webhooks failing | Within 1 hour |
| SEV3 | Degraded latency, single customer issue | Next business day |

## Steps

1. **Contain**:
   - Revoke compromised sessions (`DELETE FROM identity.sessions WHERE ...`) and API keys.
   - Rotate the leaked secret in `deploy/secrets/` and restart `app`.
   - Block abusive traffic with Cloudflare WAF rules.
2. **Preserve evidence**:
   - Export `kernel.audit_log` for the time window.
   - Save container logs (`docker compose logs --since`).
   - Snapshot the VPS.
3. **Assess** which data subjects, categories and organizations are affected. Use the record of processing from `server ropa`.
4. **Notify**:

   | Regime | Recipient | Deadline |
   |---|---|---|
   | GDPR Art. 33 | Supervisory authority | Within 72 hours of awareness |
   | GDPR Art. 34 | Affected users | Without undue delay when risk is high |
   | NIS2, if in scope | CSIRT | Early warning within 24 hours, notification within 72 hours, final report within one month |
   | US state laws, if applicable | Per state | Per state deadline |
   | Customer contracts | Customers | Per contract terms |

5. **Recover**:
   - Restore from backup if needed (`restore-check.sh` shows the procedure).
   - Verify the integrity of the restored data.
6. **Review**: write a blameless post-mortem within 5 business days with timeline, root cause and follow-up actions.

## Key compromise

- **`master_key`**:
  1. Generate a new key.
  2. Re-wrap every row in `vault.data_keys` with the new key in a maintenance job (`kek_version` tracks progress).
  3. Then destroy the old key.
- **`blind_index_key`** cannot be rotated without recomputing every index from decrypted values. Treat a leak as SEV1.
- **`password_pepper`** invalidates all passwords when changed. Force password resets.
