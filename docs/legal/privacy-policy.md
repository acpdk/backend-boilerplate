# Privacy notice outline

1. **Controller**: legal entity, address, contact, DPO if appointed, EU representative if established outside the EU.
2. **Data and purposes**: generate the table with `cargo run -p server -- ropa` and translate it into plain language.
3. **Legal bases**: contract for the service, legitimate interest for security and fraud prevention, consent for each purpose in `PRIVACY_PURPOSES`, legal obligation for invoicing (Paddle).
4. **Recipients**: see `subprocessors.md`.
5. **International transfers**: mechanisms per processor (SCCs, EU-US Data Privacy Framework) and the transfer impact assessment.
6. **Retention**:
   - accounts until erasure, with a 14 day grace period;
   - audit log 365 days, pseudonymous after erasure;
   - export files 7 days;
   - backups up to 30 days;
   - encryption keys for erased users removed from backups within 7 days.
7. **Rights**:
   - access and portability: `/privacy/exports`;
   - erasure: `/privacy/erasure`;
   - rectification: `PATCH /me`;
   - objection and withdrawal of consent: `/privacy/consents`;
   - complaint to a supervisory authority.
8. **US state rights**: right to know, delete, correct and opt out. Global Privacy Control is honoured for `PRIVACY_GPC_PURPOSES`.
9. **Security**: field encryption, passkeys and two-factor authentication, EU hosting, encrypted backups.
10. **Changes**: versioned policy; consent records keep `policy_version`.
