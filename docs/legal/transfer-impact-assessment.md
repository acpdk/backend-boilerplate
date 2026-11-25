# Transfer impact assessment outline

For each processor outside the EEA (Resend, Paddle, Cloudflare, Google):

1. **Transfer description**: data categories, subjects, frequency, purpose.
2. **Transfer tool**: SCC module, EU-US Data Privacy Framework certification and its status (the DPF is under review at the CJEU).
3. **Destination law**: surveillance laws that may apply (FISA 702, EO 12333) and the redress available under EO 14086.
4. **Supplementary measures** already in place:
   - Only the recipient address and rendered content are sent to Resend.
   - Payment data never touches our systems (Paddle collects it directly).
   - Backups are encrypted client-side before upload and stored in the EU.
   - Personal fields are encrypted at rest with keys held only on the EU VPS.
5. **Conclusion and review date**, with the decision taken if the DPF is invalidated: switch the `Mailer` implementation to an EU provider.
