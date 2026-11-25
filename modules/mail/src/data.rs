use kernel::{
    AppState,
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde_json::Value;

#[derive(Debug)]
pub(crate) struct MailData;

impl PersonalData for MailData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "mail",
            categories: &[
                "keyed hashes of addresses that bounced or complained",
                "outgoing messages while queued",
            ],
            purpose: "Deliver transactional email and stop sending to addresses that bounce or complain",
            legal_basis: "Legitimate interest (GDPR Art. 6(1)(f)) in reliable delivery and honouring complaints",
            retention: "Suppressions while they apply; delivered message payloads are cleared immediately",
            processors: &["Resend (email delivery, data stored in the US under SCCs and the EU-US DPF)"],
        }
    }

    fn export<'a>(&'a self, _state: &'a AppState, _subject: Subject) -> DataFuture<'a, Value> {
        Box::pin(async { Ok(Value::Null) })
    }

    fn erase<'a>(&'a self, _state: &'a AppState, _subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}
