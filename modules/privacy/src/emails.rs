use kernel::mail::{Action, Notice};

#[derive(Debug, Clone)]
pub(crate) enum Email {
    ExportReady { link: String },
    ErasureScheduled { date: String, link: String },
    ErasureCancelled,
    ErasureCompleted,
    ErasureFailed { reason: String },
}

fn notice(subject: &str, paragraphs: &[&str], action: Option<(&str, &str)>) -> Notice {
    Notice {
        subject: subject.to_owned(),
        heading: subject.to_owned(),
        paragraphs: paragraphs.iter().map(|paragraph| (*paragraph).to_owned()).collect(),
        action: action.map(|(label, url)| Action { label: label.to_owned(), url: url.to_owned() }),
    }
}

impl Email {
    pub fn notice(&self, locale: &str) -> Notice {
        let es = locale == "es";
        match self {
            Self::ExportReady { link } if es => notice(
                "Tu exportación de datos está lista",
                &["Puedes descargarla durante los próximos 7 días desde la configuración de privacidad."],
                Some(("Abrir privacidad", link)),
            ),
            Self::ExportReady { link } => notice(
                "Your data export is ready",
                &["Download it from your privacy settings within the next 7 days."],
                Some(("Open privacy settings", link)),
            ),
            Self::ErasureScheduled { date, link } if es => notice(
                "Eliminación de cuenta programada",
                &[
                    &format!("Tu cuenta y tus datos se eliminarán el {date}."),
                    "Puedes cancelarlo hasta entonces desde la configuración de privacidad.",
                ],
                Some(("Cancelar eliminación", link)),
            ),
            Self::ErasureScheduled { date, link } => notice(
                "Account deletion scheduled",
                &[
                    &format!("Your account and data will be deleted on {date}."),
                    "You can cancel until then from your privacy settings.",
                ],
                Some(("Cancel deletion", link)),
            ),
            Self::ErasureCancelled if es => {
                notice("Eliminación de cuenta cancelada", &["Tu cuenta se mantiene activa."], None)
            }
            Self::ErasureCancelled => {
                notice("Account deletion cancelled", &["Your account stays active."], None)
            }
            Self::ErasureCompleted if es => notice(
                "Tu cuenta se ha eliminado",
                &[
                    "Hemos eliminado tu cuenta y tus datos personales. Los registros de seguridad se conservan de forma seudonimizada durante su periodo de retención.",
                ],
                None,
            ),
            Self::ErasureCompleted => notice(
                "Your account was deleted",
                &[
                    "Your account and personal data were deleted. Pseudonymous security records are kept until their retention period ends.",
                ],
                None,
            ),
            Self::ErasureFailed { reason } if es => notice(
                "No se pudo eliminar tu cuenta",
                &[&format!("Motivo: {reason}"), "Resuélvelo y vuelve a solicitar la eliminación."],
                None,
            ),
            Self::ErasureFailed { reason } => notice(
                "Your account could not be deleted",
                &[&format!("Reason: {reason}"), "Resolve it and request deletion again."],
                None,
            ),
        }
    }
}
