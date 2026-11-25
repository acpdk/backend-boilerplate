use kernel::mail::{Action, Notice};

#[derive(Debug, Clone)]
pub(crate) enum Email {
    ConfirmAddress { link: String },
    SignupAttempt { link: String },
    ResetPassword { link: String },
    PasswordReset,
    PasswordChanged,
    AccountLocked { link: String },
    TotpEnabled,
    TotpDisabled,
    RecoveryCodeUsed { remaining: i64 },
    PasskeyAdded,
    PasskeyRemoved,
    NewSignIn { network: String },
    MagicLink { link: String },
    ProviderLinked { provider: String },
    ProviderUnlinked { provider: String },
}

fn notice(subject: &str, heading: &str, paragraphs: &[&str], action: Option<(&str, &str)>) -> Notice {
    Notice {
        subject: subject.to_owned(),
        heading: heading.to_owned(),
        paragraphs: paragraphs.iter().map(|paragraph| (*paragraph).to_owned()).collect(),
        action: action.map(|(label, url)| Action { label: label.to_owned(), url: url.to_owned() }),
    }
}

impl Email {
    pub fn notice(&self, locale: &str) -> Notice {
        if locale == "es" { self.spanish() } else { self.english() }
    }

    fn english(&self) -> Notice {
        match self {
            Self::ConfirmAddress { link } => notice(
                "Verify your email",
                "Confirm your email address",
                &["Confirm this address to finish creating your account. The link expires in 24 hours."],
                Some(("Verify email", link)),
            ),
            Self::SignupAttempt { link } => notice(
                "Sign-up attempt",
                "You already have an account",
                &[
                    "Someone tried to create an account with this email. If it was you, sign in or reset your password.",
                ],
                Some(("Reset password", link)),
            ),
            Self::ResetPassword { link } => notice(
                "Reset your password",
                "Reset your password",
                &[
                    "Use this link within 30 minutes to choose a new password.",
                    "Ignore this email if you did not ask for it.",
                ],
                Some(("Choose a new password", link)),
            ),
            Self::PasswordReset => notice(
                "Your password was reset",
                "Your password was reset",
                &["All devices were signed out. If this was not you, contact support immediately."],
                None,
            ),
            Self::PasswordChanged => notice(
                "Your password was changed",
                "Your password was changed",
                &["Other devices were signed out. If this was not you, reset your password now."],
                None,
            ),
            Self::AccountLocked { link } => notice(
                "Many failed sign-in attempts",
                "Someone is trying to sign in to your account",
                &[
                    "For the next 15 minutes, signing in needs an extra check. If this was not you, reset your password.",
                ],
                Some(("Reset password", link)),
            ),
            Self::TotpEnabled => notice(
                "Two-factor authentication enabled",
                "Two-factor authentication is on",
                &["Keep your recovery codes somewhere safe. You need them if you lose your authenticator."],
                None,
            ),
            Self::TotpDisabled => notice(
                "Two-factor authentication disabled",
                "Two-factor authentication is off",
                &["If this was not you, reset your password now."],
                None,
            ),
            Self::RecoveryCodeUsed { remaining } => notice(
                "Recovery code used",
                "A recovery code was used",
                &[&format!("A recovery code was used to sign in. {remaining} codes remain.")],
                None,
            ),
            Self::PasskeyAdded => notice(
                "Passkey added",
                "A new passkey was added",
                &["If this was not you, remove it and reset your password now."],
                None,
            ),
            Self::PasskeyRemoved => notice(
                "Passkey removed",
                "A passkey was removed",
                &["If this was not you, reset your password now."],
                None,
            ),
            Self::MagicLink { link } => notice(
                "Your sign-in link",
                "Sign in to your account",
                &["This link works once, for 15 minutes, in the browser where you requested it."],
                Some(("Sign in", link)),
            ),
            Self::ProviderLinked { provider } => notice(
                "Sign-in method added",
                "A new sign-in method was added",
                &[
                    &format!("You can now sign in with {provider}."),
                    "If this was not you, unlink it and reset your password.",
                ],
                None,
            ),
            Self::ProviderUnlinked { provider } => notice(
                "Sign-in method removed",
                "A sign-in method was removed",
                &[&format!("You can no longer sign in with {provider}.")],
                None,
            ),
            Self::NewSignIn { network } => notice(
                "New sign-in to your account",
                "New sign-in from an unfamiliar network",
                &[
                    &format!("Your account was accessed from network {network}."),
                    "If this was not you, reset your password and review your devices.",
                ],
                None,
            ),
        }
    }

    fn spanish(&self) -> Notice {
        match self {
            Self::ConfirmAddress { link } => notice(
                "Verifica tu email",
                "Confirma tu dirección de email",
                &["Confirma esta dirección para terminar de crear tu cuenta. El enlace caduca en 24 horas."],
                Some(("Verificar email", link)),
            ),
            Self::SignupAttempt { link } => notice(
                "Intento de registro",
                "Ya tienes una cuenta",
                &[
                    "Alguien intentó crear una cuenta con este email. Si fuiste tú, inicia sesión o restablece tu contraseña.",
                ],
                Some(("Restablecer contraseña", link)),
            ),
            Self::ResetPassword { link } => notice(
                "Restablece tu contraseña",
                "Restablece tu contraseña",
                &[
                    "Usa este enlace en los próximos 30 minutos para elegir una contraseña nueva.",
                    "Ignora este email si no lo has pedido.",
                ],
                Some(("Elegir contraseña nueva", link)),
            ),
            Self::PasswordReset => notice(
                "Tu contraseña se ha restablecido",
                "Tu contraseña se ha restablecido",
                &[
                    "Se ha cerrado la sesión en todos los dispositivos. Si no fuiste tú, contacta con soporte de inmediato.",
                ],
                None,
            ),
            Self::PasswordChanged => notice(
                "Tu contraseña ha cambiado",
                "Tu contraseña ha cambiado",
                &[
                    "Se ha cerrado la sesión en los demás dispositivos. Si no fuiste tú, restablece tu contraseña ahora.",
                ],
                None,
            ),
            Self::AccountLocked { link } => notice(
                "Muchos intentos fallidos de inicio de sesión",
                "Alguien intenta entrar en tu cuenta",
                &[
                    "Durante los próximos 15 minutos, iniciar sesión requiere una comprobación adicional. Si no fuiste tú, restablece tu contraseña.",
                ],
                Some(("Restablecer contraseña", link)),
            ),
            Self::TotpEnabled => notice(
                "Verificación en dos pasos activada",
                "La verificación en dos pasos está activada",
                &[
                    "Guarda tus códigos de recuperación en un lugar seguro. Los necesitarás si pierdes tu autenticador.",
                ],
                None,
            ),
            Self::TotpDisabled => notice(
                "Verificación en dos pasos desactivada",
                "La verificación en dos pasos está desactivada",
                &["Si no fuiste tú, restablece tu contraseña ahora."],
                None,
            ),
            Self::RecoveryCodeUsed { remaining } => notice(
                "Código de recuperación usado",
                "Se ha usado un código de recuperación",
                &[&format!(
                    "Se ha usado un código de recuperación para iniciar sesión. Quedan {remaining} códigos."
                )],
                None,
            ),
            Self::PasskeyAdded => notice(
                "Passkey añadida",
                "Se ha añadido una passkey",
                &["Si no fuiste tú, elimínala y restablece tu contraseña ahora."],
                None,
            ),
            Self::PasskeyRemoved => notice(
                "Passkey eliminada",
                "Se ha eliminado una passkey",
                &["Si no fuiste tú, restablece tu contraseña ahora."],
                None,
            ),
            Self::MagicLink { link } => notice(
                "Tu enlace de acceso",
                "Inicia sesión en tu cuenta",
                &[
                    "Este enlace funciona una vez, durante 15 minutos, en el navegador desde el que lo pediste.",
                ],
                Some(("Iniciar sesión", link)),
            ),
            Self::ProviderLinked { provider } => notice(
                "Método de acceso añadido",
                "Se ha añadido un método de acceso",
                &[
                    &format!("Ahora puedes iniciar sesión con {provider}."),
                    "Si no fuiste tú, desvincúlalo y restablece tu contraseña.",
                ],
                None,
            ),
            Self::ProviderUnlinked { provider } => notice(
                "Método de acceso eliminado",
                "Se ha eliminado un método de acceso",
                &[&format!("Ya no puedes iniciar sesión con {provider}.")],
                None,
            ),
            Self::NewSignIn { network } => notice(
                "Nuevo inicio de sesión en tu cuenta",
                "Inicio de sesión desde una red desconocida",
                &[
                    &format!("Se ha accedido a tu cuenta desde la red {network}."),
                    "Si no fuiste tú, restablece tu contraseña y revisa tus dispositivos.",
                ],
                None,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_email_is_translated() {
        let link = "https://app.example.com/x".to_owned();
        let emails = [
            Email::ConfirmAddress { link: link.clone() },
            Email::SignupAttempt { link: link.clone() },
            Email::ResetPassword { link: link.clone() },
            Email::PasswordReset,
            Email::PasswordChanged,
            Email::AccountLocked { link },
            Email::TotpEnabled,
            Email::TotpDisabled,
            Email::RecoveryCodeUsed { remaining: 3 },
            Email::PasskeyAdded,
            Email::PasskeyRemoved,
            Email::NewSignIn { network: "203.0.113.0/24".into() },
            Email::MagicLink { link: "https://app.example.com/magic-link".into() },
            Email::ProviderLinked { provider: "google".into() },
            Email::ProviderUnlinked { provider: "google".into() },
        ];
        for email in emails {
            let (en, es) = (email.notice("en"), email.notice("es"));
            assert_ne!(en.subject, es.subject);
            assert_eq!(en.action.is_some(), es.action.is_some());
            assert_eq!(email.notice("fr").subject, en.subject);
        }
    }
}
